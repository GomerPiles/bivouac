package manager

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/state"
)

type admitting struct {
	provider.Provider
	mu      sync.Mutex
	verdict provider.Admission
}

func (a *admitting) Admission() provider.Admission {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verdict
}

func (a *admitting) set(v provider.Admission) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.verdict = v
}

func TestProviderAdmissionGatesCapacity(t *testing.T) {
	h := newHarness(t, nil)
	var logs bytes.Buffer
	h.m.o.Log = slog.New(slog.NewTextHandler(&logs, nil))
	gate := &admitting{Provider: h.fp}
	h.m.o.Providers["macos"] = gate
	h.m.accepting.Store(true)
	ctx := context.Background()
	status := func() *control.Status {
		t.Helper()
		h.m.writeStatus(ctx, control.ModeOn)
		s, err := h.files.ReadStatus()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if n, _ := h.m.capacity(ctx, "macos"); n != 2 {
		t.Fatal("admitted capacity", n)
	}

	gate.set(provider.Admission{Reason: "near the limit"})
	if n, _ := h.m.capacity(ctx, "macos"); n != 2 {
		t.Fatal("warning reduced capacity", n)
	}
	gate.set(provider.Admission{Blocked: true, Reason: "kernel pool above limit"})
	for range 3 {
		if n, _ := h.m.capacity(ctx, "macos"); n != 0 {
			t.Fatal("blocked admission kept capacity", n)
		}
	}
	s := status()
	if s.Budgets.Capacity["macos"] != 0 || len(s.LastErrors) != 1 || s.LastErrors[0].Message != "provider macos admits no guests: kernel pool above limit" {
		t.Fatal("blocked admission missing from status", s.Budgets.Capacity, s.LastErrors)
	}
	if _, err := h.m.launch(ctx, "macos", 1, false); err == nil {
		t.Fatal("launch ignored blocked admission")
	}
	if strings.Count(logs.String(), "admits no guests") != 1 || strings.Count(logs.String(), "admission warning") != 1 {
		t.Fatal("verdict changes not logged exactly once", logs.String())
	}

	wake := make(chan struct{}, 2)
	h.m.pollers["macos"] = &poller{wake: wake}
	gate.set(provider.Admission{})
	if s := status(); s.Budgets.Capacity["macos"] != 2 || len(s.LastErrors) != 0 {
		t.Fatal("restored admission", s.Budgets.Capacity, s.LastErrors)
	}
	status()
	if len(wake) != 1 {
		t.Fatal("expected one wake on capacity restoration")
	}
	if !strings.Contains(logs.String(), "admits guests again") {
		t.Fatal("restoration not logged", logs.String())
	}
}

type activatingGate struct{ *admitting }

func (activatingGate) Activate(context.Context) error   { return nil }
func (activatingGate) Deactivate(context.Context) error { return nil }

func TestInactiveRuntimeClearsAdmissionVerdict(t *testing.T) {
	h := newHarness(t, nil)
	gate := &admitting{Provider: h.fp, verdict: provider.Admission{Blocked: true, Reason: "kernel pool above limit"}}
	h.m.o.Providers["macos"] = activatingGate{gate}
	h.m.accepting.Store(true)
	ctx := context.Background()
	h.m.mu.Lock()
	h.m.runtimes["macos"] = runtimeState{active: true}
	h.m.mu.Unlock()
	if n, _ := h.m.capacity(ctx, "macos"); n != 0 {
		t.Fatal("blocked admission kept capacity", n)
	}
	h.m.runtimeListFailed("macos") // the runtime becomes inactive
	h.m.writeStatus(ctx, control.ModeOn)
	s, err := h.files.ReadStatus()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range s.LastErrors {
		if strings.Contains(e.Message, "admits no guests") {
			t.Fatal("stale admission verdict reported for an inactive runtime", s.LastErrors)
		}
	}
}

func TestWinSandboxSpecAndReservation(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		p := c.Providers["macos"]
		p.Type, p.VZ = "winsandbox", nil
		p.WinSandbox = &config.WinSandbox{MemoryGB: 8}
		c.Providers["macos"] = p
	})
	inst := &state.Instance{ID: "i1", Name: "bivouac-macos-i1"}
	spec, err := h.m.spec(inst, h.m.o.Config.Providers["macos"])
	if err != nil || spec.MemoryMB != 8192 || spec.CPU != 0 || spec.Baseline != "" {
		t.Fatal("winsandbox spec", spec, err)
	}
	if cpu, mem := guestSize(h.m.o.Config.Providers["macos"]); cpu != 0 || mem != 8 {
		t.Fatal("winsandbox reservation", cpu, mem)
	}
}
