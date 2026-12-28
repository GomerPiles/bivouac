package manager

import (
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/provider/fake"
	"github.com/GomerPiles/bivouac/internal/state"
)

type sandboxFixture struct{ provider.Provider }

func (sandboxFixture) Capabilities() provider.Capabilities {
	return provider.Capabilities{HostLimit: 1}
}

func TestLateSandboxBlocksSharedSlotUntilReclaimed(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		delete(c.Providers, "macos")
		c.Providers["windows"] = config.Provider{WinSandbox: &config.WinSandbox{MemoryGB: 8}}
		c.Providers["linux"] = config.Provider{Crosvm: &config.Crosvm{MemoryGB: 8}}
		c.Budget.MaxInstances = 1
	})
	m, ctx := h.m, t.Context()
	p := sandboxFixture{fake.New("windows", h.store.ControllerID())}
	m.o.Providers["windows"] = p
	inst := &state.Instance{Provider: "windows", ID: "late", Name: "bivouac-windows-late", Phase: state.PhaseDestroying}
	start := func(id, controller string) {
		t.Helper()
		spec := provider.Spec{Name: "bivouac-windows-" + id, Meta: provider.Metadata{ControllerID: controller, InstanceID: id}}
		if err := p.Create(ctx, spec); err != nil {
			t.Fatal(err)
		}
		if err := p.Start(ctx, spec.Name, discard{}); err != nil {
			t.Fatal(err)
		}
	}
	start(inst.ID, h.store.ControllerID())
	for _, name := range []string{"linux", "windows"} {
		if n, _ := m.rawCapacity(ctx, name); n != 0 {
			t.Fatalf("late start failed to reserve %s slot", name)
		}
	}
	m.o.Config.Budget.MaxInstances = 2
	m.o.Config.Budget.ReserveMemoryGB = 5
	m.o.Host.MemoryBytes = 16 << 30
	if n, _ := m.rawCapacity(ctx, "linux"); n != 0 {
		t.Fatal("late sandbox memory reservation missing")
	}
	if err := h.store.Put(inst); err != nil {
		t.Fatal(err)
	}
	m.reapLateSandboxes(ctx)
	if s, err := p.Status(ctx, inst.Name); err != nil || !s.Running {
		t.Fatal("tracked guest touched", err)
	}
	if err := h.store.Remove(inst.ID); err != nil {
		t.Fatal(err)
	}
	m.runs[inst.ID] = &run{inst: inst}
	m.reapLateSandboxes(ctx)
	if s, err := p.Status(ctx, inst.Name); err != nil || !s.Running {
		t.Fatal("active teardown touched", err)
	}
	delete(m.runs, inst.ID)
	start("foreign", "other")
	m.reapLateSandboxes(ctx)
	if s, err := p.Status(ctx, inst.Name); err != nil || s.Exists {
		t.Fatal("late guest survived", err)
	}
	if s, err := p.Status(ctx, "bivouac-windows-foreign"); err != nil || !s.Running {
		t.Fatal("foreign guest touched", err)
	}
	if n, _ := m.rawCapacity(ctx, "linux"); n != 1 {
		t.Fatal("late guest reservation survived cleanup", n)
	}
}
