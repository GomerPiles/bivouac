//go:build windows

package hcsvm

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/vmhost"
)

func TestReadinessRefusesSoftwareOrMissingGPUProof(t *testing.T) {
	for _, reply := range []string{
		`{"hardware_d3d12":false}`,
		`{"hardware_d3d12":false,"software_only":true}`,
		`{"hardware_d3d12":true,"software_only":true}`,
		`{}`, `not-json`,
	} {
		t.Run(reply, func(t *testing.T) {
			p, _, f := fixture(t, true)
			defer p.Close()
			f.replies["guest windows gpu"] = reply
			if err := p.Create(t.Context(), spec()); err != nil {
				t.Fatal(err)
			}
			report, err := p.waitReady(t.Context(), spec().Name)
			if err == nil || report.FailureStep != "gpu_proof" {
				t.Fatal("missing hardware proof admitted", report, err)
			}
			if !p.Admission().Blocked {
				t.Fatal("GPU proof failure did not pause admission")
			}
			if strings.Contains(reply, "software_only") && !strings.Contains(err.Error(), "GPU-PV") {
				t.Fatalf("missing software-only diagnostic: %v", err)
			}
			for _, call := range f.calls {
				if strings.HasSuffix(call.command, "clock") {
					t.Fatal("readiness continued after GPU refusal")
				}
			}
		})
	}
}

type createFailureHost struct {
	Host
	code string
}

func (h *createFailureHost) Create(context.Context, vmhost.CreateRequest) (vmhost.GuestInfo, error) {
	return vmhost.GuestInfo{}, &vmhost.Error{Code: h.code, Message: "private details"}
}

func TestGPUAdmissionRecovery(t *testing.T) {
	p, host, _ := fixture(t, true)
	defer p.Close()
	other, _, _ := fixture(t, true)
	defer other.Close()
	now := hostNow
	p.now = func() time.Time { return now }
	broken := &createFailureHost{Host: host, code: vmhost.CodeFailed}
	p.host = broken
	if err := p.Create(t.Context(), spec()); err == nil || p.Admission().Blocked {
		t.Fatal("unrelated failure paused GPU admission")
	}
	broken.code = vmhost.CodeGPU
	for _, minutes := range []int{1, 2, 4, 8, 15, 15} {
		if err := p.Create(t.Context(), spec()); err == nil {
			t.Fatal("assignment failure ignored")
		}
		now = now.Add(time.Duration(minutes)*time.Minute - time.Second)
		a := p.Admission()
		if !a.Blocked || !strings.Contains(a.Reason, "Retry after") || strings.Contains(a.Reason, "private details") || other.Admission().Blocked {
			t.Fatal("incorrect admission during GPU outage", a)
		}
		now = now.Add(time.Second)
		if p.Admission().Blocked {
			t.Fatal("GPU retry did not open")
		}
	}
	p.host = host
	if err := p.Create(t.Context(), spec()); err != nil {
		t.Fatal(err)
	}
	if err := p.verifyGPU(p.gpuAttempt(), []byte(`{"hardware_d3d12":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.verifyGPU(p.gpuAttempt(), []byte(`{"software_only":true}`)); err == nil {
		t.Fatal("software admitted")
	}
	now = now.Add(time.Minute)
	if p.Admission().Blocked {
		t.Fatal("successful GPU proof did not reset retry delay")
	}
}

func TestConcurrentGPUResults(t *testing.T) {
	p, _, _ := fixture(t, true)
	defer p.Close()
	now := hostNow
	p.now = func() time.Time { return now }
	if err := p.Create(t.Context(), spec()); err != nil {
		t.Fatal(err)
	}
	epoch := p.gpuAttempt()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { p.gpuResult(epoch, "failed") })
	}
	wg.Wait()
	if err := p.WaitReady(t.Context(), spec().Name); err != nil {
		t.Fatal(err)
	}
	if !p.Admission().Blocked {
		t.Fatal("late proof cleared sibling failure")
	}
	now = now.Add(time.Minute)
	p.gpuResult(epoch, "late failure")
	if p.Admission().Blocked {
		t.Fatal("siblings extended retry delay")
	}
}

func TestActivationResetsGPUFailure(t *testing.T) {
	p, h := runtimeFixture(t)
	defer p.Close()
	p.gpuResult(p.gpuAttempt(), "failed")
	h.err = errors.New("disconnected")
	if p.Activate(t.Context()) == nil || !p.Admission().Blocked {
		t.Fatal("failed activation cleared backoff")
	}
	h.err = nil
	stale := p.gpuAttempt()
	if err := p.Activate(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.gpuResult(stale, "stale")
	if p.Admission().Blocked {
		t.Fatal("stale failure after reactivation")
	}
}

func TestGPUProofTransport(t *testing.T) {
	for _, failure := range []error{provider.GuestAgentUnavailable, errors.Join(provider.GuestAgentTimeout, context.DeadlineExceeded), agentVersionRefusal{}} {
		p, _, f := fixture(t, true)
		if err := p.Create(t.Context(), spec()); err != nil {
			t.Fatal(err)
		}
		f.runHook = func(command string, _ []byte) error {
			if strings.HasSuffix(command, " gpu") {
				return failure
			}
			return nil
		}
		if err := p.WaitReady(t.Context(), spec().Name); !errors.Is(err, failure) || p.Admission().Blocked {
			t.Fatal("transport blamed on GPU", err)
		}
		p.Close()
	}
}
