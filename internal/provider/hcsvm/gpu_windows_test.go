//go:build windows

package hcsvm

import (
	"context"
	"strings"
	"testing"
	"time"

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
		if !a.Blocked || !strings.Contains(a.Reason, "retry after") || strings.Contains(a.Reason, "private details") || other.Admission().Blocked {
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
	if err := p.verifyGPU([]byte(`{"hardware_d3d12":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.verifyGPU([]byte(`{"software_only":true}`)); err == nil {
		t.Fatal("software admitted")
	}
	now = now.Add(time.Minute)
	if p.Admission().Blocked {
		t.Fatal("successful GPU proof did not reset retry delay")
	}
}
