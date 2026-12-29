//go:build windows

package vmhost

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/GomerPiles/bivouac/internal/hcs"
	"golang.org/x/sys/windows"
)

type fakeImageCache struct {
	source  string
	calls   int
	failure error
}

func (c *fakeImageCache) Ensure(_ context.Context, source string) (string, bool, error) {
	c.calls++
	c.source = source
	return `C:\Images\derived\disk.vhdx`, false, c.failure
}
func (*fakeImageCache) Close() error { return nil }

func TestGPUCacheParentIsRecordedBeforeNativeCreation(t *testing.T) {
	h, n := fixture(t)
	cache := &fakeImageCache{}
	h.images = cache
	spec := validSpec()
	spec.GPU = true
	g, err := h.Create(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	var recorded record
	if err := h.read(recordName(spec.Name), &recorded); err != nil {
		t.Fatal(err)
	}
	if cache.calls != 1 || cache.source != spec.Image || recorded.Spec.Image != `C:\Images\derived\disk.vhdx` || !n.sawIntent {
		t.Fatal("derived parent was not journalled")
	}
	if err := h.Destroy(t.Context(), g); err != nil {
		t.Fatal(err)
	}
}

func TestGPUCacheFailureCreatesNoGuest(t *testing.T) {
	h, n := fixture(t)
	cache := &fakeImageCache{failure: errors.New("injected preparation failure")}
	h.images = cache
	spec := validSpec()
	spec.GPU = true
	if _, err := h.Create(t.Context(), spec); err == nil || len(n.created) != 0 {
		t.Fatal("failed preparation dispatched a guest")
	}
	var recorded record
	err := h.read(recordName(spec.Name), &recorded)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed preparation left a guest journal", err)
	}
}

func TestGPUSelectionBeforeGuestOrImageMutation(t *testing.T) {
	h, n := fixture(t)
	s := NewServer(h, Config{Accounts: []string{alice}, Images: map[string]string{"win": validSpec().Image}, MaxCPU: 4, MaxMemoryMB: 8192, MaxInstances: 1, GPUInterface: "operator-selection"})
	cache := &fakeImageCache{}
	s.host.images = cache
	n.gpuErr = errors.New("missing adapter")
	req := createReq("bivouac-gpu")
	resp := call(t, s, alice, req)
	if resp.Code != CodeGPU || n.gpuPin != "operator-selection" || cache.calls != 0 || len(n.created) != 0 || len(entries(t, s.host)) != 0 || s.info().Running != 0 {
		t.Fatal("failed selection allocated resources or lost error classification", resp)
	}
	n.gpuPin = ""
	req.Create.GPU = false
	if r := call(t, s, alice, req); r.Code != "" || n.gpuPin != "" || n.modified {
		t.Fatal("CPU guest used GPU", r)
	}
	if err := s.DestroyAll(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestGPUAssignmentAfterStart(t *testing.T) {
	h, n := fixture(t)
	h.gpuInterface = "operator-selection"
	g, err := h.Create(t.Context(), validSpec())
	if err != nil {
		t.Fatal(err)
	}
	gpu, ok := n.assigned.Settings.(hcs.GPU)
	if n.gpuPin != h.gpuInterface || !n.modified || !ok || n.assigned.RequestType != hcs.RequestUpdate || gpu.AssignmentMode != "List" || gpu.AssignmentRequest[h.gpuInterface] != 0xffff {
		t.Error("GPU selection was not applied")
	}
	if err = h.Destroy(t.Context(), g); err != nil {
		t.Fatal(err)
	}
}

func TestGPUReservationOnFailure(t *testing.T) {
	timeout := &hcs.Error{Op: "HcsModifyComputeSystem", Code: uint32(windows.HCS_E_OPERATION_TIMEOUT)}
	for _, tc := range []struct {
		name                      string
		inventory, create, modify error
		code                      string
		retained                  int
	}{
		{"cancel inventory", context.Canceled, nil, nil, CodeUnknown, 0},
		{"unknown create", nil, context.DeadlineExceeded, nil, CodeUnknown, 1},
		{"assignment refused", nil, nil, errors.New("refused"), CodeGPU, 0},
		{"assignment timeout settled", nil, nil, timeout, CodeGPU, 0},
		{"assignment cancelled", nil, nil, context.Canceled, CodeUnknown, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, n := serverFixture(t)
			n.gpuErr, n.createErr, n.modifyErr = tc.inventory, tc.create, tc.modify
			r := call(t, s, alice, createReq("bivouac-gpu"))
			if r.Code != tc.code || s.info().Running != tc.retained || (len(entries(t, s.host)) > 0) != (tc.retained > 0) {
				t.Fatal("unexpected reservation", r.Code, s.info().Running)
			}
		})
	}
}
