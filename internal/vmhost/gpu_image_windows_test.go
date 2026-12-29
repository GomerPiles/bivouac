//go:build windows

package vmhost

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/driverimage"
	"github.com/GomerPiles/bivouac/internal/hcs"
	"github.com/GomerPiles/bivouac/internal/hostnet"
	"golang.org/x/sys/windows"
)

type fakeImageCache struct {
	mu         sync.Mutex
	source     string
	calls      int
	pruneCalls int
	lastInUse  map[string]bool
	lastKeep   int
	failure    error
	onPrune    func(map[string]bool)
}

func (c *fakeImageCache) Ensure(_ context.Context, source string) (string, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.source = source
	return `C:\Images\derived\disk.vhdx`, false, c.failure
}
func (c *fakeImageCache) Prune(inUse map[string]bool, keep int) (driverimage.PruneResult, error) {
	c.mu.Lock()
	c.pruneCalls++
	c.lastInUse = maps.Clone(inUse)
	c.lastKeep = keep
	hook := c.onPrune
	c.mu.Unlock()
	if hook != nil {
		hook(inUse)
	}
	return driverimage.PruneResult{}, nil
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
	if cache.pruneCalls < 2 || cache.lastKeep != driverimage.DefaultKeep || len(cache.lastInUse) != 0 {
		t.Fatalf("expected prune on create and destroy with empty retained set, got calls=%d keep=%d inUse=%v", cache.pruneCalls, cache.lastKeep, cache.lastInUse)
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

func TestIncompleteJournalBlocksGPUCachePruning(t *testing.T) {
	h, _ := fixture(t)
	cache := &fakeImageCache{}
	h.images = cache

	// Write a syntactically valid but incomplete guest journal (missing owner/spec/image).
	badJournal := filepath.Join(h.dir, "bivouac-incomplete.json")
	if err := os.WriteFile(badJournal, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RetainedImages(h.dir, "test"); err == nil {
		t.Fatal("RetainedImages accepted incomplete guest journal")
	}
	if err := h.Recover(t.Context()); err == nil {
		t.Fatal("Recover accepted incomplete guest journal")
	}
	if cache.pruneCalls != 0 {
		t.Fatalf("prune ran despite incomplete journal / failed recovery (calls=%d)", cache.pruneCalls)
	}
	h.pruneGPUCache()
	if cache.pruneCalls != 0 {
		t.Fatalf("pruneGPUCache ran despite incomplete journal (calls=%d)", cache.pruneCalls)
	}
}

func TestGPUJournalValidationAgreesOffline(t *testing.T) {
	h, _ := fixture(t)
	r := record{Owner: h.owner, Spec: validSpec(), Phase: phaseCreated}
	name := recordName(r.Spec.Name)
	if err := h.write(name, r, true); err != nil {
		t.Fatal(err)
	}
	if refs, err := RetainedImages(h.dir, "test"); err != nil || !refs[r.Spec.Image] {
		t.Fatal("valid parent missing", err)
	}
	if _, err := RetainedImages(h.dir, "other"); err == nil {
		t.Fatal("foreign controller accepted")
	}
	for _, path := range []string{" ", "relative.vhdx", `C:\Images\wrong.raw`} {
		r.Spec.Image = path
		if err := h.write(name, r, false); err != nil {
			t.Fatal(err)
		}
		if _, err := RetainedImages(h.dir, "test"); err == nil {
			t.Fatal("offline prune accepted invalid parent")
		}
		if _, err := h.retainedGPUImages(); err == nil {
			t.Fatal("automatic prune accepted invalid parent")
		}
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

type blockingPlanNetwork struct {
	*fakeNetwork
	entered chan struct{}
	release chan struct{}
}

func (b *blockingPlanNetwork) Plan(ctx context.Context, guest string, retained []hostnet.Plan) (hostnet.Plan, error) {
	close(b.entered)
	<-b.release
	return b.fakeNetwork.Plan(ctx, guest, retained)
}

func TestConcurrentGPUPruneWaitsForCreateIntentJournal(t *testing.T) {
	h, n, baseNet := networkFixture(t)
	_ = n
	entered := make(chan struct{})
	release := make(chan struct{})
	h.net = &blockingPlanNetwork{fakeNetwork: baseNet, entered: entered, release: release}

	var pruneHit chan map[string]bool
	cache := &fakeImageCache{}
	h.images = cache

	spec := networkSpec()
	spec.GPU = true
	createDone := make(chan error, 1)
	go func() {
		g, err := h.Create(t.Context(), spec)
		if err == nil {
			_ = h.Destroy(t.Context(), g)
		}
		createDone <- err
	}()

	// Wait until Create has returned from Ensure and is paused before h.write.
	<-entered

	pruneHit = make(chan map[string]bool, 1)
	cache.mu.Lock()
	cache.onPrune = func(inUse map[string]bool) {
		select {
		case pruneHit <- maps.Clone(inUse):
		default:
		}
	}
	cache.mu.Unlock()

	pruneDone := make(chan struct{})
	go func() {
		defer close(pruneDone)
		h.pruneGPUCache()
	}()

	select {
	case inUse := <-pruneHit:
		t.Fatalf("pruneGPUCache ran before Create journaled intent (inUse=%v)", inUse)
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	inUse := <-pruneHit
	<-pruneDone
	if !inUse[`C:\Images\derived\disk.vhdx`] {
		t.Fatalf("pruneGPUCache did not observe newly journaled GPU parent: %v", inUse)
	}
	if err := <-createDone; err != nil {
		t.Fatal(err)
	}
}
