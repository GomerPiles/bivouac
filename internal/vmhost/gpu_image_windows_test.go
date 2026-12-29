//go:build windows

package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/GomerPiles/bivouac/internal/driverimage"
)

type fakeImageCache struct {
	source     string
	calls      int
	pruneCalls int
	lastInUse  map[string]bool
	lastKeep   int
	failure    error
}

func (c *fakeImageCache) Ensure(_ context.Context, source string) (string, bool, error) {
	c.calls++
	c.source = source
	return `C:\Images\derived\disk.vhdx`, false, c.failure
}
func (c *fakeImageCache) Prune(inUse map[string]bool, keep int) (driverimage.PruneResult, error) {
	c.pruneCalls++
	c.lastInUse = inUse
	c.lastKeep = keep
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
