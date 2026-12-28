package manager

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRefreshImagesRespectsOptInIdleAndBackoff(t *testing.T) {
	h := newHarness(t, nil)
	h.m.accepting.Store(true)
	p := h.m.o.Config.Providers["macos"]
	p.Image.AutoRefresh = true
	h.m.o.Config.Providers["macos"] = p

	due := true
	var calls int
	var failErr error
	h.m.o.ImageNeedsRefresh = func(name string) (bool, string) {
		if name != "macos" {
			return false, ""
		}
		return due, "aged"
	}
	h.m.o.RefreshImage = func(_ context.Context, _ string) error {
		calls++
		return failErr
	}

	nextRetry := map[string]time.Time{}
	// Failure triggers backoff.
	failErr = errors.New("gate failed")
	h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
	if calls != 1 || nextRetry["macos"].IsZero() {
		t.Fatalf("expected 1 failed attempt and backoff, calls=%d retry=%v", calls, nextRetry["macos"])
	}
	// Immediate second pass is skipped due to backoff.
	h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
	if calls != 1 {
		t.Fatalf("backoff did not skip retry, calls=%d", calls)
	}

	// Clearing backoff and succeeding clears retry timestamp.
	delete(nextRetry, "macos")
	failErr = nil
	h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
	if calls != 2 || !nextRetry["macos"].IsZero() {
		t.Fatalf("expected successful refresh, calls=%d retry=%v", calls, nextRetry["macos"])
	}

	// Disabled auto_refresh does nothing.
	p.Image.AutoRefresh = false
	h.m.o.Config.Providers["macos"] = p
	h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
	if calls != 2 {
		t.Fatalf("disabled auto_refresh still ran, calls=%d", calls)
	}
}
