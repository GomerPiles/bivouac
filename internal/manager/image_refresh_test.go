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
	failErr = errors.New("gate failed")
	h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
	if calls != 1 || nextRetry["macos"].IsZero() {
		t.Fatalf("expected 1 failed attempt and backoff, calls=%d retry=%v", calls, nextRetry["macos"])
	}
	h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
	if calls != 1 {
		t.Fatalf("backoff did not skip retry, calls=%d", calls)
	}

	delete(nextRetry, "macos")
	failErr = nil
	h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
	if calls != 2 || !nextRetry["macos"].IsZero() {
		t.Fatalf("expected successful refresh, calls=%d retry=%v", calls, nextRetry["macos"])
	}

	p.Image.AutoRefresh = false
	h.m.o.Config.Providers["macos"] = p
	h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
	if calls != 2 {
		t.Fatalf("disabled auto_refresh still ran, calls=%d", calls)
	}
}

func TestRefreshImagesYieldsToLaunchAndModeChange(t *testing.T) {
	for _, trigger := range []string{"launch", "mode"} {
		t.Run(trigger, func(t *testing.T) {
			h := newHarness(t, nil)
			h.m.accepting.Store(true)
			p := h.m.o.Config.Providers["macos"]
			p.Image.AutoRefresh = true
			h.m.o.Config.Providers["macos"] = p

			started := make(chan struct{})
			canceled := make(chan struct{})
			h.m.o.ImageNeedsRefresh = func(name string) (bool, string) { return name == "macos", "aged" }
			h.m.o.RefreshImage = func(ctx context.Context, _ string) error {
				close(started)
				<-ctx.Done()
				close(canceled)
				return ctx.Err()
			}

			nextRetry := map[string]time.Time{}
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.m.refreshImagesPass(context.Background(), nextRetry, time.Hour)
			}()
			<-started

			if trigger == "launch" {
				// Even a rejected launch attempt cancels the in-flight refresh immediately.
				h.m.accepting.Store(false)
				_, _ = h.m.launchGuest(context.Background(), "macos", 0, false, false)
			} else {
				h.m.cancelImageRefresh()
			}

			select {
			case <-canceled:
			case <-time.After(2 * time.Second):
				t.Fatalf("in-flight refresh did not cancel on %s", trigger)
			}
			<-done
			if !nextRetry["macos"].IsZero() {
				t.Fatalf("yielded refresh should not incur failure backoff, got %v", nextRetry["macos"])
			}
		})
	}
}
