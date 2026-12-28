//go:build darwin

package presence

import (
	"context"
	"errors"
	"io"
	"testing"
)

func TestDarwinSampler(t *testing.T) {
	s, err := NewSampler()
	if err != nil {
		t.Fatalf("NewSampler: %v", err)
	}
	if closer, ok := s.(io.Closer); ok {
		defer func() {
			if err := closer.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}

	sample, err := s.Sample(context.Background())
	if errors.Is(err, ErrNoGUISession) {
		t.Log("no interactive macOS GUI session in this environment; skipping live reading assertions")
		return
	}
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if sample.IdleKnown && sample.Idle < 0 {
		t.Fatalf("negative idle duration: %v", sample.Idle)
	}
	t.Logf("darwin presence sample: locked=%v idle_known=%v idle=%v busy=%v reason=%q",
		sample.Locked, sample.IdleKnown, sample.Idle, sample.Busy, sample.BusyReason)
}
