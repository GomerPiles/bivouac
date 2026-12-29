//go:build windows

package presence

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func TestIdleDurationRollover(t *testing.T) {
	if got := idleDuration(1500, 1000); got != 500*time.Millisecond {
		t.Fatalf("normal delta: got %v, want 500ms", got)
	}
	// Wrap past uint32 max (~49.7 days).
	if got := idleDuration(100, ^uint32(0)-49); got != 150*time.Millisecond {
		t.Fatalf("rollover delta: got %v, want 150ms", got)
	}
}

func TestClassifyConsoleOwnership(t *testing.T) {
	if owns, reason := classifyConsoleOwnership(1, 1); !owns || reason != "" {
		t.Fatalf("matching session: got owns=%v reason=%q", owns, reason)
	}
	if owns, reason := classifyConsoleOwnership(1, 2); owns || reason != "another console session active" {
		t.Fatalf("fast user switch: got owns=%v reason=%q", owns, reason)
	}
	if owns, reason := classifyConsoleOwnership(1, wtsNoActiveConsole); owns || reason != "no active console session" {
		t.Fatalf("no active console: got owns=%v reason=%q", owns, reason)
	}
}

func TestParseWTSInfoEx(t *testing.T) {
	build := func(level, state, flags uint32) []byte {
		buf := make([]byte, wtsInfoExHeaderSize)
		binary.LittleEndian.PutUint32(buf[0:4], level)
		binary.LittleEndian.PutUint32(buf[12:16], state)
		binary.LittleEndian.PutUint32(buf[16:20], flags)
		return buf
	}

	if _, _, err := parseWTSInfoEx(make([]byte, wtsInfoExHeaderSize-1)); err == nil {
		t.Fatal("expected error for truncated buffer")
	}
	if _, _, err := parseWTSInfoEx(build(2, 0, uint32(wtsSessionStateLock))); err == nil {
		t.Fatal("expected error for unexpected level")
	}
	if locked, known, err := parseWTSInfoEx(build(1, 0, uint32(wtsSessionStateLock))); err != nil || !known || !locked {
		t.Fatalf("locked: got locked=%v known=%v err=%v", locked, known, err)
	}
	if locked, known, err := parseWTSInfoEx(build(1, 0, uint32(wtsSessionStateUnlock))); err != nil || !known || locked {
		t.Fatalf("unlocked: got locked=%v known=%v err=%v", locked, known, err)
	}
	// A disconnected session must NOT be reported as locked (Fast User Switching).
	if locked, known, err := parseWTSInfoEx(build(1, uint32(wtsDisconnected), uint32(wtsSessionStateLock))); err == nil || known || locked {
		t.Fatalf("disconnected must error and not report locked: got locked=%v known=%v err=%v", locked, known, err)
	}
	if locked, known, err := parseWTSInfoEx(build(1, 0, 0xFFFFFFFF)); err != nil || known || locked {
		t.Fatalf("unknown: got locked=%v known=%v err=%v", locked, known, err)
	}
}

func TestClassifyNotificationState(t *testing.T) {
	// QUNS_NOT_PRESENT (1) fires for screensavers too; must not report busy or locked.
	if busy, reason := classifyNotificationState(1); busy || reason != "" {
		t.Fatalf("QUNS_NOT_PRESENT: got busy=%v reason=%q", busy, reason)
	}
	for _, tc := range []struct {
		state  uint32
		reason string
	}{
		{qunsBusy, "fullscreen app"},
		{qunsRunningD3DFullScrn, "fullscreen D3D app"},
		{qunsPresentationMode, "presentation mode"},
	} {
		busy, reason := classifyNotificationState(tc.state)
		if !busy || reason != tc.reason {
			t.Fatalf("state %d: got busy=%v reason=%q", tc.state, busy, reason)
		}
	}
	if busy, reason := classifyNotificationState(5); busy || reason != "" {
		t.Fatalf("QUNS_ACCEPTS_NOTIFICATIONS: got busy=%v reason=%q", busy, reason)
	}
}

func TestWindowsSamplerSmoke(t *testing.T) {
	s, err := NewSampler()
	if err != nil {
		t.Fatalf("NewSampler: %v", err)
	}
	sample, err := s.Sample(context.Background())
	if err != nil {
		t.Logf("Windows presence unavailable in this CI session: %v", err)
		return
	}
	if sample.IdleKnown && sample.Idle < 0 {
		t.Fatalf("negative idle duration: %v", sample.Idle)
	}
	t.Logf("windows presence sample: locked=%v(%v) idle=%v(%v) busy=%v(%v) reason=%q errs=%v",
		sample.Locked, sample.LockedKnown, sample.Idle, sample.IdleKnown, sample.Busy, sample.BusyKnown, sample.BusyReason, sample.ProbeErrors)
}
