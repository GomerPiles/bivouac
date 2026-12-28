package presence

import (
	"errors"
	"testing"
	"time"
)

func TestTrackerIdleTransitions(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Policy{IdleAfter: 10 * time.Minute, ResumeOnLock: true, LockGrace: 30 * time.Second})

	ev := tr.Evaluate(base, Sample{Idle: 2 * time.Minute, IdleKnown: true}, nil)
	if ev.State != StateActive || !ev.Changed || ev.Reason != "user active" {
		t.Fatalf("initial active: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(time.Minute), Sample{Idle: 9 * time.Minute, IdleKnown: true}, nil)
	if ev.State != StateActive || ev.Changed {
		t.Fatalf("still active: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(2*time.Minute), Sample{Idle: 10 * time.Minute, IdleKnown: true}, nil)
	if ev.State != StateAway || !ev.Changed || ev.Reason != "idle" {
		t.Fatalf("expected away at idle_after: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(3*time.Minute), Sample{Idle: 11 * time.Minute, IdleKnown: true}, nil)
	if ev.State != StateAway || ev.Changed {
		t.Fatalf("steady away should not mark Changed: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(4*time.Minute), Sample{Idle: time.Second, IdleKnown: true}, nil)
	if ev.State != StateActive || !ev.Changed || ev.Reason != "user active" {
		t.Fatalf("input should immediately return to active: got %+v", ev)
	}
}

func TestTrackerBusyBlocksIdleResume(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Policy{IdleAfter: 10 * time.Minute, ResumeOnLock: true, LockGrace: 0})

	ev := tr.Evaluate(base, Sample{Idle: 30 * time.Minute, IdleKnown: true, Busy: true, BusyReason: "fullscreen app"}, nil)
	if ev.State != StateActive || ev.Reason != "busy: fullscreen app" {
		t.Fatalf("busy should hold active despite long idle: got %+v", ev)
	}

	// Transition to away once no longer busy.
	ev = tr.Evaluate(base.Add(time.Second), Sample{Idle: 30 * time.Minute, IdleKnown: true}, nil)
	if ev.State != StateAway || !ev.Changed {
		t.Fatalf("clearing busy with long idle should transition to away: got %+v", ev)
	}

	// Starting a fullscreen app/presentation while unlocked pulls back to active.
	ev = tr.Evaluate(base.Add(2*time.Second), Sample{Idle: 31 * time.Minute, IdleKnown: true, Busy: true, BusyReason: "display sleep prevented"}, nil)
	if ev.State != StateActive || !ev.Changed || ev.Reason != "busy: display sleep prevented" {
		t.Fatalf("busy should interrupt away state: got %+v", ev)
	}
}

func TestTrackerLockGraceAndAutoLockStability(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Policy{IdleAfter: 10 * time.Minute, ResumeOnLock: true, LockGrace: 30 * time.Second})

	// Lock starts the grace window.
	ev := tr.Evaluate(base, Sample{Locked: true, Idle: time.Second, IdleKnown: true}, nil)
	if ev.State != StateActive || ev.Reason != "lock grace" {
		t.Fatalf("lock grace start: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(29*time.Second), Sample{Locked: true, Idle: 30 * time.Second, IdleKnown: true}, nil)
	if ev.State != StateActive || ev.Reason != "lock grace" {
		t.Fatalf("during lock grace: got %+v", ev)
	}

	// Unlock before grace completes resets the timer.
	ev = tr.Evaluate(base.Add(29*time.Second+500*time.Millisecond), Sample{Locked: false, Idle: 0, IdleKnown: true}, nil)
	if ev.State != StateActive || ev.Reason != "user active" {
		t.Fatalf("unlock during grace: got %+v", ev)
	}

	// Lock again; timer must start fresh.
	tLock := base.Add(35 * time.Second)
	ev = tr.Evaluate(tLock, Sample{Locked: true, Idle: 0, IdleKnown: true}, nil)
	if ev.State != StateActive || ev.Reason != "lock grace" {
		t.Fatalf("second lock grace start: got %+v", ev)
	}
	ev = tr.Evaluate(tLock.Add(30*time.Second), Sample{Locked: true, Idle: 30 * time.Second, IdleKnown: true}, nil)
	if ev.State != StateAway || !ev.Changed || ev.Reason != "screen locked" {
		t.Fatalf("lock grace elapsed: got %+v", ev)
	}

	// Unlock immediately returns to active.
	ev = tr.Evaluate(tLock.Add(31*time.Second), Sample{Locked: false, Idle: 0, IdleKnown: true}, nil)
	if ev.State != StateActive || !ev.Changed {
		t.Fatalf("unlock after away: got %+v", ev)
	}

	// Already away via idle -> screen auto-locks -> must stay away without bouncing.
	ev = tr.Evaluate(tLock.Add(15*time.Minute), Sample{Locked: false, Idle: 10 * time.Minute, IdleKnown: true}, nil)
	if ev.State != StateAway {
		t.Fatalf("expected away via idle: got %+v", ev)
	}
	ev = tr.Evaluate(tLock.Add(15*time.Minute+time.Second), Sample{Locked: true, Idle: 10*time.Minute + time.Second, IdleKnown: true}, nil)
	if ev.State != StateAway || ev.Changed || ev.Reason != "screen locked" {
		t.Fatalf("auto-lock while already away must stay away: got %+v", ev)
	}
}

func TestTrackerLockOnlyAndIdleOnlyPolicies(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	lockOnly := NewTracker(Policy{IdleAfter: 0, ResumeOnLock: true, LockGrace: 0})
	ev := lockOnly.Evaluate(base, Sample{Locked: false, Idle: 2 * time.Hour, IdleKnown: true}, nil)
	if ev.State != StateActive || ev.Reason != "screen unlocked" {
		t.Fatalf("lock-only should stay active while unlocked: got %+v", ev)
	}
	ev = lockOnly.Evaluate(base.Add(time.Second), Sample{Locked: true, Idle: 0, IdleKnown: true}, nil)
	if ev.State != StateAway || !ev.Changed || ev.Reason != "screen locked" {
		t.Fatalf("lock-only should resume immediately when LockGrace=0: got %+v", ev)
	}

	idleOnly := NewTracker(Policy{IdleAfter: 5 * time.Minute, ResumeOnLock: false})
	ev = idleOnly.Evaluate(base, Sample{Locked: true, Idle: time.Minute, IdleKnown: true}, nil)
	if ev.State != StateActive {
		t.Fatalf("idle-only should not resume solely on lock: got %+v", ev)
	}
	ev = idleOnly.Evaluate(base.Add(4*time.Minute), Sample{Locked: true, Idle: 5 * time.Minute, IdleKnown: true}, nil)
	if ev.State != StateAway || ev.Reason != "idle" {
		t.Fatalf("idle-only should resume once Idle >= IdleAfter: got %+v", ev)
	}
}

func TestTrackerProbeErrorGraceAndFailSafe(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	probeErr := errors.New("probe failed")

	// Startup probe error fails safe immediately (never resumes without a good sample).
	tr := NewTracker(Policy{IdleAfter: 5 * time.Minute, ResumeOnLock: true, ErrorGrace: 5 * time.Second})
	ev := tr.Evaluate(base, Sample{}, probeErr)
	if ev.State != StateActive || !ev.ErrorChanged || ev.Reason != "presence unavailable" {
		t.Fatalf("startup error must fail safe: got %+v", ev)
	}

	// Move to away on a good sample.
	ev = tr.Evaluate(base.Add(time.Second), Sample{Locked: true}, nil)
	if ev.State != StateAway || !ev.ErrorChanged {
		t.Fatalf("recovery to away: got %+v", ev)
	}

	// Transient probe error (< ErrorGrace) holds away state.
	ev = tr.Evaluate(base.Add(2*time.Second), Sample{}, probeErr)
	if ev.State != StateAway || ev.Changed || ev.ErrorChanged {
		t.Fatalf("transient error should hold away: got %+v", ev)
	}
	ev = tr.Evaluate(base.Add(6*time.Second), Sample{}, probeErr)
	if ev.State != StateAway || ev.Changed {
		t.Fatalf("still under error grace: got %+v", ev)
	}

	// Sustained error (>= ErrorGrace) fails safe back to active.
	ev = tr.Evaluate(base.Add(7*time.Second), Sample{}, probeErr)
	if ev.State != StateActive || !ev.Changed || !ev.ErrorChanged || ev.Reason != "presence unavailable" {
		t.Fatalf("sustained error must fail safe to active: got %+v", ev)
	}

	// Repeated errors stay active without re-firing ErrorChanged.
	ev = tr.Evaluate(base.Add(8*time.Second), Sample{}, probeErr)
	if ev.State != StateActive || ev.Changed || ev.ErrorChanged {
		t.Fatalf("steady error should not spam changes: got %+v", ev)
	}
}
