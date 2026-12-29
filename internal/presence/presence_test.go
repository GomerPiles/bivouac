package presence

import (
	"errors"
	"testing"
	"time"
)

func fullSample(locked bool, idle time.Duration) Sample {
	return Sample{
		Locked:      locked,
		LockedKnown: true,
		Idle:        idle,
		IdleKnown:   true,
		BusyKnown:   true,
	}
}

func TestTrackerIdleTransitions(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Policy{IdleAfter: 10 * time.Minute, ResumeOnLock: true, LockGrace: 30 * time.Second})

	ev := tr.Evaluate(base, fullSample(false, 2*time.Minute), nil)
	if ev.State != StateActive || !ev.Changed || ev.Reason != "user active" {
		t.Fatalf("initial active: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(time.Minute), fullSample(false, 9*time.Minute), nil)
	if ev.State != StateActive || ev.Changed {
		t.Fatalf("still active: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(2*time.Minute), fullSample(false, 10*time.Minute), nil)
	if ev.State != StateAway || !ev.Changed || ev.Reason != "idle" {
		t.Fatalf("expected away at idle_after: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(3*time.Minute), fullSample(false, 11*time.Minute), nil)
	if ev.State != StateAway || ev.Changed {
		t.Fatalf("steady away should not mark Changed: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(4*time.Minute), fullSample(false, time.Second), nil)
	if ev.State != StateActive || !ev.Changed || ev.Reason != "user active" {
		t.Fatalf("input should immediately return to active: got %+v", ev)
	}
}

func TestTrackerBusyBlocksIdleResume(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Policy{IdleAfter: 10 * time.Minute, ResumeOnLock: true, LockGrace: 0})

	busy := fullSample(false, 30*time.Minute)
	busy.Busy = true
	busy.BusyReason = "fullscreen app"
	ev := tr.Evaluate(base, busy, nil)
	if ev.State != StateActive || ev.Reason != "busy: fullscreen app" {
		t.Fatalf("busy should hold active despite long idle: got %+v", ev)
	}

	// Transition to away once no longer busy.
	ev = tr.Evaluate(base.Add(time.Second), fullSample(false, 30*time.Minute), nil)
	if ev.State != StateAway || !ev.Changed {
		t.Fatalf("clearing busy with long idle should transition to away: got %+v", ev)
	}

	// Starting a fullscreen app/presentation while unlocked pulls back to active.
	busy2 := fullSample(false, 31*time.Minute)
	busy2.Busy = true
	busy2.BusyReason = "display sleep prevented"
	ev = tr.Evaluate(base.Add(2*time.Second), busy2, nil)
	if ev.State != StateActive || !ev.Changed || ev.Reason != "busy: display sleep prevented" {
		t.Fatalf("busy should interrupt away state: got %+v", ev)
	}
}

func TestTrackerLockGraceIsPendingAndAutoLockStaysAway(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Policy{IdleAfter: 10 * time.Minute, ResumeOnLock: true, LockGrace: 30 * time.Second})

	// Lock starts the grace window in StatePending (not StateActive, so
	// on_active="stop" never cancels an adopted job on an already-locked host).
	ev := tr.Evaluate(base, fullSample(true, time.Second), nil)
	if ev.State != StatePending || ev.Reason != "lock grace" {
		t.Fatalf("lock grace start: got %+v", ev)
	}

	ev = tr.Evaluate(base.Add(29*time.Second), fullSample(true, 30*time.Second), nil)
	if ev.State != StatePending || ev.Reason != "lock grace" {
		t.Fatalf("during lock grace: got %+v", ev)
	}

	// Unlock before grace completes returns to StateActive and resets the timer.
	ev = tr.Evaluate(base.Add(29*time.Second+500*time.Millisecond), fullSample(false, 0), nil)
	if ev.State != StateActive || ev.Reason != "user active" {
		t.Fatalf("unlock during grace: got %+v", ev)
	}

	// Lock again; timer must start fresh.
	tLock := base.Add(35 * time.Second)
	ev = tr.Evaluate(tLock, fullSample(true, 0), nil)
	if ev.State != StatePending || ev.Reason != "lock grace" {
		t.Fatalf("second lock grace start: got %+v", ev)
	}
	ev = tr.Evaluate(tLock.Add(30*time.Second), fullSample(true, 30*time.Second), nil)
	if ev.State != StateAway || !ev.Changed || ev.Reason != "screen locked" {
		t.Fatalf("lock grace elapsed: got %+v", ev)
	}

	// Unlock immediately returns to active.
	ev = tr.Evaluate(tLock.Add(31*time.Second), fullSample(false, 0), nil)
	if ev.State != StateActive || !ev.Changed {
		t.Fatalf("unlock after away: got %+v", ev)
	}

	// Already away via idle -> screen auto-locks -> must stay away without bouncing.
	ev = tr.Evaluate(tLock.Add(15*time.Minute), fullSample(false, 10*time.Minute), nil)
	if ev.State != StateAway {
		t.Fatalf("expected away via idle: got %+v", ev)
	}
	ev = tr.Evaluate(tLock.Add(15*time.Minute+time.Second), fullSample(true, 10*time.Minute+time.Second), nil)
	if ev.State != StateAway || ev.Changed || ev.Reason != "screen locked" {
		t.Fatalf("auto-lock while already away must stay away: got %+v", ev)
	}
}

func TestTrackerLockOnlyAndIdleOnlyPolicies(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	lockOnly := NewTracker(Policy{IdleAfter: 0, ResumeOnLock: true, LockGrace: 0})
	ev := lockOnly.Evaluate(base, fullSample(false, 2*time.Hour), nil)
	if ev.State != StateActive || ev.Reason != "screen unlocked" {
		t.Fatalf("lock-only should stay active while unlocked: got %+v", ev)
	}
	ev = lockOnly.Evaluate(base.Add(time.Second), fullSample(true, 0), nil)
	if ev.State != StateAway || !ev.Changed || ev.Reason != "screen locked" {
		t.Fatalf("lock-only should resume immediately when LockGrace=0: got %+v", ev)
	}

	idleOnly := NewTracker(Policy{IdleAfter: 5 * time.Minute, ResumeOnLock: false})
	ev = idleOnly.Evaluate(base, fullSample(true, time.Minute), nil)
	if ev.State != StateActive {
		t.Fatalf("idle-only should not resume solely on lock: got %+v", ev)
	}
	ev = idleOnly.Evaluate(base.Add(4*time.Minute), fullSample(true, 5*time.Minute), nil)
	if ev.State != StateAway || ev.Reason != "idle" {
		t.Fatalf("idle-only should resume once Idle >= IdleAfter: got %+v", ev)
	}
}

func TestTrackerPartialProbeFailuresUseErrorGrace(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	// Idle policy: unknown busy state with long idle must NOT resume, and must
	// go through the error-grace path.
	tr := NewTracker(Policy{IdleAfter: 10 * time.Minute, ResumeOnLock: true, ErrorGrace: 5 * time.Second})
	ev := tr.Evaluate(base, Sample{
		Locked: false, LockedKnown: true,
		Idle: 20 * time.Minute, IdleKnown: true,
		BusyKnown:   false,
		ProbeErrors: []string{"SHQueryUserNotificationState failed"},
	}, nil)
	if ev.State != StatePending || !ev.ErrorChanged || ev.Err == nil || ev.Reason != "presence unavailable" {
		t.Fatalf("missing busy signal on startup must fail safe: got %+v", ev)
	}

	// Recover to away via lock (does not require BusyKnown).
	ev = tr.Evaluate(base.Add(time.Second), Sample{Locked: true, LockedKnown: true}, nil)
	if ev.State != StateAway || !ev.ErrorChanged {
		t.Fatalf("lock should still succeed when locked is positively known: got %+v", ev)
	}

	// Now unlocked with long idle and missing BusyKnown: transient grace holds
	// away for < ErrorGrace, then fails safe to StatePending.
	degraded := Sample{Locked: false, LockedKnown: true, Idle: 20 * time.Minute, IdleKnown: true, BusyKnown: false}
	ev = tr.Evaluate(base.Add(2*time.Second), degraded, nil)
	if ev.State != StateAway || ev.ErrorChanged {
		t.Fatalf("transient missing busy should stay within grace: got %+v", ev)
	}
	ev = tr.Evaluate(base.Add(7*time.Second), degraded, nil)
	if ev.State != StatePending || !ev.Changed || !ev.ErrorChanged || ev.Err == nil {
		t.Fatalf("sustained missing busy must fail safe to pending: got %+v", ev)
	}

	// Lock-only policy with unknown lock state fails safe (never resumes).
	lockOnly := NewTracker(Policy{IdleAfter: 0, ResumeOnLock: true, ErrorGrace: 5 * time.Second})
	ev = lockOnly.Evaluate(base, Sample{LockedKnown: false, IdleKnown: true, Idle: time.Hour, BusyKnown: true}, nil)
	if ev.State != StatePending || !ev.ErrorChanged || ev.Err == nil {
		t.Fatalf("lock-only with unknown lock must fail safe: got %+v", ev)
	}
}

func TestPolicyMissingSignals(t *testing.T) {
	both := Policy{IdleAfter: 10 * time.Minute, ResumeOnLock: true}
	if missing := both.MissingSignals(fullSample(false, 0)); len(missing) != 0 {
		t.Fatalf("unexpected missing signals: %v", missing)
	}
	if missing := both.MissingSignals(Sample{LockedKnown: true, IdleKnown: true, BusyKnown: false}); len(missing) != 1 || missing[0] != "busy/fullscreen state" {
		t.Fatalf("missing busy: got %v", missing)
	}
	lockOnly := Policy{IdleAfter: 0, ResumeOnLock: true}
	if missing := lockOnly.MissingSignals(Sample{LockedKnown: true}); len(missing) != 0 {
		t.Fatalf("lock-only should only require lock state: got %v", missing)
	}
	if missing := lockOnly.MissingSignals(Sample{LockedKnown: false, IdleKnown: true, BusyKnown: true}); len(missing) != 1 || missing[0] != "lock state" {
		t.Fatalf("lock-only missing lock: got %v", missing)
	}
}

func TestTrackerProbeErrorGraceAndFailSafe(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	probeErr := errors.New("probe failed")

	// Startup probe error fails safe immediately (never resumes without a good sample).
	tr := NewTracker(Policy{IdleAfter: 5 * time.Minute, ResumeOnLock: true, ErrorGrace: 5 * time.Second})
	ev := tr.Evaluate(base, Sample{}, probeErr)
	if ev.State != StatePending || !ev.ErrorChanged || ev.Reason != "presence unavailable" {
		t.Fatalf("startup error must fail safe to pending: got %+v", ev)
	}

	// Move to away on a good sample.
	ev = tr.Evaluate(base.Add(time.Second), fullSample(true, 0), nil)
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

	// Sustained error (>= ErrorGrace) fails safe back to pending (never triggers stop).
	ev = tr.Evaluate(base.Add(7*time.Second), Sample{}, probeErr)
	if ev.State != StatePending || !ev.Changed || !ev.ErrorChanged || ev.Reason != "presence unavailable" {
		t.Fatalf("sustained error must fail safe to pending: got %+v", ev)
	}

	// Repeated errors stay pending without re-firing ErrorChanged.
	ev = tr.Evaluate(base.Add(8*time.Second), Sample{}, probeErr)
	if ev.State != StatePending || ev.Changed || ev.ErrorChanged {
		t.Fatalf("steady error should not spam changes: got %+v", ev)
	}
}
