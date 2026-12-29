// Package presence detects interactive host use (input activity, screen lock,
// and fullscreen/display-awake activity) so the manager can pause CI while an
// operator is using the machine and resume once they step away.
package presence

import (
	"context"
	"errors"
	"strings"
	"time"
)

// ErrUnsupported reports a host OS without a presence sampler implementation.
var ErrUnsupported = errors.New("host presence detection is not implemented on this OS")

// Sample is one point-in-time observation of interactive host use.
// Each signal carries a *Known flag so partial probe failures never appear as
// false "unlocked" or "not busy" readings.
type Sample struct {
	// Locked reports whether the interactive console session or screen is locked,
	// when LockedKnown is true.
	Locked      bool
	LockedKnown bool
	// Idle is the duration since the last keyboard or pointer input, when IdleKnown is true.
	Idle      time.Duration
	IdleKnown bool
	// Busy reports non-input interactive use while unlocked (such as a fullscreen
	// app/game, presentation mode, display-sleep assertion, or another user on
	// the physical console), when BusyKnown is true.
	Busy       bool
	BusyKnown  bool
	BusyReason string
	// ProbeErrors records any degraded sub-probes during this sample.
	ProbeErrors []string
}

// Sampler reads the host's current interactive presence state.
type Sampler interface {
	Sample(ctx context.Context) (Sample, error)
}

// State is the evaluated interactive presence of the host.
type State string

const (
	// StateActive means positive evidence of interactive host use (unlocked and
	// active, or busy). When operator mode is on, this applies on_active (drain or stop).
	StateActive State = "active"
	// StatePending means admission is held without positive evidence that the
	// user returned (initializing, lock grace, or sustained probe failure).
	// It pauses new admissions (drain) and never cancels adopted/running jobs.
	StatePending State = "pending"
	// StateAway means the host is proven locked or idle long enough to accept CI jobs.
	StateAway State = "away"
)

// DefaultErrorGrace is how long consecutive probe failures are tolerated before
// an away host fails safe back to holding admission.
const DefaultErrorGrace = 5 * time.Second

// Policy configures how samples map to StateActive, StatePending, and StateAway.
type Policy struct {
	// IdleAfter is the input-inactivity duration before resuming while unlocked.
	// Zero disables idle-timer resume (lock-only).
	IdleAfter time.Duration
	// ResumeOnLock treats a locked screen/session as away after LockGrace.
	ResumeOnLock bool
	// LockGrace delays resume after lock to avoid thrashing on brief lock/unlock.
	LockGrace time.Duration
	// ErrorGrace bounds transient probe errors while already away. Zero uses DefaultErrorGrace.
	ErrorGrace time.Duration
}

// MissingSignals reports which signals required by Policy are unknown in s.
func (p Policy) MissingSignals(s Sample) []string {
	var missing []string
	if p.ResumeOnLock && !s.LockedKnown {
		missing = append(missing, "lock state")
	}
	if p.IdleAfter > 0 {
		if !s.IdleKnown {
			missing = append(missing, "input idle time")
		}
		if !s.BusyKnown {
			missing = append(missing, "busy/fullscreen state")
		}
	}
	return missing
}

// Evaluation is the result of applying one sample to a Tracker.
type Evaluation struct {
	State        State
	Reason       string
	Changed      bool
	ErrorChanged bool
	Err          error
	Sample       Sample
}

// Tracker turns periodic presence samples into stable active/pending/away
// transitions. It is not safe for concurrent use; the manager's control loop
// owns it.
type Tracker struct {
	policy      Policy
	initialized bool
	hasSample   bool
	state       State
	reason      string
	lockedSince time.Time
	errSince    time.Time
	inError     bool
}

// NewTracker constructs a tracker starting fail-safe in StatePending (holds
// new admissions until the first sample arrives without cancelling adopted jobs).
func NewTracker(p Policy) *Tracker {
	if p.ErrorGrace <= 0 {
		p.ErrorGrace = DefaultErrorGrace
	}
	return &Tracker{policy: p, state: StatePending, reason: "initializing"}
}

// Evaluate applies one sample (or probe error) at now and returns the resulting state.
func (t *Tracker) Evaluate(now time.Time, s Sample, err error) Evaluation {
	if err != nil {
		return t.applyError(now, s, err)
	}
	nextState, nextReason, degraded := t.classify(now, s)
	if degraded != nil {
		return t.applyError(now, s, degraded)
	}

	prevState := t.state
	prevInError := t.inError
	t.hasSample = true
	t.errSince = time.Time{}
	t.inError = false
	t.state = nextState
	t.reason = nextReason
	changed := !t.initialized || t.state != prevState
	t.initialized = true
	return Evaluation{
		State:        t.state,
		Reason:       t.reason,
		Changed:      changed,
		ErrorChanged: prevInError,
		Sample:       s,
	}
}

func (t *Tracker) applyError(now time.Time, s Sample, err error) Evaluation {
	prevState := t.state
	prevInError := t.inError
	if t.errSince.IsZero() {
		t.errSince = now
	}
	// Never resume before the first successful sample; once away, tolerate
	// brief transient blips up to ErrorGrace before failing safe to pending.
	if !t.hasSample || now.Sub(t.errSince) >= t.policy.ErrorGrace {
		t.state = StatePending
		t.reason = "presence unavailable"
		t.lockedSince = time.Time{}
		t.inError = true
	}
	changed := !t.initialized || t.state != prevState
	t.initialized = true
	return Evaluation{
		State:        t.state,
		Reason:       t.reason,
		Changed:      changed,
		ErrorChanged: t.inError && !prevInError,
		Err:          err,
		Sample:       s,
	}
}

func (t *Tracker) classify(now time.Time, s Sample) (State, string, error) {
	if t.policy.ResumeOnLock && s.LockedKnown && s.Locked {
		if t.lockedSince.IsZero() {
			t.lockedSince = now
		}
		// If already away (e.g. idle screen auto-locked), stay away without
		// bouncing through LockGrace and interrupting active CI work.
		if t.state == StateAway || now.Sub(t.lockedSince) >= t.policy.LockGrace {
			return StateAway, "screen locked", nil
		}
		// Hold new admissions during lock grace without reporting StateActive,
		// so on_active="stop" never cancels an adopted job while locked.
		return StatePending, "lock grace", nil
	}

	t.lockedSince = time.Time{}

	if (!s.LockedKnown || !s.Locked) && s.BusyKnown && s.Busy {
		if s.BusyReason != "" {
			return StateActive, "busy: " + s.BusyReason, nil
		}
		return StateActive, "busy", nil
	}

	if t.policy.IdleAfter > 0 {
		if s.IdleKnown && s.Idle < t.policy.IdleAfter {
			return StateActive, "user active", nil
		}
		if s.IdleKnown && s.Idle >= t.policy.IdleAfter {
			if !s.BusyKnown {
				return "", "", errors.New("busy/fullscreen state unavailable: " + strings.Join(s.ProbeErrors, "; "))
			}
			return StateAway, "idle", nil
		}
		// Idle time is unknown despite idle_after > 0.
		if len(s.ProbeErrors) > 0 {
			return "", "", errors.New("input idle time unavailable: " + strings.Join(s.ProbeErrors, "; "))
		}
		return "", "", errors.New("input idle time unavailable")
	}

	// Lock-only policy (IdleAfter == 0, ResumeOnLock == true).
	if s.LockedKnown && !s.Locked {
		return StateActive, "screen unlocked", nil
	}
	if len(s.ProbeErrors) > 0 {
		return "", "", errors.New("lock state unavailable: " + strings.Join(s.ProbeErrors, "; "))
	}
	return "", "", errors.New("lock state unavailable")
}
