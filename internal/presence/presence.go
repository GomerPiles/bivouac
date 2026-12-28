// Package presence detects interactive host use (input activity, screen lock,
// and fullscreen/display-awake activity) so the manager can pause CI while an
// operator is using the machine and resume once they step away.
package presence

import (
	"context"
	"errors"
	"time"
)

// ErrUnsupported reports a host OS without a presence sampler implementation.
var ErrUnsupported = errors.New("host presence detection is not implemented on this OS")

// Sample is one point-in-time observation of interactive host use.
type Sample struct {
	// Locked reports whether the interactive console session or screen is locked.
	Locked bool
	// Idle is the duration since the last keyboard or pointer input, when IdleKnown is true.
	Idle      time.Duration
	IdleKnown bool
	// Busy reports non-input interactive use while unlocked (such as a fullscreen
	// app/game, presentation mode, or display-sleep assertion).
	Busy bool
	// BusyReason describes why Busy is true, for logs and status.
	BusyReason string
}

// Sampler reads the host's current interactive presence state.
type Sampler interface {
	Sample(ctx context.Context) (Sample, error)
}

// State is the evaluated interactive presence of the host.
type State string

const (
	// StateActive means the host is in interactive use (or presence cannot be
	// proven away) and CI should stay paused.
	StateActive State = "active"
	// StateAway means the host is locked or idle long enough to accept CI jobs.
	StateAway State = "away"
)

// DefaultErrorGrace is how long consecutive probe failures are tolerated before
// an away host fails safe back to active.
const DefaultErrorGrace = 5 * time.Second

// Policy configures how samples map to StateActive vs StateAway.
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

// Evaluation is the result of applying one sample to a Tracker.
type Evaluation struct {
	State        State
	Reason       string
	Changed      bool
	ErrorChanged bool
	Err          error
	Sample       Sample
}

// Tracker turns periodic presence samples into stable active/away transitions.
// It is not safe for concurrent use; the manager's control loop owns it.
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

// NewTracker constructs a tracker starting fail-safe in StateActive.
func NewTracker(p Policy) *Tracker {
	if p.ErrorGrace <= 0 {
		p.ErrorGrace = DefaultErrorGrace
	}
	return &Tracker{policy: p, state: StateActive, reason: "initializing"}
}

// Evaluate applies one sample (or probe error) at now and returns the resulting state.
func (t *Tracker) Evaluate(now time.Time, s Sample, err error) Evaluation {
	prevState := t.state
	prevInError := t.inError
	if err != nil {
		if t.errSince.IsZero() {
			t.errSince = now
		}
		// Never resume before the first successful sample; once away, tolerate
		// brief transient blips up to ErrorGrace before failing safe to active.
		if !t.hasSample || now.Sub(t.errSince) >= t.policy.ErrorGrace {
			t.state = StateActive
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
		}
	}

	t.hasSample = true
	t.errSince = time.Time{}
	t.inError = false

	nextState, nextReason := t.classify(now, s)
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

func (t *Tracker) classify(now time.Time, s Sample) (State, string) {
	if s.Locked && t.policy.ResumeOnLock {
		if t.lockedSince.IsZero() {
			t.lockedSince = now
		}
		// If already away (e.g. idle screen auto-locked), stay away without
		// bouncing through LockGrace and interrupting active CI work.
		if t.state == StateAway || now.Sub(t.lockedSince) >= t.policy.LockGrace {
			return StateAway, "screen locked"
		}
		return StateActive, "lock grace"
	}

	t.lockedSince = time.Time{}

	if !s.Locked && s.Busy {
		if s.BusyReason != "" {
			return StateActive, "busy: " + s.BusyReason
		}
		return StateActive, "busy"
	}

	if t.policy.IdleAfter > 0 && s.IdleKnown && s.Idle >= t.policy.IdleAfter {
		return StateAway, "idle"
	}

	if t.policy.IdleAfter == 0 {
		return StateActive, "screen unlocked"
	}
	return StateActive, "user active"
}
