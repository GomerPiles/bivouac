package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/state"
)

func newLifecycleTestEnv(t *testing.T) env {
	t.Helper()
	return env{
		files: control.Files{Dir: t.TempDir()},
		wake:  func() (bool, error) { return true, nil },
	}
}

func fakeManager(t *testing.T, e env, pid int) func() {
	t.Helper()
	lock, err := e.files.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	release := func() {
		if lock != nil {
			if err := errors.Join(e.files.RemovePID(), lock.Release()); err != nil {
				t.Error(err)
			}
			lock = nil
		}
	}
	t.Cleanup(release)
	if err := e.files.WritePID(pid); err != nil {
		t.Fatal(err)
	}
	return release
}

func waitLifecycleMode(t *testing.T, ctx context.Context, e env, want control.Mode, done <-chan error) {
	t.Helper()
	for {
		if got, err := e.files.ReadMode(); err != nil {
			t.Fatal(err)
		} else if got == want {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("returned before %s: %v", want, err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestLifecycleShutdownAndRestart(t *testing.T) {
	for _, action := range []string{"shutdown", "force", "restart"} {
		t.Run(action, func(t *testing.T) {
			e := newLifecycleTestEnv(t)
			if err := e.files.WriteMode(control.ModeOn); err != nil {
				t.Fatal(err)
			}
			release := fakeManager(t, e, 10)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			done := make(chan error, 1)
			launched := make(chan struct{}, 1)
			prepare := func(context.Context) (backgroundLaunch, error) {
				if action != "restart" {
					return nil, errors.New("unexpected launch preparation")
				}
				return func(context.Context) error { launched <- struct{}{}; return nil }, nil
			}
			go func() {
				cmd := action
				if cmd == "force" {
					cmd = "shutdown"
				}
				done <- e.manage(ctx, cmd, action == "force", prepare)
			}()
			waitLifecycleMode(t, ctx, e, control.ModeOff, done)
			if force, err := e.files.ForceRequested(); err != nil || force != (action == "force") {
				t.Fatalf("force during shutdown = %v, %v", force, err)
			}
			if err := e.files.WriteStatus(&control.Status{Mode: control.ModeOff, PID: 10, Phase: "exiting"}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-launched:
				t.Fatal("replacement started before lock release")
			case err := <-done:
				t.Fatal("exited before lock release", err)
			case <-time.After(550 * time.Millisecond):
			}
			release()
			if action == "restart" {
				select {
				case <-launched:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				waitLifecycleMode(t, ctx, e, control.ModeOn, done)
				fakeManager(t, e, 11)
				if err := e.files.WriteStatus(&control.Status{Mode: control.ModeOn, PID: 11, Phase: "polling"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if force, err := e.files.ForceRequested(); err != nil || force {
				t.Fatalf("force after shutdown = %v, %v", force, err)
			}
		})
	}
}

func TestStartDuringShutdown(t *testing.T) {
	for _, phase := range []string{"draining", "exiting", "interrupted", "retained"} {
		t.Run(phase, func(t *testing.T) {
			e := newLifecycleTestEnv(t)
			if err := e.files.WriteMode(control.ModeOn); err != nil {
				t.Fatal(err)
			}
			release := fakeManager(t, e, 10)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			stopCtx, interrupt := context.WithCancel(ctx)
			defer interrupt()
			stopped := make(chan error, 1)
			launched := make(chan struct{}, 1)
			prepare := func(ctx context.Context) (backgroundLaunch, error) {
				if e.files.Alive() {
					return nil, errors.New("replacement prepared before shutdown")
				}
				return func(context.Context) error { launched <- struct{}{}; return nil }, ctx.Err()
			}
			go func() { stopped <- e.manage(stopCtx, "shutdown", false, prepare) }()
			waitLifecycleMode(t, ctx, e, control.ModeOff, stopped)
			status := &control.Status{Mode: control.ModeOff, PID: 10, Phase: "exiting"}
			if phase == "draining" {
				status.Phase = "draining"
				status.Guests = []control.Guest{{Instance: "active", Phase: state.PhaseRunning}}
			}
			if err := e.files.WriteStatus(status); err != nil {
				t.Fatal(err)
			}
			if phase == "retained" {
				store, err := state.Open(e.files.Dir, func() string { return "test" })
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Put(&state.Instance{ID: "one"}); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "interrupted" {
				interrupt()
				if err := <-stopped; !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			}

			started := make(chan error, 1)
			go func() { started <- e.manage(ctx, "start", false, prepare) }()
			select {
			case <-launched:
				t.Fatal("replacement started before lock release")
			case err := <-started:
				t.Fatal("start returned before lock release", err)
			case <-time.After(550 * time.Millisecond):
			}
			if mode, err := e.files.ReadMode(); err != nil || mode != control.ModeOff {
				t.Fatal("shutdown interrupted", mode, err)
			}
			if phase == "draining" {
				if err := e.files.WriteStatus(&control.Status{Mode: control.ModeOff, PID: 10, Phase: "exiting"}); err != nil {
					t.Fatal(err)
				}
			}
			release()
			if phase == "retained" {
				for _, result := range []chan error{stopped, started} {
					if err := <-result; err == nil || !strings.Contains(err.Error(), "retained") {
						t.Fatal("expected retained guest refusal", err)
					}
				}
				return
			}
			if phase != "interrupted" {
				if err := <-stopped; err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-launched:
			case err := <-started:
				t.Fatal("missing replacement", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			fakeManager(t, e, 11)
			if err := e.files.WriteStatus(&control.Status{Mode: control.ModeOn, PID: 11, Phase: "polling"}); err != nil {
				t.Fatal(err)
			}
			if err := <-started; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStartAcceptsPresencePausedPhase(t *testing.T) {
	e := newLifecycleTestEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	launched := make(chan struct{}, 1)
	prepare := func(ctx context.Context) (backgroundLaunch, error) {
		return func(ctx context.Context) error { launched <- struct{}{}; return ctx.Err() }, ctx.Err()
	}
	done := make(chan error, 1)
	go func() { done <- e.manage(ctx, "start", false, prepare) }()
	select {
	case <-launched:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	fakeManager(t, e, 42)
	if err := e.files.WriteStatus(&control.Status{
		Mode:     control.ModeOn,
		PID:      42,
		Phase:    "paused",
		Presence: &control.PresenceStatus{State: "active", Reason: "user active", Paused: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("start should accept presence-paused phase: %v", err)
	}
}

func TestShutdownRecoveryAndRefusal(t *testing.T) {
	e := newLifecycleTestEnv(t)
	store, err := state.Open(e.files.Dir, func() string { return "test" })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(&state.Instance{ID: "one"}); err != nil {
		t.Fatal(err)
	}
	prepare := func(context.Context) (backgroundLaunch, error) {
		return func(context.Context) error {
			mode, err := e.files.ReadMode()
			if err != nil || mode != control.ModeOff {
				t.Fatal("recovery may not accept new work")
			}
			return e.files.WriteStatus(&control.Status{Mode: mode, Phase: "exiting"})
		}, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := e.manage(ctx, "restart", false, prepare); err == nil || !strings.Contains(err.Error(), "retained") {
		t.Fatal("failed to report retained guest", err)
	}
}

func TestLifecycleRefusesUnsafeRestart(t *testing.T) {
	e := newLifecycleTestEnv(t)
	fakeManager(t, e, 10)
	if err := e.files.WriteMode(control.ModeOn); err != nil {
		t.Fatal(err)
	}
	refusal := errors.New("contained shell")
	if err := e.manage(t.Context(), "restart", false, func(context.Context) (backgroundLaunch, error) {
		return nil, refusal
	}); !errors.Is(err, refusal) {
		t.Fatal(err)
	}
	if mode, err := e.files.ReadMode(); err != nil || mode != control.ModeOn {
		t.Fatal("restart changed mode before checking launch context", mode, err)
	}
}

func TestForceSupersedesRestartAndDrain(t *testing.T) {
	for _, cmd := range []string{"restart", "drain", "stop"} {
		t.Run(cmd, func(t *testing.T) {
			e := newLifecycleTestEnv(t)
			if err := e.files.WriteMode(control.ModeOn); err != nil {
				t.Fatal(err)
			}
			release := fakeManager(t, e, 42)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			prepare := func(context.Context) (backgroundLaunch, error) {
				return func(context.Context) error { return errors.New("unexpected relaunch") }, nil
			}
			done := make(chan error, 1)
			go func() { done <- e.manage(ctx, cmd, false, prepare) }()
			want := control.Mode(cmd)
			if cmd == "restart" {
				want = control.ModeOff
			}
			waitLifecycleMode(t, ctx, e, want, done)
			forced := make(chan error, 1)
			go func() { forced <- e.manage(ctx, "shutdown", true, prepare) }()
			for {
				if pending, err := e.files.ForceRequested(); err != nil {
					t.Fatal(err)
				} else if pending {
					break
				}
				if err := ctx.Err(); err != nil {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			waitLifecycleMode(t, ctx, e, control.ModeOff, forced)
			if err := e.files.WriteStatus(&control.Status{PID: 42, Mode: control.ModeOff, Phase: "exiting"}); err != nil {
				t.Fatal(err)
			}
			release()
			if err := <-done; err == nil || !strings.Contains(err.Error(), "superseded") {
				t.Fatalf("force lost priority: %v", err)
			}
			if err := <-forced; err != nil {
				t.Fatal(err)
			}
			if mode, err := e.files.ReadMode(); err != nil || mode != control.ModeOff {
				t.Fatal(mode, err)
			}
		})
	}
}

func TestNonWaitingModesSerialize(t *testing.T) {
	e := newLifecycleTestEnv(t)
	lock, err := e.files.AcquireLifecycle(t.Context(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	for _, mode := range []control.Mode{control.ModeOn, control.ModeDrain, control.ModeStop, control.ModeOff} {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		err := e.recordMode(ctx, mode)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s bypassed command lock: %v", mode, err)
		}
	}
}

func TestShutdownConfirmationBelongsToLiveManager(t *testing.T) {
	e := newLifecycleTestEnv(t)
	if err := e.files.WriteStatus(&control.Status{PID: 10, Mode: control.ModeOff, Phase: "exiting"}); err != nil {
		t.Fatal(err)
	}
	if err := e.awaitMode(t.Context(), control.ModeOff, time.Time{}, false, 11); err == nil {
		t.Fatal("accepted an old exit snapshot")
	}
	if err := e.files.WriteStatus(&control.Status{PID: 10, Mode: control.ModeOn, Phase: "polling"}); err != nil {
		t.Fatal(err)
	}
	if err := e.waitForExit(t.Context()); err != nil {
		t.Fatalf("stale status blocked a stopped manager: %v", err)
	}
}

func TestLifecycleUsesInjectedWakeWithoutSignalingExternalPID(t *testing.T) {
	woken := 0
	e := env{
		files: control.Files{Dir: t.TempDir()},
		wake: func() (bool, error) {
			woken++
			return true, nil
		},
	}
	if err := e.files.WriteMode(control.ModeOn); err != nil {
		t.Fatal(err)
	}
	release := fakeManager(t, e, 999999)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- e.manage(ctx, "shutdown", false, func(context.Context) (backgroundLaunch, error) {
			return nil, errors.New("unexpected launch")
		})
	}()
	waitLifecycleMode(t, ctx, e, control.ModeOff, done)
	if err := e.files.WriteStatus(&control.Status{PID: 999999, Mode: control.ModeOff, Phase: "exiting"}); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if woken == 0 {
		t.Fatal("expected injected wake hook to be called")
	}
}
