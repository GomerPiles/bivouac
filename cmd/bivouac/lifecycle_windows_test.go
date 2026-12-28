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

func TestLifecycleShutdownAndRestart(t *testing.T) {
	for _, action := range []string{"shutdown", "force", "restart"} {
		t.Run(action, func(t *testing.T) {
			e := env{files: control.Files{Dir: t.TempDir()}}
			if err := e.files.WriteMode(control.ModeOn); err != nil {
				t.Fatal(err)
			}
			release := fakeManager(t, e, 10)
			if err := e.files.WriteStatus(&control.Status{Mode: control.ModeStop, PID: 10, Phase: "idle"}); err != nil {
				t.Fatal(err)
			}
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
			wait := func(mode control.Mode) {
				t.Helper()
				for {
					if got, err := e.files.ReadMode(); err != nil {
						t.Fatal(err)
					} else if got == mode {
						return
					}
					select {
					case err := <-done:
						t.Fatalf("returned before %s: %v", mode, err)
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-time.After(10 * time.Millisecond):
					}
				}
			}
			if action == "force" {
				wait(control.ModeStop)
				if err := e.files.WriteStatus(&control.Status{Mode: control.ModeStop, PID: 10, Phase: "idle"}); err != nil {
					t.Fatal(err)
				}
			}
			wait(control.ModeOff)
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
				wait(control.ModeOn)
				fakeManager(t, e, 11)
				if err := e.files.WriteStatus(&control.Status{Mode: control.ModeOn, PID: 11, Phase: "polling"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestShutdownRecoveryAndRefusal(t *testing.T) {
	e := env{files: control.Files{Dir: t.TempDir()}}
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
	e := env{files: control.Files{Dir: t.TempDir()}}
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
