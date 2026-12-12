//go:build windows

package imagefactory

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPrepareUntilExit(t *testing.T) {
	for _, test := range []struct {
		name    string
		exitErr error
	}{{"powered off", nil}, {"observation failed", errors.New("private native output")}} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := prepareUntilExit(ctx, func(context.Context) error { return test.exitErr }, func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
			if err == nil || ctx.Err() != nil || strings.Contains(err.Error(), "private native output") {
				t.Fatal("early exit did not cancel preparation safely")
			}
		})
	}
	for _, prepareErr := range []error{nil, errors.New("fixture preparation failure")} {
		joined := false
		err := prepareUntilExit(t.Context(), func(ctx context.Context) error { <-ctx.Done(); joined = true; return ctx.Err() }, func(context.Context) error { return prepareErr })
		if !joined || !errors.Is(err, prepareErr) {
			t.Fatal("exit watcher not joined")
		}
	}
}

func TestEarlyExitOfflineDiagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := prepareUntilExit(ctx, func(context.Context) error { return nil }, func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	if err == nil {
		t.Fatal("early poweroff succeeded")
	}
	r := &record{NativeAttempted: true, BuildID: strings.Repeat("a", 32), Workspace: `D:\Images\.builds\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`}
	absent, inspected, removed := false, false, false
	cleanupErr := cleanupOwned(func() error { return errors.New("already stopped") }, func() error { absent = true; return nil }, func() error {
		if !absent {
			t.Fatal("inspection before native absence")
		}
		facts, e := inspectOwned(ctx, testConfig(), r, true, func(_ context.Context, _ string, input any, _ bool) ([]byte, error) {
			if input.(map[string]string)["mode"] != "setup" {
				t.Fatal("not setup inspection")
			}
			inspected = true
			return json.Marshal(Inspection{GuestSetupStep: 35, GuestSetupFailed: true, GuestSetupVideo: &SetupVideoStatus{NodeCount: 1, ProblemCode: 22}})
		})
		if e != nil {
			return e
		}
		err = errors.Join(err, r.setupFailure(facts))
		return nil
	}, func() error { removed = true; return nil })
	if cleanupErr != nil || !inspected || !removed || !r.GuestSetupFailed || !strings.Contains(err.Error(), "problem=22") {
		t.Fatal("early exit lost offline setup facts or cleanup")
	}
}
