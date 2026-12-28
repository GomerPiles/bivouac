package manager

import (
	"context"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/state"
)

func TestForceDuringShutdown(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Budget.ReadyTimeout.Duration = time.Minute })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	h.setMode(control.ModeOn)
	done := h.run(ctx)
	h.gh.Push(&github.Message{MessageID: 1, Statistics: &github.Statistics{TotalAssignedJobs: 1}})
	h.eventually("guest booting", func() bool { return h.instanceNamed(state.PhaseBooting) != nil })
	command, err := h.files.AcquireLifecycle(ctx, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = command.Release() }()
	h.setMode(control.ModeOff)
	h.eventually("draining", func() bool { return h.m.Phase() == "draining" })
	signal, err := h.files.RequestForce(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signal.Release() }()
	select {
	case err := <-done:
		if err != nil || ctx.Err() != nil {
			t.Fatal(err, ctx.Err())
		}
	case <-ctx.Done():
		t.Fatal("force blocked behind shutdown")
	}
	if len(h.fp.Names()) != 0 || len(h.store.List()) != 0 {
		t.Fatal("manager exited before guest cleanup")
	}
}
