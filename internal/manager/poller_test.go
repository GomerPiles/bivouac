package manager

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/provider/fake"
	"github.com/GomerPiles/bivouac/internal/state"
	"github.com/actions/scaleset"
)

func TestPollCapacityIncludesActiveAndPausedRunners(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Budget.MaxInstances = 1 })
	ctx := context.Background()
	h.m.accepting.Store(true)
	if got := h.m.pollCapacity(ctx, "macos"); got != 1 {
		t.Fatalf("idle poll capacity = %d, want 1", got)
	}
	if err := h.store.Put(&state.Instance{ID: "active", Name: "bivouac-macos-active", Provider: "macos", Phase: state.PhaseRunning}); err != nil {
		t.Fatal(err)
	}
	if free, _ := h.m.capacity(ctx, "macos"); free != 0 {
		t.Fatalf("busy local capacity = %d, want 0", free)
	}
	if got := h.m.pollCapacity(ctx, "macos"); got != 1 {
		t.Fatalf("busy poll capacity = %d, want 1", got)
	}
	h.m.accepting.Store(false)
	if got := h.m.pollCapacity(ctx, "macos"); got != 1 {
		t.Fatalf("paused poll capacity = %d, want 1", got)
	}
	if err := h.store.Remove("active"); err != nil {
		t.Fatal(err)
	}
	if free, _ := h.m.capacity(ctx, "macos"); free != 0 {
		t.Fatalf("paused local capacity = %d, want 0", free)
	}
	if got := h.m.pollCapacity(ctx, "macos"); got != 1 {
		t.Fatalf("paused idle poll capacity = %d, want 1", got)
	}
}

func TestPollCapacityRespectsForeignSlots(t *testing.T) {
	h := newHarness(t, nil)
	h.fp.AddForeign("foreign")
	if got := h.m.pollCapacity(context.Background(), "macos"); got != 1 {
		t.Fatalf("poll capacity with foreign guest = %d, want 1", got)
	}
}

func TestSessionEnsuresScaleSetLabels(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		p := c.Providers["macos"]
		p.ScaleSetLabels = []string{"bivouac-lt-a", "self-hosted"}
		c.Providers["macos"] = p
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.setMode(control.ModeOn)
	done := h.run(ctx)
	want := []string{"bivouac-macos-experimental", "bivouac-lt-a", "self-hosted"}
	h.eventually("labels ensured", func() bool { return slices.Equal(h.gh.ScaleSetLabels(want[0]), want) })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// gatedLinux is a Linux vz provider whose Create waits for the test. Like the
// real provider, a guest is exempt from Apple's slot limit only once its
// clone exists.
type gatedLinux struct {
	*fake.Provider
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	proven  map[string]bool
}

func (p *gatedLinux) Capabilities() provider.Capabilities {
	c := p.Provider.Capabilities()
	c.HostLimit = 0
	return c
}

func (p *gatedLinux) Create(ctx context.Context, spec provider.Spec) error {
	select {
	case p.entered <- struct{}{}:
	default:
	}
	select {
	case <-p.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	err := p.Provider.Create(ctx, spec)
	if err == nil {
		p.mu.Lock()
		p.proven[spec.Name] = true
		p.mu.Unlock()
	}
	return err
}

func (p *gatedLinux) HostLimitExempt(name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.proven[name]
}

// Two providers receive assignments together. The macOS assignment arrives
// while the Linux clone, not yet proven Linux, holds the last Apple slot. It
// must launch once that slot frees, not when the macOS long poll next returns.
func TestAssignmentWaitingForCapacityLaunchesWithoutNextPoll(t *testing.T) {
	const linuxSet = "bivouac-linux-test"
	h := newHarness(t, func(c *config.Config) {
		mac := c.Providers["macos"]
		mac.MaxInstances = 1
		macVZ := *mac.VZ
		macVZ.HostVMLimit, macVZ.ForeignSlots = 2, 1
		mac.VZ = &macVZ
		c.Providers["macos"] = mac
	})
	mac := h.m.o.Config.Providers["macos"]
	macSet := mac.ScaleSet
	linuxCfg := mac
	linuxCfg.ScaleSet = linuxSet
	linuxVZ := *mac.VZ
	linuxVZ.GuestOS, linuxVZ.HostVMLimit, linuxVZ.ForeignSlots = "linux", 0, 0
	linuxCfg.VZ = &linuxVZ
	h.m.o.Config.Providers["linux"] = linuxCfg
	linux := &gatedLinux{Provider: fake.New("linux", "ctl-test"), entered: make(chan struct{}, 1), release: make(chan struct{}), proven: map[string]bool{}}
	h.m.o.Providers["linux"] = linux
	h.gh.SetStatisticsFor(macSet, github.Statistics{})
	h.gh.SetStatisticsFor(linuxSet, github.Statistics{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.setMode(control.ModeOn)
	done := h.run(ctx)
	h.eventually("both sessions polling", func() bool { return h.gh.Polls(macSet) > 0 && h.gh.Polls(linuxSet) > 0 })

	assigned := func() *github.Message {
		return &github.Message{MessageID: 1, JobAssignedMessages: []*scaleset.JobAssigned{github.JobAssigned(1)}, Statistics: &github.Statistics{TotalAssignedJobs: 1}}
	}
	h.gh.PushTo(linuxSet, assigned())
	select {
	case <-linux.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("linux guest never launched")
	}
	h.gh.PushTo(macSet, assigned())
	h.eventually("macOS message handled", func() bool { return h.gh.Acks(macSet) > 0 })
	if n, _ := h.m.capacity(ctx, "macos"); n != 0 {
		t.Fatalf("macOS capacity during the unproven Linux clone = %d, want 0", n)
	}
	if len(h.m.activeFor("macos")) != 0 {
		t.Fatal("macOS guest launched without capacity")
	}
	// The macOS session is in its next long poll, which the fake never ends.
	h.eventually("next macOS poll", func() bool { return h.gh.Polls(macSet) >= 2 })
	polls := h.gh.Polls(macSet)

	close(linux.release)
	h.eventually("macOS guest launched", func() bool { return len(h.m.activeFor("macos")) == 1 })
	if got := h.gh.Polls(macSet); got != polls {
		t.Fatalf("macOS polls = %d, want %d: the launch waited for a poll result", got, polls)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// pollingMacOS starts the manager in mode with the macOS scale set on its own
// fake feed, and waits for its first long poll.
func pollingMacOS(t *testing.T, h *harness, mode control.Mode, initial github.Statistics) (macSet string, stop func()) {
	t.Helper()
	macSet = h.m.o.Config.Providers["macos"].ScaleSet
	h.gh.SetStatisticsFor(macSet, initial)
	ctx, cancel := context.WithCancel(context.Background())
	h.setMode(mode)
	done := h.run(ctx)
	h.eventually("macOS polling", func() bool { return h.gh.Polls(macSet) > 0 })
	return macSet, func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func assignedJobs(n int) *github.Message {
	m := &github.Message{MessageID: 1, Statistics: &github.Statistics{TotalAssignedJobs: n}}
	for i := range n {
		m.JobAssignedMessages = append(m.JobAssignedMessages, github.JobAssigned(int64(i+1)))
	}
	return m
}

func TestSharedWindowsHostSlot(t *testing.T) {
	for _, windows := range []config.Provider{
		{Type: "hcs", ScaleSet: "bivouac-windows", HCS: &config.HCS{Image: "fixture", CPU: 2, MemoryGB: 4}},
		{Type: "winsandbox", ScaleSet: "bivouac-windows", WinSandbox: &config.WinSandbox{MemoryGB: 4}},
	} {
		t.Run(windows.Type, func(t *testing.T) { testSharedWindowsHostSlot(t, windows) })
	}
}

func testSharedWindowsHostSlot(t *testing.T, windows config.Provider) {
	for _, first := range []string{"windows", "linux", "startup-sweeps"} {
		t.Run(first, func(t *testing.T) {
			sweep := first == "startup-sweeps"
			h := newHarnessSweep(t, func(c *config.Config) {
				c.Budget.MaxInstances = 1
				c.Budget.IdleTimeout.Duration = time.Minute
				c.Providers = map[string]config.Provider{
					"windows": windows,
					"linux":   {Type: "crosvm", ScaleSet: "bivouac-linux", Crosvm: &config.Crosvm{BaselineName: "fixture", CPU: 2, MemoryGB: 4}},
				}
			}, sweep)
			guests := map[string]*fake.Provider{}
			for name, p := range h.m.o.Config.Providers {
				guests[name] = h.m.o.Providers[name].(*fake.Provider)
				h.gh.SetStatisticsFor(p.ScaleSet, github.Statistics{})
			}
			ctx, cancel := context.WithCancel(context.Background())
			h.setMode(control.ModeOn)
			done := h.run(ctx)
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			h.eventually("both sessions polling", func() bool {
				return h.gh.Polls("bivouac-windows") > 0 && h.gh.Polls("bivouac-linux") > 0
			})
			if !sweep {
				h.gh.PushTo("bivouac-"+first, assignedJobs(1))
			}
			h.eventually("first guest", func() bool { return h.instanceNamed(state.PhaseBooting) != nil })
			inst := h.instanceNamed(state.PhaseBooting)
			if inst.Sweep != sweep || (!sweep && inst.Provider != first) {
				t.Fatalf("unexpected first guest %s, sweep %t", inst.Provider, inst.Sweep)
			}
			other := "linux"
			if inst.Provider == other {
				other = "windows"
			}
			set := "bivouac-" + inst.Provider
			if sweep {
				h.gh.PushTo(set, assignedJobs(1))
			}
			h.gh.PushTo("bivouac-"+other, assignedJobs(1))
			h.eventually("both assignments handled", func() bool {
				return h.gh.Acks(set) > 0 && h.gh.Acks("bivouac-"+other) > 0
			})
			fp := guests[inst.Provider]
			fp.MarkReady(inst.Name)
			h.eventually("listening", func() bool { return h.instanceNamed(state.PhaseListening) != nil })
			// Sandbox reports running without a job ID. GitHub may bind the
			// identity later, but the guest already occupies the shared slot.
			fp.MarkJobRunning(inst.Name)
			h.eventually("running before GitHub reports the job", func() bool {
				i, ok := h.store.Get(inst.ID)
				return ok && i.Phase == state.PhaseRunning && i.Job == nil && !waitingSweep(i)
			})
			if len(h.m.activeFor(other)) != 0 || len(guests[other].CallLog()) != 0 {
				t.Fatalf("second provider launched while busy: %v", guests[other].CallLog())
			}
			h.gh.PushTo(set, &github.Message{MessageID: 2, JobStartedMessages: []*scaleset.JobStarted{github.JobStarted(1, inst.Name)}, Statistics: &github.Statistics{TotalAssignedJobs: 1, TotalRunningJobs: 1}})
			h.eventually("GitHub job bound", func() bool {
				i, ok := h.store.Get(inst.ID)
				return ok && i.Job != nil && i.Job.RequestID == 1
			})
			h.gh.PushTo(set, &github.Message{MessageID: 3, JobCompletedMessages: []*scaleset.JobCompleted{github.JobCompleted(1, inst.Name, "succeeded")}, Statistics: &github.Statistics{}})
			fp.ExitRunner(inst.Name, 0)
			// The waiting session receives no more messages.
			h.eventually("slot handed to "+other, func() bool { return len(guests[other].Names()) == 1 })
			if len(fp.Names()) != 0 {
				t.Fatal("first guest still present after handoff")
			}
		})
	}
}

// An assignment kept queued through drain launches when on resumes, without
// waiting for the next poll result.
func TestModeOnServesAssignmentQueuedInDrain(t *testing.T) {
	h := newHarness(t, nil)
	macSet, stop := pollingMacOS(t, h, control.ModeDrain, github.Statistics{})
	defer stop()
	h.gh.PushTo(macSet, assignedJobs(1))
	h.eventually("next macOS poll", func() bool { return h.gh.Acks(macSet) > 0 && h.gh.Polls(macSet) >= 2 })
	if n := len(h.m.activeFor("macos")); n != 0 {
		t.Fatalf("drain launched %d guests", n)
	}
	polls := h.gh.Polls(macSet)
	h.setMode(control.ModeOn)
	h.eventually("macOS guest launched", func() bool { return len(h.m.activeFor("macos")) == 1 })
	if got := h.gh.Polls(macSet); got != polls {
		t.Fatalf("macOS polls = %d, want %d: the launch waited for a poll result", got, polls)
	}
}

type failingCreate struct {
	*fake.Provider
	creates atomic.Int32
}

func (p *failingCreate) Create(context.Context, provider.Spec) error {
	p.creates.Add(1)
	return errors.New("fixture create failure")
}

// A guest that fails to create releases its slot, which wakes the poller.
// Its unserved assignment must not relaunch in step with each failure.
func TestFailedLaunchDoesNotRetryOnEveryWake(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		p := c.Providers["macos"]
		p.MaxInstances = 1
		c.Providers["macos"] = p
	})
	failing := &failingCreate{Provider: h.fp}
	h.m.o.Providers["macos"] = failing
	macSet, stop := pollingMacOS(t, h, control.ModeOn, github.Statistics{})
	defer stop()
	h.gh.PushTo(macSet, assignedJobs(2))
	h.eventually("failed guest removed", func() bool { return failing.creates.Load() > 0 && len(h.m.activeFor("macos")) == 0 })
	time.Sleep(300 * time.Millisecond)
	if n := failing.creates.Load(); n != 1 {
		t.Fatalf("creates = %d, want 1 until the next poll result", n)
	}
}

// Wakes serve only the demand the last converge left unserved. Cached
// statistics still count a job whose guest finished and is gone.
func TestWakeDoesNotRecountFinishedJobs(t *testing.T) {
	h := newHarness(t, nil)
	h.m.accepting.Store(true)
	ctx := context.Background()
	if err := h.store.Put(&state.Instance{ID: "done", Name: "bivouac-macos-done", Provider: "macos", Phase: state.PhaseRunning}); err != nil {
		t.Fatal(err)
	}
	p := &poller{name: "macos", assigned: map[int64]bool{}}
	h.m.converge(ctx, nil, p, 100, &github.Statistics{TotalAssignedJobs: 1, TotalRunningJobs: 1}, nil)
	if p.unserved != 0 {
		t.Fatalf("unserved = %d, want 0", p.unserved)
	}
	if err := h.store.Remove("done"); err != nil {
		t.Fatal(err)
	}
	h.m.serveUnserved(ctx, p, 100, func() bool { return false })
	if n := len(h.m.activeFor("macos")); n != 0 {
		t.Fatalf("wake launched %d guests for a finished job", n)
	}
}

func (h *harness) guests() (sweeps, assigned []*state.Instance) {
	for _, inst := range h.m.activeFor("macos") {
		if inst.Sweep {
			sweeps = append(sweeps, inst)
		} else {
			assigned = append(assigned, inst)
		}
	}
	return sweeps, assigned
}

// The session-open sweep is the guest for the only assignment. When the
// guest reports that job before JobStarted arrives, no second guest starts.
func TestSweepServingAssignmentIsNotRelaunched(t *testing.T) {
	h := newHarnessSweep(t, nil, true)
	_, stop := pollingMacOS(t, h, control.ModeOn, github.Statistics{TotalAssignedJobs: 1})
	defer stop()
	h.eventually("sweep launched", func() bool { s, _ := h.guests(); return len(s) == 1 })
	sweeps, _ := h.guests()
	h.m.observeJob(sweeps[0], &provider.RunnerJob{Repository: "owner/repo", RunID: 1, Name: "job"})
	time.Sleep(300 * time.Millisecond)
	if _, assigned := h.guests(); len(assigned) != 0 {
		t.Fatalf("launched %d guests for an assignment the sweep took", len(assigned))
	}
}

// A sweep still pending from session open in drain starts when on resumes.
func TestModeOnStartsPendingSweep(t *testing.T) {
	h := newHarnessSweep(t, nil, true)
	macSet, stop := pollingMacOS(t, h, control.ModeDrain, github.Statistics{TotalAssignedJobs: 1})
	defer stop()
	time.Sleep(100 * time.Millisecond)
	if n := len(h.m.activeFor("macos")); n != 0 {
		t.Fatalf("drain launched %d guests", n)
	}
	polls := h.gh.Polls(macSet)
	h.setMode(control.ModeOn)
	h.eventually("sweep launched", func() bool { s, _ := h.guests(); return len(s) == 1 })
	if got := h.gh.Polls(macSet); got != polls {
		t.Fatalf("macOS polls = %d, want %d: the sweep waited for a poll result", got, polls)
	}
}

// A sweep that exits without a reported job may still have run the assigned
// job, so a wake must not replace it; fresh statistics decide.
func TestSweepExitWaitsForPollResult(t *testing.T) {
	h := newHarnessSweep(t, nil, true)
	macSet, stop := pollingMacOS(t, h, control.ModeOn, github.Statistics{TotalAssignedJobs: 1})
	defer stop()
	h.eventually("sweep launched", func() bool { s, _ := h.guests(); return len(s) == 1 })
	// A poll result while the sweep waits counts it as the guest.
	h.gh.PushTo(macSet, &github.Message{MessageID: 1, Statistics: &github.Statistics{TotalAssignedJobs: 1}})
	h.eventually("next macOS poll", func() bool { return h.gh.Acks(macSet) > 0 && h.gh.Polls(macSet) >= 2 })
	sweeps, _ := h.guests()
	h.m.stopRun(sweeps[0].ID)
	h.eventually("sweep gone", func() bool { s, _ := h.guests(); return len(s) == 0 })
	time.Sleep(300 * time.Millisecond)
	if _, assigned := h.guests(); len(assigned) != 0 {
		t.Fatalf("a wake replaced the exited sweep with %d guests", len(assigned))
	}
	h.gh.PushTo(macSet, &github.Message{MessageID: 2, Statistics: &github.Statistics{TotalAssignedJobs: 1}})
	h.eventually("guest for the still-assigned job", func() bool { _, a := h.guests(); return len(a) == 1 })
}

// A ready poll result supersedes the saved count, even when it arrives
// while the wake checks capacity.
func TestWakeYieldsToReadyPollResult(t *testing.T) {
	h := newHarness(t, nil)
	h.m.accepting.Store(true)
	p := &poller{name: "macos", assigned: map[int64]bool{}, unserved: 1}
	h.m.serveUnserved(context.Background(), p, 100, func() bool { return true })
	if n := len(h.m.activeFor("macos")); n != 0 {
		t.Fatalf("wake launched %d guests past a ready poll result", n)
	}
}

// A sweep running a job, before its identity is reported, no longer holds
// back the remaining unserved assignments.
func TestRunningSweepDoesNotBlockUnserved(t *testing.T) {
	h := newHarnessSweep(t, nil, true)
	h.m.accepting.Store(true)
	if err := h.store.Put(&state.Instance{ID: "sweep", Name: "bivouac-macos-sweep", Provider: "macos", Phase: state.PhaseRunning, Sweep: true}); err != nil {
		t.Fatal(err)
	}
	p := &poller{name: "macos", assigned: map[int64]bool{}, unserved: 1}
	h.m.serveUnserved(context.Background(), p, 100, func() bool { return false })
	_, assigned := h.guests()
	h.m.cancelRuns(true)
	h.m.Wait()
	if len(assigned) != 1 {
		t.Fatalf("launched %d guests beside a running sweep, want 1", len(assigned))
	}
}
