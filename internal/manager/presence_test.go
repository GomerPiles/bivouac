package manager

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/presence"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/provider/fake"
	"github.com/GomerPiles/bivouac/internal/state"
)

type fakePresence struct {
	mu     sync.Mutex
	sample presence.Sample
	err    error
}

func knownSample(locked bool, idle time.Duration) presence.Sample {
	return presence.Sample{
		Locked:      locked,
		LockedKnown: true,
		Idle:        idle,
		IdleKnown:   true,
		BusyKnown:   true,
	}
}

func (f *fakePresence) set(s presence.Sample) {
	f.mu.Lock()
	f.sample, f.err = s, nil
	f.mu.Unlock()
}

func (f *fakePresence) Sample(context.Context) (presence.Sample, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sample, f.err
}

func newPresenceHarness(t *testing.T, mutate func(*config.Config), sampler presence.Sampler) *harness {
	return newPresenceHarnessOpts(t, mutate, sampler, false)
}

func newPresenceHarnessOpts(t *testing.T, mutate func(*config.Config), sampler presence.Sampler, sweep bool) *harness {
	t.Helper()
	cfg, err := config.Parse([]byte(config.Example + "\n[presence]\nenabled = true\nidle_after = \"10m\"\nlock_grace = \"0s\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Budget.MaxInstances = 2
	cfg.Budget.IdleTimeout.Duration = 400 * time.Millisecond
	cfg.Budget.ReadyTimeout.Duration = 2 * time.Second
	p := cfg.Providers["macos"]
	p.MaxInstances = 2
	p.VZ.ForeignSlots = 0
	p.VZ.CPU, p.VZ.MemoryGB = 0, 0
	cfg.Providers["macos"] = p
	if mutate != nil {
		mutate(cfg)
	}
	dir := t.TempDir()
	store, err := state.Open(dir, func() string { return "ctl-test" })
	if err != nil {
		t.Fatal(err)
	}
	providers := make(map[string]provider.Provider)
	for name := range cfg.Providers {
		providers[name] = fake.New(name, "ctl-test")
	}
	fp, _ := providers["macos"].(*fake.Provider)
	gh := github.NewFake()
	var n atomic.Int32
	wake := make(chan struct{}, 1)
	files := control.Files{Dir: dir}
	m, err := New(Options{
		Config: cfg, Store: store, Files: files, Providers: providers, GitHub: gh, JIT: gh,
		Host: hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30}, Presence: sampler,
		Log:    slog.New(slog.NewTextHandler(os.Stderr, nil)),
		LogDir: dir, DiagDir: filepath.Join(dir, "diag"), Wake: wake,
		NewID:        func() string { return fmt.Sprintf("i%d", n.Add(1)) },
		PollInterval: 20 * time.Millisecond, Tick: 20 * time.Millisecond, SurplusGrace: 100 * time.Millisecond, CleanupRetry: 20 * time.Millisecond, NoSweep: !sweep,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, m: m, fp: fp, gh: gh, files: files, store: store, wake: wake, dir: dir}
}

func TestNewRequiresPresenceSamplerWhenEnabled(t *testing.T) {
	cfg, err := config.Parse([]byte(config.Example + "\n[presence]\nenabled = true\n"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := state.Open(dir, func() string { return "ctl-test" })
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(Options{
		Config: cfg, Store: store, Files: control.Files{Dir: dir},
		Providers: map[string]provider.Provider{"macos": fake.New("macos", "ctl-test")},
		GitHub:    github.NewFake(),
		Log:       slog.New(slog.NewTextHandler(os.Stderr, nil)),
		NewID:     func() string { return "i1" },
	})
	if err == nil {
		t.Fatal("expected error when presence is enabled without a sampler")
	}
}

func TestPresenceDrainAutoPauseAndResume(t *testing.T) {
	ps := &fakePresence{sample: knownSample(false, time.Second)}
	h := newPresenceHarness(t, nil, ps)
	h.setMode(control.ModeOn)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.run(ctx)

	// Starts paused while user is active; mode stays on, capacity is 0.
	h.eventually("paused status", func() bool {
		s, _ := h.files.ReadStatus()
		return s != nil && s.Mode == control.ModeOn && s.Phase == "paused" && s.Presence != nil && s.Presence.Paused && s.Presence.State == "active" && s.Budgets.Capacity["macos"] == 0
	})
	status, err := h.files.ReadStatus()
	if err != nil || status == nil {
		t.Fatalf("read status: %v", err)
	}
	if desc := Describe(status, control.ModeOn, true); !strings.Contains(desc, "presence: active (user active) - CI paused while host is in use") {
		t.Fatalf("unexpected status description:\n%s", desc)
	}

	// Queue an assigned job while user is active: must not acquire or launch.
	h.gh.Push(&github.Message{
		MessageID:            1,
		JobAvailableMessages: []*scalesetJobAvailable{github.JobAvailable(501, "example")},
		Statistics:           &github.Statistics{TotalAvailableJobs: 1, TotalAssignedJobs: 1},
	})
	time.Sleep(100 * time.Millisecond)
	if len(h.store.List()) != 0 || len(h.gh.AcquiredIDs()) != 0 {
		t.Fatalf("launched or acquired while presence-paused: guests=%v acquired=%v", h.store.List(), h.gh.AcquiredIDs())
	}

	// User locks screen -> resumes polling and launches guest for the assigned job.
	ps.set(knownSample(true, 0))
	h.eventually("polling and booting", func() bool {
		return h.m.Phase() == "polling" && h.instanceNamed(state.PhaseBooting) != nil
	})
	inst := h.instanceNamed(state.PhaseBooting)
	h.fp.MarkReady(inst.Name)
	h.eventually("listening", func() bool { return h.instanceNamed(state.PhaseListening) != nil })
	h.gh.Push(&github.Message{
		MessageID:          2,
		JobStartedMessages: []*scalesetJobStarted{github.JobStarted(501, inst.Name)},
		Statistics:         &github.Statistics{TotalAssignedJobs: 1, TotalRunningJobs: 1},
	})
	h.fp.MarkJobRunning(inst.Name)
	h.eventually("running", func() bool { return h.instanceNamed(state.PhaseRunning) != nil })

	// User returns while job is running: on_active=drain lets job finish, then pauses.
	ps.set(knownSample(false, 0))
	h.eventually("draining on return", func() bool { return h.m.Phase() == "draining" })
	time.Sleep(80 * time.Millisecond)
	if h.instanceNamed(state.PhaseRunning) == nil {
		t.Fatal("drain mode cancelled active job prematurely")
	}

	// Job finishes -> guest disposed -> settles back to paused.
	h.gh.Push(&github.Message{
		MessageID:            3,
		JobCompletedMessages: []*scalesetJobCompleted{github.JobCompleted(501, inst.Name, "succeeded")},
		Statistics:           &github.Statistics{},
	})
	h.fp.ExitRunner(inst.Name, 0)
	h.eventually("paused after drain", func() bool {
		s, _ := h.files.ReadStatus()
		return s != nil && s.Phase == "paused" && len(h.store.List()) == 0
	})

	// Explicit manual off exits cleanly even while presence-paused.
	h.setMode(control.ModeOff)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit on mode=off while presence-paused")
	}
}

func TestPresenceStopCancelsActiveJobImmediately(t *testing.T) {
	ps := &fakePresence{sample: knownSample(true, 0)}
	h := newPresenceHarness(t, func(cfg *config.Config) {
		cfg.Presence.OnActive = config.PresenceStop
	}, ps)
	h.setMode(control.ModeOn)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.run(ctx)

	h.gh.Push(&github.Message{
		MessageID:  1,
		Statistics: &github.Statistics{TotalAssignedJobs: 1},
	})
	h.eventually("booting", func() bool { return h.instanceNamed(state.PhaseBooting) != nil })
	inst := h.instanceNamed(state.PhaseBooting)
	h.fp.MarkReady(inst.Name)
	h.eventually("listening", func() bool { return h.instanceNamed(state.PhaseListening) != nil })
	h.gh.Push(&github.Message{
		MessageID:          2,
		JobStartedMessages: []*scalesetJobStarted{github.JobStarted(502, inst.Name)},
		Statistics:         &github.Statistics{TotalAssignedJobs: 1, TotalRunningJobs: 1},
	})
	h.fp.MarkJobRunning(inst.Name)
	h.eventually("running", func() bool { return h.instanceNamed(state.PhaseRunning) != nil })

	// User unlocks -> on_active=stop immediately tears down the running guest.
	ps.set(knownSample(false, 0))
	h.eventually("torn down and paused", func() bool {
		return h.m.Phase() == "paused" && len(h.store.List()) == 0
	})

	h.setMode(control.ModeOff)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit")
	}
}

// Regression test: with on_active="stop" and nonzero lock_grace, restarting the
// controller while the screen remains locked must adopt and preserve the
// running guest during lock grace rather than cancelling it.
func TestPresenceRecoveryPreservesAdoptedJobDuringLockGrace(t *testing.T) {
	ps := &fakePresence{sample: knownSample(true, 0)}
	h := newPresenceHarness(t, func(cfg *config.Config) {
		cfg.Presence.OnActive = config.PresenceStop
		cfg.Presence.LockGrace.Duration = 0
	}, ps)
	h.setMode(control.ModeOn)

	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := h.run(ctx1)

	h.gh.Push(&github.Message{
		MessageID:  1,
		Statistics: &github.Statistics{TotalAssignedJobs: 1},
	})
	h.eventually("booting", func() bool { return h.instanceNamed(state.PhaseBooting) != nil })
	inst := h.instanceNamed(state.PhaseBooting)
	h.fp.MarkReady(inst.Name)
	h.eventually("listening", func() bool { return h.instanceNamed(state.PhaseListening) != nil })
	h.gh.Push(&github.Message{
		MessageID:          2,
		JobStartedMessages: []*scalesetJobStarted{github.JobStarted(503, inst.Name)},
		Statistics:         &github.Statistics{TotalAssignedJobs: 1, TotalRunningJobs: 1},
	})
	h.fp.MarkJobRunning(inst.Name)
	h.eventually("running", func() bool { return h.instanceNamed(state.PhaseRunning) != nil })

	// Stop the first manager via context cancellation, preserving the guest.
	cancel1()
	if err := <-done1; err != nil {
		t.Fatal(err)
	}
	if len(h.fp.Names()) != 1 {
		t.Fatalf("guest did not survive controller shutdown: %v", h.fp.Names())
	}

	// Start a fresh manager on the same state dir with a nonzero lock_grace.
	store2, err := state.Open(h.dir, func() string { return "ctl-test" })
	if err != nil {
		t.Fatal(err)
	}
	cfg2, err := config.Parse([]byte(config.Example + "\n[presence]\nenabled = true\nidle_after = \"10m\"\nlock_grace = \"300ms\"\non_active = \"stop\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg2.Providers["macos"]
	p.MaxInstances = 2
	p.VZ.ForeignSlots = 0
	p.VZ.CPU, p.VZ.MemoryGB = 0, 0
	cfg2.Providers["macos"] = p

	m2, err := New(Options{
		Config: cfg2, Store: store2, Files: h.files,
		Providers: map[string]provider.Provider{"macos": h.fp},
		GitHub:    h.gh, JIT: h.gh,
		Host: hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30}, Presence: ps,
		Log:    slog.New(slog.NewTextHandler(os.Stderr, nil)),
		LogDir: h.dir, DiagDir: filepath.Join(h.dir, "diag"),
		NewID:        func() string { return "i2" },
		PollInterval: 20 * time.Millisecond, Tick: 20 * time.Millisecond, CleanupRetry: 20 * time.Millisecond, NoSweep: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done2 := make(chan error, 1)
	go func() { done2 <- m2.Run(ctx2) }()

	// During lock_grace, status must be pending/draining and the adopted guest
	// must keep running (never cancelled by on_active="stop").
	h.eventually("lock grace draining", func() bool {
		s, _ := h.files.ReadStatus()
		return s != nil && s.Presence != nil && s.Presence.State == string(presence.StatePending) && s.Presence.Reason == "lock grace" && s.Phase == "draining"
	})
	time.Sleep(100 * time.Millisecond)
	if len(h.fp.Names()) != 1 {
		t.Fatalf("lock grace cancelled adopted running guest: %v", h.fp.Names())
	}

	// Once lock_grace completes, manager resumes polling with the guest still intact.
	h.eventually("polling after lock grace", func() bool { return m2.Phase() == "polling" })
	if len(h.fp.Names()) != 1 {
		t.Fatalf("adopted guest lost after lock grace: %v", h.fp.Names())
	}

	// Finish the adopted job cleanly.
	h.fp.ExitRunner(inst.Name, 0)
	h.eventually("adopted guest finished", func() bool { return len(store2.List()) == 0 })

	h.setMode(control.ModeOff)
	select {
	case err := <-done2:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second manager did not exit")
	}
}

// Regression test: a booting or idle scale-set sweep must not register or keep
// listening once automatic drain begins, while a sweep whose runner already
// became busy concurrently is preserved.
func TestPresenceDrainAbortsBootingAndIdleSweeps(t *testing.T) {
	ps := &fakePresence{sample: knownSample(true, 0)}
	h := newPresenceHarnessOpts(t, nil, ps, true)
	h.setMode(control.ModeOn)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.run(ctx)

	// Opening session starts a sweep with zero assigned jobs.
	h.eventually("booting sweep", func() bool {
		i := h.instanceNamed(state.PhaseBooting)
		return i != nil && i.Sweep
	})
	first := h.instanceNamed(state.PhaseBooting)

	// User returns while sweep is still booting -> automatic drain begins.
	ps.set(knownSample(false, 0))
	h.eventually("draining", func() bool { return h.m.Phase() == "draining" })
	h.fp.MarkReady(first.Name)

	// Booting sweep must tear down before registering/starting a runner.
	h.eventually("booting sweep withdrawn", func() bool {
		return h.m.Phase() == "paused" && len(h.store.List()) == 0
	})
	for _, call := range h.fp.CallLog() {
		if strings.Contains(call, "start-runner") {
			t.Fatalf("booting sweep started runner after drain began: %s", call)
		}
	}
	if h.gh.Registered(first.Name) {
		t.Fatal("booting sweep left registered runner")
	}

	// User goes away again -> restored sweep launches and reaches listening.
	ps.set(knownSample(true, 0))
	h.eventually("second sweep booting", func() bool {
		i := h.instanceNamed(state.PhaseBooting)
		return i != nil && i.Sweep && i.ID != first.ID
	})
	second := h.instanceNamed(state.PhaseBooting)
	h.fp.MarkReady(second.Name)
	h.eventually("second sweep listening", func() bool {
		i := h.instanceNamed(state.PhaseListening)
		return i != nil && i.ID == second.ID
	})

	// Simulate busy-runner rejection when user returns: must keep the runner
	// alive until GitHub accepts withdrawal.
	h.gh.SetRemoveError(errors.New("runner busy"))
	ps.set(knownSample(false, 0))
	h.eventually("draining busy sweep", func() bool { return h.m.Phase() == "draining" })
	time.Sleep(80 * time.Millisecond)
	if len(h.fp.Names()) != 1 {
		t.Fatal("withdrew sweep runner despite busy-runner rejection")
	}

	// Clear rejection -> idle sweep is withdrawn and guest disposed.
	h.gh.SetRemoveError(nil)
	h.eventually("idle sweep withdrawn", func() bool {
		return h.m.Phase() == "paused" && len(h.store.List()) == 0 && !h.gh.Registered(second.Name)
	})

	h.setMode(control.ModeOff)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit")
	}
}

type blockingPresence struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (b *blockingPresence) Sample(context.Context) (presence.Sample, error) {
	if b.calls.Add(1) == 1 {
		close(b.started)
	}
	<-b.release
	return knownSample(false, 0), nil
}

// Regression test: a hung OS presence probe must not stall manual stop/off or
// accumulate probe goroutines across timeouts.
func TestPresenceHungProbeDoesNotStallManualControlsOrAccumulateWorkers(t *testing.T) {
	bp := &blockingPresence{started: make(chan struct{}), release: make(chan struct{})}
	defer close(bp.release)

	cfg, err := config.Parse([]byte(config.Example + "\n[presence]\nenabled = true\nidle_after = \"10m\"\nlock_grace = \"0s\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Providers["macos"]
	p.VZ.ForeignSlots = 0
	p.VZ.CPU, p.VZ.MemoryGB = 0, 0
	cfg.Providers["macos"] = p

	dir := t.TempDir()
	store, err := state.Open(dir, func() string { return "ctl-test" })
	if err != nil {
		t.Fatal(err)
	}
	files := control.Files{Dir: dir}
	if err := files.WriteMode(control.ModeOn); err != nil {
		t.Fatal(err)
	}
	wake := make(chan struct{}, 1)
	m, err := New(Options{
		Config: cfg, Store: store, Files: files,
		Providers:          map[string]provider.Provider{"macos": fake.New("macos", "ctl-test")},
		GitHub:             github.NewFake(),
		Host:               hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30},
		Presence:           bp,
		PresenceTimeout:    40 * time.Millisecond,
		PresenceErrorGrace: 40 * time.Millisecond,
		Log:                slog.New(slog.NewTextHandler(os.Stderr, nil)),
		LogDir:             dir, DiagDir: filepath.Join(dir, "diag"), Wake: wake,
		NewID: func() string { return "i1" },
		Tick:  15 * time.Millisecond, NoSweep: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()

	select {
	case <-bp.started:
	case <-time.After(2 * time.Second):
		t.Fatal("probe never started")
	}

	// Wait past multiple timeout intervals: must fail safe to pending without
	// spawning additional probe workers.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s, _ := files.ReadStatus(); s != nil && s.Presence != nil && s.Presence.Reason == "presence unavailable" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if calls := bp.calls.Load(); calls != 1 {
		t.Fatalf("expected single bounded probe worker, got %d concurrent/accumulated calls", calls)
	}

	// Manual stop and off must apply immediately despite the still-blocked probe.
	if err := files.WriteMode(control.ModeStop); err != nil {
		t.Fatal(err)
	}
	select {
	case wake <- struct{}{}:
	default:
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && m.Phase() != "idle" {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Phase() != "idle" {
		t.Fatalf("manual stop stalled behind hung probe: phase=%q", m.Phase())
	}

	if err := files.WriteMode(control.ModeOff); err != nil {
		t.Fatal(err)
	}
	select {
	case wake <- struct{}{}:
	default:
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("manual off stalled behind hung probe")
	}
}

func TestPresenceDoesNotOverrideManualDrainOrOff(t *testing.T) {
	ps := &fakePresence{sample: knownSample(true, 0)}
	h := newPresenceHarness(t, nil, ps)
	h.setMode(control.ModeDrain)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.run(ctx)

	h.eventually("manual drain stays idle", func() bool {
		s, _ := h.files.ReadStatus()
		return s != nil && s.Mode == control.ModeDrain && s.Phase == "idle" && s.Presence != nil && !s.Presence.Paused && s.Presence.State == "away"
	})
	h.gh.Push(&github.Message{
		MessageID:  1,
		Statistics: &github.Statistics{TotalAssignedJobs: 1},
	})
	time.Sleep(100 * time.Millisecond)
	if len(h.store.List()) != 0 {
		t.Fatal("presence resumed a manually drained daemon")
	}

	h.setMode(control.ModeOff)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit")
	}
}

func TestPresenceJITWithdrawsAndRefillsIdlePool(t *testing.T) {
	ps := &fakePresence{sample: knownSample(false, 0)}
	h := newPresenceHarness(t, func(cfg *config.Config) {
		cfg.GitHub.Demand = config.DemandJIT
		p := cfg.Providers["macos"]
		p.Labels = []string{"bivouac-experimental"}
		p.IdlePool = 1
		cfg.Providers["macos"] = p
	}, ps)
	h.setMode(control.ModeOn)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := h.run(ctx)

	// Active user -> no idle JIT pool launched.
	h.eventually("paused", func() bool { return h.m.Phase() == "paused" })
	time.Sleep(80 * time.Millisecond)
	if len(h.store.List()) != 0 {
		t.Fatal("launched JIT idle runner while presence-paused")
	}

	// User goes idle -> idle pool fills.
	ps.set(knownSample(false, 15*time.Minute))
	h.eventually("jit idle runner booting", func() bool {
		return h.m.Phase() == "maintaining idle pool" && h.instanceNamed(state.PhaseBooting) != nil
	})
	inst := h.instanceNamed(state.PhaseBooting)
	h.fp.MarkReady(inst.Name)
	h.eventually("jit idle runner listening", func() bool {
		return h.instanceNamed(state.PhaseListening) != nil
	})

	// User becomes active again -> idle runner withdrawn and guest disposed.
	ps.set(knownSample(false, time.Second))
	h.eventually("jit idle runner retired and paused", func() bool {
		return h.m.Phase() == "paused" && len(h.store.List()) == 0
	})

	h.setMode(control.ModeOff)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit")
	}
}

type presenceActivatorProvider struct {
	*fake.Provider
	activations atomic.Int32
}

func (p *presenceActivatorProvider) Activate(context.Context) error {
	p.activations.Add(1)
	return nil
}

func (p *presenceActivatorProvider) Deactivate(context.Context) error { return nil }

func TestPresenceDefersRuntimeActivationUntilAway(t *testing.T) {
	ps := &fakePresence{sample: knownSample(false, time.Second)}
	cfg, err := config.Parse([]byte(config.Example + "\n[presence]\nenabled = true\nidle_after = \"10m\"\nlock_grace = \"0s\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Providers["macos"]
	p.VZ.ForeignSlots = 0
	p.VZ.CPU, p.VZ.MemoryGB = 0, 0
	cfg.Providers["macos"] = p

	dir := t.TempDir()
	store, err := state.Open(dir, func() string { return "ctl-test" })
	if err != nil {
		t.Fatal(err)
	}
	act := &presenceActivatorProvider{Provider: fake.New("macos", "ctl-test")}
	files := control.Files{Dir: dir}
	if err := files.WriteMode(control.ModeOn); err != nil {
		t.Fatal(err)
	}
	m, err := New(Options{
		Config: cfg, Store: store, Files: files,
		Providers: map[string]provider.Provider{"macos": act},
		GitHub:    github.NewFake(),
		Host:      hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30},
		Presence:  ps,
		Log:       slog.New(slog.NewTextHandler(os.Stderr, nil)),
		LogDir:    dir, DiagDir: filepath.Join(dir, "diag"),
		NewID: func() string { return "i1" },
		Tick:  20 * time.Millisecond, NoSweep: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && m.Phase() != "paused" {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Phase() != "paused" {
		t.Fatalf("expected paused phase, got %q", m.Phase())
	}
	time.Sleep(80 * time.Millisecond)
	if got := act.activations.Load(); got != 0 {
		t.Fatalf("activated host runtime while presence-paused: %d times", got)
	}

	// Lock screen -> away -> host runtime activates and enters polling.
	ps.set(knownSample(true, 0))
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && (m.Phase() != "polling" || act.activations.Load() == 0) {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Phase() != "polling" || act.activations.Load() == 0 {
		t.Fatalf("expected polling and activation once away: phase=%q activations=%d", m.Phase(), act.activations.Load())
	}

	if err := files.WriteMode(control.ModeOff); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit")
	}
}
