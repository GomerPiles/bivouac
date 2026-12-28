package manager

import (
	"context"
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
		PollInterval: 20 * time.Millisecond, Tick: 20 * time.Millisecond, SurplusGrace: 100 * time.Millisecond, CleanupRetry: 20 * time.Millisecond, NoSweep: true,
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
	ps := &fakePresence{sample: presence.Sample{Locked: false, Idle: time.Second, IdleKnown: true}}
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
	ps.set(presence.Sample{Locked: true, Idle: 0, IdleKnown: true})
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
	ps.set(presence.Sample{Locked: false, Idle: 0, IdleKnown: true})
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
	ps := &fakePresence{sample: presence.Sample{Locked: true, Idle: 0, IdleKnown: true}}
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
	ps.set(presence.Sample{Locked: false, Idle: 0, IdleKnown: true})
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

func TestPresenceDoesNotOverrideManualDrainOrOff(t *testing.T) {
	ps := &fakePresence{sample: presence.Sample{Locked: true, Idle: 0, IdleKnown: true}}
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
	ps := &fakePresence{sample: presence.Sample{Locked: false, Idle: 0, IdleKnown: true}}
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
	ps.set(presence.Sample{Locked: false, Idle: 15 * time.Minute, IdleKnown: true})
	h.eventually("jit idle runner booting", func() bool {
		return h.m.Phase() == "maintaining idle pool" && h.instanceNamed(state.PhaseBooting) != nil
	})
	inst := h.instanceNamed(state.PhaseBooting)
	h.fp.MarkReady(inst.Name)
	h.eventually("jit idle runner listening", func() bool {
		return h.instanceNamed(state.PhaseListening) != nil
	})

	// User becomes active again -> idle runner withdrawn and guest disposed.
	ps.set(presence.Sample{Locked: false, Idle: time.Second, IdleKnown: true})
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
	ps := &fakePresence{sample: presence.Sample{Locked: false, Idle: time.Second, IdleKnown: true}}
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
	ps.set(presence.Sample{Locked: true, Idle: 0, IdleKnown: true})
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
