package manager

import (
	"context"
	"slices"
	"sync"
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
	<-p.release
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
