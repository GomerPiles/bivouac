//go:build integration && darwin

package vz

import (
	"context"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/state"
	"github.com/GomerPiles/bivouac/internal/vm"
)

// TestRealLinuxBootTiming compares fresh clones of several Linux baselines
// (BIVOUAC_VZ_BOOT_BASELINES, comma-separated), interleaved for
// BIVOUAC_VZ_BOOT_ROUNDS rounds (default 5) with the order reversed every
// other round. It times clone, start to guest agent, and full readiness
// (rootless proof and helper preparation), and with BIVOUAC_VZ_BOOT_DIAG=1
// logs the guest's own boot accounting. It needs the same isolated
// environment as TestRealLinuxGuest and never opens GitHub sessions.
func TestRealLinuxBootTiming(t *testing.T) {
	baselines, exe, helper := os.Getenv("BIVOUAC_VZ_BOOT_BASELINES"), os.Getenv("BIVOUAC_EXE"), os.Getenv("BIVOUAC_LINUX_HELPER")
	if baselines == "" || exe == "" || helper == "" || os.Getenv("BIVOUAC_HOME") == "" {
		t.Skip("isolated Linux boot timing environment not configured")
	}
	if os.Getenv("BIVOUAC_VZ_CAPACITY_CONFIRMED") != "1" {
		t.Fatal("confirm isolated CPU/memory capacity before Linux validation")
	}
	rounds := 5
	if s := os.Getenv("BIVOUAC_VZ_BOOT_ROUNDS"); s != "" {
		var err error
		if rounds, err = strconv.Atoi(s); err != nil || rounds < 1 || rounds > 50 {
			t.Fatal("BIVOUAC_VZ_BOOT_ROUNDS must be 1..50")
		}
	}
	layout, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	lock, err := (control.Files{Dir: layout.State}).Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	records, err := state.Open(layout.State, func() string { return "linux-boot-timing" })
	if err != nil || len(records.List()) != 0 {
		t.Fatal("integration home must have no retained records", err)
	}
	names := strings.Split(baselines, ",")
	providers := map[string]*Provider{}
	for _, baseline := range names {
		cfg := config.VZ{GuestOS: "linux", Baseline: baseline, Helper: helper, CPU: 4, MemoryGB: 4}
		p, err := New("linux", cfg, GuestRuntime{OS: cfg.RunnerOS(), Helper: cfg.Helper}, records.ControllerID(), layout.VMs, &local{store: vm.Store(layout.VMs), exe: exe}, nil)
		if err != nil {
			t.Fatal(err)
		}
		p.SetRecords(records)
		providers[baseline] = p
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(rounds*len(names))*3*time.Minute)
	defer cancel()
	if err := providers[names[0]].CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	agent := map[string][]time.Duration{}
	ready := map[string][]time.Duration{}
	for round := 0; round < rounds; round++ {
		order := slices.Clone(names)
		if round%2 == 1 {
			slices.Reverse(order)
		}
		for _, baseline := range order {
			a, r := bootOnce(t, ctx, providers[baseline], records, baseline, round)
			agent[baseline] = append(agent[baseline], a)
			ready[baseline] = append(ready[baseline], r)
		}
	}
	for _, baseline := range names {
		t.Logf("%s: agent %s; ready %s", baseline, summarize(agent[baseline]), summarize(ready[baseline]))
	}
}

func summarize(d []time.Duration) string {
	s := slices.Clone(d)
	slices.Sort(s)
	parts := make([]string, len(d))
	for i, v := range d {
		parts[i] = v.Round(time.Millisecond).String()
	}
	median := s[len(s)/2]
	if len(s)%2 == 0 {
		median = (s[len(s)/2-1] + s[len(s)/2]) / 2
	}
	return "median " + median.Round(time.Millisecond).String() + " min " + s[0].Round(time.Millisecond).String() + " max " + s[len(s)-1].Round(time.Millisecond).String() + " [" + strings.Join(parts, " ") + "]"
}

// bootOnce records the clone before creating it and deletes it only after
// proving the record, marker and instance agree.
func bootOnce(t *testing.T, ctx context.Context, p *Provider, records *state.Store, baseline string, round int) (agent, ready time.Duration) {
	t.Helper()
	id := "bt" + strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "bivouac-linux-" + id
	if err := records.Put(&state.Instance{ID: id, Provider: "linux", Name: name, Phase: state.PhaseCreating, CreatedAt: time.Now(), CPU: 4, MemoryGB: 4}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		st, err := p.Status(cleanupCtx, name)
		if err != nil || (st.Exists && (!st.Owned || st.Meta.InstanceID != id)) {
			t.Error("boot timing cleanup ownership could not be proven")
			return
		}
		if st.Exists {
			if err := p.Stop(cleanupCtx, name, 10*time.Second); err != nil {
				t.Error(err)
				return
			}
			if err := p.Delete(cleanupCtx, name); err != nil {
				t.Error(err)
				return
			}
		}
		if err := records.Remove(id); err != nil {
			t.Error(err)
		}
	}()
	spec := provider.Spec{Name: name, Baseline: baseline, CPU: 4, MemoryMB: 4096, Meta: provider.Metadata{ControllerID: records.ControllerID(), InstanceID: id}}
	begin := time.Now()
	if err := p.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	cloned := time.Since(begin)
	start := time.Now()
	if err := p.Start(ctx, name, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := p.waitVM(ctx, name); err != nil {
		t.Fatal(err)
	}
	agent = time.Since(start)
	if err := p.WaitReady(ctx, name); err != nil {
		t.Fatal(err)
	}
	ready = time.Since(start)
	t.Logf("round %d %s: clone %s, start to agent %s, start to ready %s", round+1, baseline, cloned.Round(time.Millisecond), agent.Round(time.Millisecond), ready.Round(time.Millisecond))
	if os.Getenv("BIVOUAC_VZ_BOOT_DIAG") == "1" {
		t.Logf("round %d %s: guest milestones since kernel start: %s", round+1, baseline, guestMilestones(ctx, p, name))
	}
	return agent, ready
}

// guestMilestones reports only systemd's monotonic activation times, parsed
// as numbers, so no guest text reaches the test log.
func guestMilestones(ctx context.Context, p *Provider, name string) string {
	var parts []string
	for _, probe := range []struct{ label, unit, property string }{
		{"userspace", "", "UserspaceTimestampMonotonic"},
		{"docker", "docker.service", "ActiveEnterTimestampMonotonic"},
		{"agent", "bivouac-guest-agent.service", "ActiveEnterTimestampMonotonic"},
		{"finish", "", "FinishTimestampMonotonic"},
	} {
		argv := []string{"/usr/bin/systemctl", "show", "--value", "--property=" + probe.property}
		if probe.unit != "" {
			argv = append(argv, probe.unit)
		}
		value := "unknown"
		if out, err := p.output(ctx, name, argv, nil); err == nil {
			if us, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil && us >= 0 && us < int64(time.Hour/time.Microsecond) {
				value = (time.Duration(us) * time.Microsecond).Round(time.Millisecond).String()
			}
		}
		parts = append(parts, probe.label+" "+value)
	}
	return strings.Join(parts, ", ")
}
