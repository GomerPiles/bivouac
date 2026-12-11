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
	return "median " + s[len(s)/2].Round(time.Millisecond).String() + " min " + s[0].Round(time.Millisecond).String() + " max " + s[len(s)-1].Round(time.Millisecond).String() + " [" + strings.Join(parts, " ") + "]"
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
		for _, argv := range [][]string{
			{"cat", "/proc/cmdline"},
			{"sh", "-c", "date -u; timedatectl; ls /dev/rtc* /sys/class/rtc 2>&1; dmesg 2>&1 | grep -i -E 'rtc|clock|time' | head -20; cat /sys/devices/system/clocksource/clocksource0/current_clocksource"},
			{"systemd-analyze", "time"},
			{"systemd-analyze", "critical-chain", "bivouac-guest-agent.service"},
			{"systemd-analyze", "blame", "--no-pager"},
			{"sh", "-c", "ls -l /boot; grep -E '^CONFIG_(VIRTIO_BLK|VIRTIO_PCI|EXT4_FS|EFI_ZBOOT|VSOCKETS|VIRTIO_VSOCKETS|VIRTIO_NET|KERNEL_[A-Z0-9]+|RD_[A-Z0-9]+)=' /boot/config-$(uname -r); cat /etc/fstab; findmnt -no SOURCE,UUID,PARTUUID /; systemctl cat bivouac-guest-agent.service; cat /etc/initramfs-tools/initramfs.conf | grep -v '^#'"},
		} {
			out, err := p.output(ctx, name, argv, nil)
			if len(out) > 6000 {
				out = out[:6000]
			}
			t.Logf("%s %s:\n%s (err %v)", baseline, strings.Join(argv, " "), out, err)
		}
	}
	return agent, ready
}
