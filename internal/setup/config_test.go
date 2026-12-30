package setup

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
)

func TestSetupConfig(t *testing.T) {
	size, err := Size(hostinfo.Info{CPUs: 12, MemoryBytes: 16<<30 - 1})
	if err != nil {
		t.Fatal(err)
	}
	p, err := PoolFromConfig(poolSource())
	if err != nil {
		t.Fatal(err)
	}
	h := config.HCS{Image: "windows", GuestName: "image", GuestUser: "ciuser", RunnerDir: `C:\actions-runner`}
	hash := strings.Repeat("a", 64)
	l := config.Crosvm{
		Root: `D:\Instances`, User: "ciuser", Binary: `D:\Tools\crosvm.exe`, BinarySHA256: hash, GfxstreamSHA256: strings.Repeat("b", 64),
		QemuImg: `D:\Tools\qemu-img.exe`, BaselineName: "ci-linux", Baseline: `D:\Images\linux.raw`,
		Kernel: `D:\Images\vmlinuz`, KernelSHA256: hash, Initrd: `D:\Images\initrd.img`, InitrdSHA256: hash,
		Helper: `D:\Tools\helper`, SSHKey: `D:\Tools\identity`,
	}
	const id = "0123456789abcdef"
	data, err := size.Config(p, id, WindowsOptions{Windows: config.Provider{HCS: &h}, Linux: &l})
	if err != nil {
		t.Fatal(err)
	}
	if again, err := size.Config(p, id, WindowsOptions{Windows: config.Provider{HCS: &h}, Linux: &l}); err != nil || !bytes.Equal(again, data) {
		t.Fatal("config changed on rerun")
	}
	c, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Cache.Enabled || !c.Cache.ReleaseProxy || !c.Cache.StoreUploads || c.Budget.JobTimeout.Duration <= 0 {
		t.Fatal("generated settings shadow parser defaults")
	}
	if c.Budget.MaxInstances != 1 || c.Budget.ReserveCPU != 4 || c.Budget.ReserveMemoryGB != 5 ||
		c.Providers["windows"].IdlePool != 0 || c.Providers["linux"].IdlePool != 0 {
		t.Fatal("unexpected host or idle budget")
	}
	h.Experimental, h.GPU, h.CPU, h.MemoryGB = true, true, 8, 8
	l.Experimental, l.GPU, l.CPU, l.MemoryGB = true, true, 8, 8
	if *c.Providers["windows"].HCS != h || *c.Providers["linux"].Crosvm != l {
		t.Fatal("provider setup changed guest inputs or ignored sizing")
	}
	if got, err := PoolFromConfig(c); err != nil || !reflect.DeepEqual(p, got) {
		t.Fatal("pool routing changed")
	}
	managed := l
	managed.ManagedRuntime = true
	managed.ManagedHelper = true
	data, err = size.Config(p, id, WindowsOptions{Linux: &managed})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m := parsed.Providers["linux"].Crosvm
	if !m.ManagedRuntime || !m.ManagedHelper || m.Helper != l.Helper || m.Binary != "" || m.BinarySHA256 != "" || m.QemuImg != "" || m.GfxstreamSHA256 != "" {
		t.Fatal("setup persisted release-specific tools")
	}
	m.Binary = l.Binary
	if err := parsed.Validate(); err == nil {
		t.Fatal("accepted managed runtime with explicit tools")
	}
	sandbox := config.Provider{WinSandbox: &config.WinSandbox{RunnerArchive: `D:\Inputs\runner.zip`, RunnerSHA256: hash}}
	if _, err := size.Config(p, id, WindowsOptions{Windows: sandbox, Linux: &l}); err == nil {
		t.Fatal("saved Sandbox without consent")
	}
	sandbox.WinSandbox.Trusted = true
	sandbox.WinSandbox.Window = "hidden"
	data, err = size.Config(p, id, WindowsOptions{Windows: sandbox, Linux: &l})
	if err != nil {
		t.Fatal(err)
	}
	c, err = config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	w := c.Providers["windows"].WinSandbox
	if w == nil || w.Window != "hidden" || !w.Trusted || !w.GPU || w.MemoryGB != 8 || c.Cache.Enabled || c.Budget.MaxInstances != 1 || *c.Providers["linux"].Crosvm != l {
		t.Fatal("unexpected Sandbox profile")
	}
	if got, err := PoolFromConfig(c); err != nil || !reflect.DeepEqual(p, got) {
		t.Fatal("Sandbox changed pool routing")
	}
	for name, opts := range map[string]WindowsOptions{
		"windows": {Windows: sandbox, AutoPause: true},
		"linux":   {Linux: &l},
	} {
		data, err := size.Config(p, id, opts)
		if err != nil {
			t.Fatal(err)
		}
		single, err := config.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(single.Providers) != 1 || single.Providers[name].ScaleSet != "bivouac-"+id+"-"+name || single.Cache.Enabled != (name == "linux") {
			t.Fatalf("wrong %s settings", name)
		}
		if single.Presence.Enabled != opts.AutoPause || opts.AutoPause && single.Presence.OnActive != config.PresenceDrain {
			t.Fatal("wrong auto-pause settings")
		}
	}
	if _, err := size.Config(p, id, WindowsOptions{}); err == nil {
		t.Fatal("empty setup accepted")
	}
	l.KernelSHA256 = ""
	if data, err := size.Config(p, id, WindowsOptions{Windows: config.Provider{HCS: &h}, Linux: &l}); err == nil || data != nil {
		t.Fatal("generated an invalid config")
	}
}

func TestSizeMacOSAndConfig(t *testing.T) {
	// 16 GiB / 8-core Mac shares 1 slot between macOS and Linux.
	s16, err := SizeMacOS(hostinfo.Info{CPUs: 8, MemoryBytes: 16 << 30}, MacOSOptions{EnableMacOS: true, EnableLinux: true})
	if err != nil {
		t.Fatal(err)
	}
	if s16.Budget.MaxInstances != 1 || s16.MacOSCPU != 4 || s16.MacOSMemoryGB != 8 || s16.LinuxCPU != 4 || s16.LinuxMemoryGB != 4 {
		t.Fatalf("16 GiB sizing = %+v", s16)
	}

	// 32 GiB / 10-core Mac runs macOS + Linux concurrently.
	s32, err := SizeMacOS(hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30}, MacOSOptions{EnableMacOS: true, EnableLinux: true, ForeignSlots: 1})
	if err != nil {
		t.Fatal(err)
	}
	if s32.Budget.MaxInstances != 2 || s32.Budget.ReserveCPU != 2 || s32.Budget.ReserveMemoryGB != 8 || s32.AvailableMacVMs != 1 {
		t.Fatalf("32 GiB sizing = %+v", s32)
	}

	// foreign_slots=2 blocks macOS runners cleanly, while Linux-only still works.
	if _, err := SizeMacOS(hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30}, MacOSOptions{EnableMacOS: true, ForeignSlots: 2}); err == nil {
		t.Fatal("accepted macOS with zero available Apple VM slots")
	}
	sLinuxOnly, err := SizeMacOS(hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30}, MacOSOptions{EnableLinux: true, ForeignSlots: 2})
	if err != nil || sLinuxOnly.Budget.MaxInstances != 2 {
		t.Fatalf("linux-only sizing = %+v, %v", sLinuxOnly, err)
	}

	// Emit config and verify parser defaults (cache enabled) and pool round-trip.
	pool := Pool{
		URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42, RunnerGroup: "Default",
		MacOSLabels: DefaultMacOSLabels(), LinuxARM64Labels: DefaultLinuxARM64Labels(),
	}
	data, err := s32.Config(pool, "0123456789abcdef",
		&config.VZ{Baseline: "ci-macos"},
		&config.VZ{Baseline: "ubuntu-24.04-arm64-vz-runner", Helper: "/opt/bivouac/bivouac-linux-arm64"},
	)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Cache.Enabled || !c.Cache.ReleaseProxy || !c.Cache.StoreUploads {
		t.Fatal("generated macOS config shadowed cache defaults")
	}
	if c.Providers["macos"].VZ.ForeignSlots != 1 || c.Providers["linux"].VZ.GuestOS != "linux" {
		t.Fatalf("unexpected generated providers: %+v", c.Providers)
	}
	if got, err := PoolFromConfig(c); err != nil || !reflect.DeepEqual(got, pool) {
		t.Fatalf("macOS pool round-trip = %+v, %v", got, err)
	}

	// Disk sizing scales down gracefully on tighter volumes.
	if gb, err := LinuxDiskGB(80<<30, 0); err != nil || gb != 64 {
		t.Fatalf("80 GiB free -> %d, %v", gb, err)
	}
	if gb, err := LinuxDiskGB(45<<30, 0); err != nil || gb != 32 {
		t.Fatalf("45 GiB free -> %d, %v", gb, err)
	}
	if _, err := LinuxDiskGB(12<<30, 0); err == nil {
		t.Fatal("accepted 12 GiB free for Linux baseline")
	}

	// Explicit --memory-gb applies to both macOS and Linux guests on mixed hosts.
	sOverride, err := SizeMacOS(hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30}, MacOSOptions{
		EnableMacOS: true, EnableLinux: true, MemoryGB: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sOverride.MacOSMemoryGB != 8 || sOverride.LinuxMemoryGB != 8 {
		t.Fatalf("mixed memory override = mac:%d linux:%d; want 8 and 8", sOverride.MacOSMemoryGB, sOverride.LinuxMemoryGB)
	}
}
