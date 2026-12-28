package setup

import (
	"reflect"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
)

func poolSource() *config.Config {
	return &config.Config{
		GitHub: config.GitHub{
			URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42,
			Demand: config.DemandScaleSet, RunnerGroup: "Default", PrivateKeySecret: "local-item",
		},
		Providers: map[string]config.Provider{
			"win": {Type: "hcs", ScaleSet: "bivouac-local-win", ScaleSetLabels: []string{"self-hosted", "Windows"}, HCS: &config.HCS{Image: "local-image"}},
			"lin": {Type: "crosvm", ScaleSet: "bivouac-local-lin", ScaleSetLabels: []string{"self-hosted", "Linux"}, Crosvm: &config.Crosvm{Root: "local-root"}},
		},
	}
}

func macOSPoolSource() *config.Config {
	return &config.Config{
		GitHub: config.GitHub{
			URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42,
			Demand: config.DemandScaleSet, RunnerGroup: "Default", PrivateKeySecret: "local-item",
		},
		Providers: map[string]config.Provider{
			"macos": {Type: "vz", ScaleSet: "bivouac-local-mac", ScaleSetLabels: []string{"self-hosted", "macOS", "ARM64"}, VZ: &config.VZ{Baseline: "ci-macos"}},
			"linux": {Type: "vz", ScaleSet: "bivouac-local-lin", ScaleSetLabels: []string{"self-hosted", "Linux", "ARM64"}, VZ: &config.VZ{GuestOS: "linux", Baseline: "ci-linux", Helper: "/opt/bivouac/linux-arm64"}},
		},
	}
}

func TestPoolRoundTrip(t *testing.T) {
	c := poolSource()
	p, err := PoolFromConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Providers["win"].ScaleSetLabels[0] = "local-change"
	data, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "local-") {
		t.Fatal("export included host-specific settings")
	}
	got, err := DecodePool(data)
	if err != nil || !reflect.DeepEqual(got, p) {
		t.Fatalf("pool did not round trip: %v", err)
	}
	host := func(id string) config.Config {
		t.Helper()
		dst := config.Config{Providers: map[string]config.Provider{
			"windows": {Type: "hcs", HCS: &config.HCS{Image: "target"}},
			"linux":   {Type: "crosvm", Crosvm: &config.Crosvm{Root: "target"}},
		}}
		if err := got.Apply(&dst, id); err != nil {
			t.Fatal(err)
		}
		return dst
	}
	a, b := host("0123456789abcdef"), host("abcdef0123456789")
	if !reflect.DeepEqual(a, host("0123456789abcdef")) || a.GitHub.PrivateKeySecret == b.GitHub.PrivateKeySecret {
		t.Fatal("host identity must be stable and unique")
	}
	if a.Providers["windows"].HCS.Image != "target" || a.Providers["linux"].Crosvm.Root != "target" {
		t.Fatal("apply overwrote local guest settings")
	}
	names := map[string]bool{}
	for _, h := range []config.Config{a, b} {
		for _, provider := range h.Providers {
			if names[provider.ScaleSet] || !strings.HasPrefix(provider.ScaleSet, config.NamePrefix) {
				t.Fatal("expected independent scale sets")
			}
			names[provider.ScaleSet] = true
		}
		if exported, err := PoolFromConfig(&h); err != nil || !reflect.DeepEqual(exported, p) {
			t.Fatal("enrollment changed routing settings")
		}
	}
}

func TestUnifiedCrossOSPoolRoundTrip(t *testing.T) {
	// One shared pool.toml can enroll both Windows PCs and Apple Silicon Macs.
	unified := Pool{
		URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42, RunnerGroup: "Default",
		WindowsLabels:    DefaultWindowsLabels(),
		LinuxLabels:      DefaultLinuxLabels(),
		MacOSLabels:      DefaultMacOSLabels(),
		LinuxARM64Labels: DefaultLinuxARM64Labels(),
	}
	data, err := unified.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodePool(data)
	if err != nil || !reflect.DeepEqual(got, unified) {
		t.Fatalf("unified pool did not round trip: %v", err)
	}
	// Apply to a macOS host with both macOS and Linux ARM64 providers.
	macCfg := config.Config{Providers: map[string]config.Provider{
		"macos": {Type: "vz", VZ: &config.VZ{Baseline: "ci-macos"}},
		"linux": {Type: "vz", VZ: &config.VZ{GuestOS: "linux", Baseline: "ci-linux", Helper: "/opt/helper"}},
	}}
	if err := got.Apply(&macCfg, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if macCfg.Providers["macos"].ScaleSet != "bivouac-0123456789abcdef-macos" ||
		macCfg.Providers["linux"].ScaleSet != "bivouac-0123456789abcdef-linux" {
		t.Fatalf("unexpected macOS scale set names: %+v", macCfg.Providers)
	}
	// Apply to a Linux-ARM64-only Mac.
	linuxOnly := config.Config{Providers: map[string]config.Provider{
		"linux": {Type: "vz", VZ: &config.VZ{GuestOS: "linux", Baseline: "ci-linux", Helper: "/opt/helper"}},
	}}
	if err := got.Apply(&linuxOnly, "abcdef0123456789"); err != nil {
		t.Fatal(err)
	}
	exported, err := PoolFromConfig(&linuxOnly)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(exported.LinuxARM64Labels, DefaultLinuxARM64Labels()) || len(exported.MacOSLabels) != 0 {
		t.Fatalf("unexpected single-OS export: %+v", exported)
	}
	// Apply to a Windows host with the same pool file.
	winCfg := config.Config{Providers: map[string]config.Provider{
		"windows": {Type: "winsandbox", WinSandbox: &config.WinSandbox{}},
		"linux":   {Type: "crosvm", Crosvm: &config.Crosvm{}},
	}}
	if err := got.Apply(&winCfg, "fedcba9876543210"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(winCfg.Providers["windows"].ScaleSetLabels, DefaultWindowsLabels()) ||
		!reflect.DeepEqual(winCfg.Providers["linux"].ScaleSetLabels, DefaultLinuxLabels()) {
		t.Fatalf("unexpected Windows labels: %+v", winCfg.Providers)
	}
	// Export from a dual-provider macOS config round-trips cleanly.
	macPool, err := PoolFromConfig(macOSPoolSource())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(macPool.MacOSLabels, DefaultMacOSLabels()) || !reflect.DeepEqual(macPool.LinuxARM64Labels, DefaultLinuxARM64Labels()) {
		t.Fatalf("unexpected macOS pool export: %+v", macPool)
	}
}

func TestDecodePoolRejectsUnsafeSettings(t *testing.T) {
	p, err := PoolFromConfig(poolSource())
	if err != nil {
		t.Fatal(err)
	}
	data, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, bad := range []string{
		src + "\nprivate_key_secret = 'local-item'",
		src + "\nurl = 'https://github.com/other'",
		src + "\nURL = 'https://github.com/other'",
		strings.Replace(src, "github.com", "github.com.invalid", 1),
		strings.Replace(src, "github.com", "local-item@github.com", 1),
		strings.Replace(src, "/example", "/example?local-item", 1),
		strings.Replace(src, "Linux", "SELF-HOSTED", 1),
		strings.Replace(src, "Linux", "windows", 1),
		strings.Replace(src, "Linux", "Linux ", 1),
	} {
		if _, err := DecodePool([]byte(bad)); err == nil || strings.Contains(err.Error(), "local-item") {
			t.Error("invalid input accepted or echoed")
		}
	}
}

func TestPoolApplyRejectsConflictsBeforeMutation(t *testing.T) {
	p, err := PoolFromConfig(poolSource())
	if err != nil {
		t.Fatal(err)
	}
	c := &config.Config{Providers: map[string]config.Provider{
		"windows": {Type: "hcs"},
		"linux":   {Type: "crosvm"},
	}}
	if err := p.Apply(c, "not-an-id"); err == nil {
		t.Fatal("accepted invalid host ID")
	}
	p.WindowsLabels = []string{"bivouac-0123456789abcdef-linux"}
	if err := p.Apply(c, "0123456789abcdef"); err == nil {
		t.Fatal("accepted a generated scale set name as a shared label")
	}
	if c.GitHub != (config.GitHub{}) || c.Providers["windows"].ScaleSet != "" || c.Providers["linux"].ScaleSet != "" {
		t.Fatal("mutated config on failed application")
	}
	// Applying a Windows-only pool to a macOS provider fails cleanly.
	macOnly := &config.Config{Providers: map[string]config.Provider{
		"macos": {Type: "vz", VZ: &config.VZ{Baseline: "ci-macos"}},
	}}
	if err := p.Apply(macOnly, "0123456789abcdef"); err == nil {
		t.Fatal("applied pool without macos_labels to macOS provider")
	}
}

func TestPoolRejectsAmbiguousSource(t *testing.T) {
	for _, mutate := range []func(*config.Config){
		func(c *config.Config) { c.GitHub.Demand = config.DemandJIT },
		func(c *config.Config) { c.Providers = nil },
		func(c *config.Config) { c.Providers["extra"] = c.Providers["win"] },
		func(c *config.Config) { c.Providers["win"].ScaleSetLabels[0] = c.Providers["lin"].ScaleSet },
	} {
		c := poolSource()
		mutate(c)
		if _, err := PoolFromConfig(c); err == nil {
			t.Error("accepted ambiguous pool")
		}
	}
}
