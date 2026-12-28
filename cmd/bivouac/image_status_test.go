package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/vm"
)

func TestBaselineAgeState(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	m := vm.Manifest{Build: &vm.Build{BuiltAt: now.Add(-40 * 24 * time.Hour)}}
	aged, desc := baselineAgeState(m, 30*24*time.Hour, now)
	if !aged || desc == "" {
		t.Fatalf("expected aged=true, got aged=%v desc=%q", aged, desc)
	}
	aged, _ = baselineAgeState(m, 60*24*time.Hour, now)
	if aged {
		t.Fatal("expected aged=false within max_age")
	}
	aged, desc = baselineAgeState(vm.Manifest{}, 30*24*time.Hour, now)
	if aged || desc == "" {
		t.Fatalf("expected unknown age not marked aged, got aged=%v desc=%q", aged, desc)
	}
}

func TestConfigImageRefreshValidation(t *testing.T) {
	base := func(guestOS string, img config.Image) config.Config {
		return config.Config{
			GitHub: config.GitHub{
				URL:               "https://github.com/example-org",
				AppClientID:       "Iv1.test",
				AppInstallationID: 1,
				PrivateKeySecret:  "key",
				Demand:            config.DemandScaleSet,
			},
			Budget: config.Budget{MaxInstances: 1, MaxPendingCleanup: 1},
			Providers: map[string]config.Provider{
				"p": {
					Type:     "vz",
					ScaleSet: "bivouac-test",
					VZ:       &config.VZ{GuestOS: guestOS, Baseline: "ci-base", Helper: "/opt/bivouac/linux-arm64", CPU: 2, MemoryGB: 4},
					Image:    img,
				},
			},
		}
	}

	c := base("linux", config.Image{AutoRefresh: true, RefreshInterval: config.Duration{Duration: 7 * 24 * time.Hour}, MaxAge: config.Duration{Duration: 30 * 24 * time.Hour}})
	if err := c.Validate(); err != nil {
		t.Fatalf("valid Linux auto_refresh failed: %v", err)
	}

	mac := base("darwin", config.Image{AutoRefresh: true})
	mac.Providers["p"].VZ.Helper = ""
	if err := mac.Validate(); err == nil {
		t.Fatal("expected macOS auto_refresh to be rejected")
	}

	short := base("linux", config.Image{AutoRefresh: true, RefreshInterval: config.Duration{Duration: time.Hour}})
	if err := short.Validate(); err == nil {
		t.Fatal("expected short refresh_interval to be rejected")
	}
}

func TestPrintVZImageStatusReportsAgeAndRollback(t *testing.T) {
	vms := t.TempDir()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	baseDir := filepath.Join(vms, "ci-macos")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := vm.Manifest{
		Version:   vm.ManifestVersion,
		OS:        "darwin",
		Arch:      "arm64",
		CPU:       4,
		MemoryMiB: 8192,
		MAC:       "86:a8:41:17:aa:30",
		MacOS:     &vm.MacOSPlatform{HardwareModel: []byte("hw"), MachineID: []byte("id")},
		Guest:     vm.Guest{AgentVersion: guestagent.Version, RunnerDir: "/Users/admin/actions-runner", Sudo: true},
		Prepared:  &vm.Prepared{Source: "raw-macos", ProfileSHA256: strings.Repeat("a", 64), OSBuild: "27C50", BuiltAt: now.Add(-45 * 24 * time.Hour)},
	}
	if err := vm.WriteManifest(baseDir, m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, vm.DiskFile), []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := env{layout: paths.Layout{VMs: vms}}
	p := config.Provider{
		Type:  "vz",
		VZ:    &config.VZ{GuestOS: "darwin", Baseline: "ci-macos", CPU: 4, MemoryGB: 8},
		Image: config.Image{MaxAge: config.Duration{Duration: 30 * 24 * time.Hour}},
	}
	var out bytes.Buffer
	e.printVZImageStatus(&out, "macos", p, now)
	if !strings.Contains(out.String(), "45d old") || !strings.Contains(out.String(), "exceeds max_age") {
		t.Fatalf("unexpected image status output:\n%s", out.String())
	}
}

func TestLinuxRefreshPreservesDiskSize(t *testing.T) {
	vms := t.TempDir()
	baseDir := filepath.Join(vms, "linux-32")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	m, err := vm.NewLinuxManifest(4, 4)
	if err != nil {
		t.Fatal(err)
	}
	m.Build = &vm.Build{
		Recipe:       "ubuntu-24.04-arm64-vz-runner",
		SourceURL:    "https://cloud-images.ubuntu.com/example.img",
		SourceSHA256: strings.Repeat("a", 64),
		RunnerURL:    "https://github.com/actions/runner/releases/download/v2.0.0/r.tar.gz",
		RunnerSHA256: strings.Repeat("b", 64),
		HelperSHA256: strings.Repeat("c", 64),
		HostSHA256:   strings.Repeat("d", 64),
		DiskBytes:    32 << 30,
	}
	if err := vm.WriteManifest(baseDir, m); err != nil {
		t.Fatal(err)
	}
	if got := linuxRefreshDiskGB(vms, "linux-32"); got != 32 {
		t.Fatalf("expected preserved disk size 32 GiB, got %d", got)
	}
}
