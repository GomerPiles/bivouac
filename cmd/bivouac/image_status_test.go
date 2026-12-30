package main

import (
	"bytes"
	"context"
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

func TestImageStatusAndRefreshForWindowsProviders(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	sha := strings.Repeat("a", 64)
	tomlCfg := `
[cache]
enabled = false

[github]
url = "https://github.com/example-org"
app_client_id = "Iv1.test"
app_installation_id = 1
private_key_secret = "key"

[providers.sb]
type = "winsandbox"
scaleset = "bivouac-sb"
[providers.sb.winsandbox]
experimental = true
trusted = true
runner_archive = 'C:\Bivouac\runner.zip'
runner_sha256 = "` + sha + `"
memory_gb = 4

[providers.win]
type = "hcs"
scaleset = "bivouac-win"
[providers.win.hcs]
experimental = true
image = "win11-base"
guest_name = "runner1"
guest_user = "runner"
cpu = 4
memory_gb = 8
runner_dir = 'C:\actions-runner'

[providers.gpu]
type = "crosvm"
scaleset = "bivouac-gpu"
[providers.gpu.crosvm]
experimental = true
root = 'C:\Bivouac\crosvm'
binary = 'C:\Bivouac\crosvm\crosvm.exe'
binary_sha256 = "` + sha + `"
gfxstream_sha256 = "` + sha + `"
qemu_img = 'C:\Bivouac\crosvm\qemu-img.exe'
baseline_name = "ubuntu-gpu"
baseline = 'C:\Bivouac\crosvm\ubuntu.qcow2'
kernel = 'C:\Bivouac\crosvm\vmlinux'
kernel_sha256 = "` + sha + `"
initrd = 'C:\Bivouac\crosvm\initrd.img'
initrd_sha256 = "` + sha + `"
helper = 'C:\Bivouac\crosvm\bivouac-linux-amd64'
user = "runner"
cpu = 4
memory_gb = 8
`
	if err := os.WriteFile(cfgPath, []byte(tomlCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	e := env{layout: paths.Layout{Config: cfgPath, State: dir, VMs: dir}}

	var statusOut bytes.Buffer
	if err := e.imageStatus(nil, &statusOut); err != nil {
		t.Fatalf("imageStatus: %v", err)
	}
	got := statusOut.String()
	for _, want := range []string{
		"sb (winsandbox): tracks host Windows Sandbox OS automatically",
		`win (hcs): image "win11-base" (config only; image files, age, and drift are not checked on Windows`,
		`gpu (crosvm): baseline "ubuntu-gpu" (config only; image files, age, and drift are not checked on Windows`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("imageStatus missing %q in:\n%s", want, got)
		}
	}

	var sbOut bytes.Buffer
	if err := e.imageRefresh(context.Background(), []string{"--provider", "sb"}, &sbOut); err != nil {
		t.Fatalf("winsandbox imageRefresh: %v", err)
	}
	if !strings.Contains(sbOut.String(), "no image refresh needed") {
		t.Fatalf("unexpected winsandbox refresh output: %q", sbOut.String())
	}

	if err := e.imageRefresh(context.Background(), []string{"--provider", "win"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "Direct HCS image factory") {
		t.Fatalf("unexpected hcs imageRefresh error: %v", err)
	}
	if err := e.imageRefresh(context.Background(), []string{"--provider", "gpu"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "Prepared images") {
		t.Fatalf("unexpected crosvm imageRefresh error: %v", err)
	}
}
