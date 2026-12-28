//go:build darwin && arm64

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func TestMacOSWizardFlags(t *testing.T) {
	var out bytes.Buffer
	if err := setupCmd(t.Context(), []string{"--help"}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "-runners") || !strings.Contains(out.String(), "-export-pool") {
		t.Fatalf("unexpected help output:\n%s", out.String())
	}
	for _, bad := range [][]string{
		{"--runners", "solaris"},
		{"--accept-jobs"},
		{"--start-at-login"},
		{"--export-pool", "a.toml", "--plan"},
		{"--check-macos", "--linux-baseline", "x"},
		{"--check-linux", "--macos-baseline", "x"},
		{"--plan", "--save"},
		{"--unknown-secret-value=supersecret"},
	} {
		out.Reset()
		_, err := parseMacOSWizard(bad, strings.NewReader(""), &out)
		if err == nil {
			t.Errorf("accepted invalid flags %v", bad)
		}
		if err != nil && strings.Contains(err.Error(), "supersecret") {
			t.Errorf("error echoed flag value: %v", err)
		}
	}
}

func TestInteractiveNewPoolAndCrossOSPoolReuse(t *testing.T) {
	// First-host interactive pool creation for macOS + Linux ARM64.
	input := strings.Join([]string{
		"https://github.com/example-org",
		"Iv23liExample",
		"1234567",
		"", // default runner group
		"", // default macOS labels
		"", // default Linux ARM64 labels
	}, "\n") + "\n"
	var out bytes.Buffer
	w, err := parseMacOSWizard(nil, strings.NewReader(input), &out)
	if err != nil {
		t.Fatal(err)
	}
	p, err := w.promptNewPool(false, false, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if p.URL != "https://github.com/example-org" || p.AppClientID != "Iv23liExample" || p.AppInstallationID != 1234567 || p.RunnerGroup != "Default" {
		t.Fatalf("unexpected pool metadata: %+v", p)
	}
	if !reflect.DeepEqual(p.MacOSLabels, setup.DefaultMacOSLabels()) || !reflect.DeepEqual(p.LinuxARM64Labels, setup.DefaultLinuxARM64Labels()) {
		t.Fatalf("unexpected default labels: %+v", p)
	}

	// Reusing a Windows-only pool.toml on macOS:
	winPool := setup.Pool{
		URL: "https://github.com/example-org", AppClientID: "Iv23liExample", AppInstallationID: 42, RunnerGroup: "Default",
		WindowsLabels: setup.DefaultWindowsLabels(), LinuxLabels: setup.DefaultLinuxLabels(),
	}
	// Non-interactive without label flags fails clearly.
	wNI, err := parseMacOSWizard([]string{"--non-interactive", "--pool", "pool.toml"}, nil, &out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wNI.resolveMacOSPool("pool.toml", winPool, true, true); err == nil {
		t.Fatal("non-interactive accepted Windows-only pool without macOS labels")
	}
	// Non-interactive with --macos-labels and --linux-labels succeeds cleanly.
	wOverrides, err := parseMacOSWizard([]string{"--non-interactive", "--pool", "pool.toml", "--macos-labels", "self-hosted,macOS,ARM64", "--linux-labels", "self-hosted,Linux,ARM64"}, nil, &out)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := wOverrides.resolveMacOSPool("pool.toml", winPool, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(combined.WindowsLabels) == 0 || len(combined.MacOSLabels) == 0 || len(combined.LinuxARM64Labels) == 0 {
		t.Fatalf("expected combined cross-OS pool, got %+v", combined)
	}
}

func TestMacOSResumeAndExportPool(t *testing.T) {
	home := t.TempDir()
	t.Setenv("BIVOUAC_HOME", home)
	l, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureMacOSSetupHome(l); err != nil {
		t.Fatal(err)
	}
	s, err := setup.SizeMacOS(hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30}, setup.MacOSOptions{EnableMacOS: true, EnableLinux: true})
	if err != nil {
		t.Fatal(err)
	}
	p := setup.Pool{
		URL: "https://github.com/example-org", AppClientID: "Iv23liExample", AppInstallationID: 42, RunnerGroup: "Default",
		MacOSLabels: setup.DefaultMacOSLabels(), LinuxARM64Labels: setup.DefaultLinuxARM64Labels(),
	}
	data, err := s.Config(p, "0123456789abcdef",
		&config.VZ{Baseline: "ci-macos"},
		&config.VZ{Baseline: "ubuntu-24.04-arm64-vz-runner", Helper: "/opt/bivouac/bivouac-linux-arm64"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishNew(l.Config, data); err != nil {
		t.Fatal(err)
	}
	if err := writeSetupReceipt(l, data); err != nil {
		t.Fatal(err)
	}
	// Resume with a superset unified pool containing Windows + macOS labels must match.
	superset := p
	superset.WindowsLabels = setup.DefaultWindowsLabels()
	superset.LinuxLabels = setup.DefaultLinuxLabels()
	resumed, err := resumeSetup(l, &superset)
	if err != nil || resumed == nil {
		t.Fatalf("resumeSetup(superset) = %v, %v", resumed, err)
	}
	// Resume refuses modified macOS labels.
	changed := superset
	changed.MacOSLabels = []string{"other-mac"}
	if c, err := resumeSetup(l, &changed); err == nil || c != nil {
		t.Fatal("resumeSetup accepted mismatched macOS labels")
	}
	// Export pool writes a clean pool.toml without credentials.
	exportPath := filepath.Join(t.TempDir(), "pool.toml")
	var out bytes.Buffer
	if err := setupCmd(t.Context(), []string{"--export-pool", exportPath}, nil, &out); err != nil {
		t.Fatal(err)
	}
	exported, err := readPool(exportPath)
	if err != nil || !reflect.DeepEqual(exported, p) {
		t.Fatalf("exported pool = %+v, %v; want %+v", exported, err, p)
	}
	// Running daemon blocks resume.
	lock, err := (control.Files{Dir: l.State}).Acquire()
	if err != nil {
		t.Fatal(err)
	}
	c, err := resumeSetup(l, nil)
	_ = lock.Release()
	if err == nil || c != nil {
		t.Fatal("resumeSetup allowed running daemon")
	}
}

func TestFreshHomeAllowsUnixControlLocks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("BIVOUAC_HOME", home)
	l, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"daemon.lock", "command.lock", "force.lock"} {
		if err := os.WriteFile(filepath.Join(l.State, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := freshHome(l); err != nil {
		t.Fatalf("freshHome rejected control lock files: %v", err)
	}
	if err := os.WriteFile(filepath.Join(l.State, "instances.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := freshHome(l); err == nil {
		t.Fatal("freshHome accepted existing instances.json")
	}
	var out bytes.Buffer
	w, err := parseMacOSWizard(nil, strings.NewReader("\n"), &out)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := w.confirm("", "Accept default yes?", true); err != nil || !ok {
		t.Fatalf("confirm defaultYes=true = %v, %v", ok, err)
	}
}
