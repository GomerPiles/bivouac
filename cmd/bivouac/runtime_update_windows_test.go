//go:build windows && amd64

package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func runtimeFixture(t *testing.T, version string) (string, selfupdate.Asset) {
	t.Helper()
	src, stage := t.TempDir(), t.TempDir()
	write := func(root, file string) {
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(version), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"runtime/crosvm.exe", "runtime/gfxstream_backend.dll", "qemu/qemu-img.exe", "qemu/" + version + ".dll", setup.RuntimeNotices} {
		write(src, name)
	}
	for _, name := range []string{"bivouac.exe", "bivouac-linux-amd64", "bivouac-vmhost.exe"} {
		write(stage, name)
	}
	pin, err := setup.StageRuntime(t.Context(), src, stage)
	if err != nil {
		t.Fatal(err)
	}
	return stage, selfupdate.Asset{RuntimeSHA256: pin, LinuxHelperSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(version)))}
}

func managedConfig(t *testing.T, e env, old selfupdate.Asset) config.Crosvm {
	t.Helper()
	layout := e.layout
	size, err := setup.Size(hostinfo.Info{CPUs: 12, MemoryBytes: 16 << 30})
	if err != nil {
		t.Fatal(err)
	}
	pool := setup.Pool{URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42, RunnerGroup: "Default", LinuxLabels: []string{"Linux"}}
	pin := strings.Repeat("a", 64)
	input := config.Crosvm{ManagedRuntime: true, ManagedHelper: true, Root: t.TempDir(), User: "ciuser", Helper: filepath.Join(layout.BaselineInputs, "bivouac-linux-"+old.LinuxHelperSHA256), BaselineName: "prepared", Baseline: filepath.Join(t.TempDir(), "disk.raw"), Kernel: filepath.Join(t.TempDir(), "vmlinuz"), Initrd: filepath.Join(t.TempDir(), "initrd"), KernelSHA256: pin, InitrdSHA256: pin}
	data, err := size.Config(pool, "0123456789abcdef", setup.WindowsOptions{Linux: &input})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(layout.Config, data, 0600); err != nil {
		t.Fatal(err)
	}
	return input
}

func TestManagedProviderCommandsResolveTools(t *testing.T) {
	e := newUpdateTestEnv(t)
	managedConfig(t, e, selfupdate.Asset{LinuxHelperSHA256: strings.Repeat("b", 64)})
	for _, args := range [][]string{{"list"}, {"cleanup", "--dry-run"}} {
		if err := e.vzCmd(t.Context(), args); err == nil || !strings.Contains(err.Error(), "private Crosvm runtime") {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

func buildUpdateCLI(t *testing.T, dir string) {
	t.Helper()
	target := filepath.Join(dir, "bivouac.exe")
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", target, "./testdata/updatecli")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build test CLI: %v: %s", err, out)
	}
}

func TestManagedRuntimeSwapAndRollback(t *testing.T) {
	e := newUpdateTestEnv(t)
	ctx := t.Context()
	install, old := runtimeFixture(t, "old")
	stage, next := runtimeFixture(t, "next")
	buildUpdateCLI(t, install)
	layout := e.layout
	managedConfig(t, e, old)
	data, err := os.ReadFile(layout.Config)
	if err != nil {
		t.Fatal(err)
	}
	host, err := e.buildHostEnv(install)
	if err != nil || !host.ManagedCrosvm || !host.ManagedHelper {
		t.Fatal(err)
	}
	if err = e.stageRuntimeSet(ctx, releaseChange{host: host, stage: install, install: install, asset: old}); err != nil {
		t.Fatal(err)
	}
	check := func(version string, asset selfupdate.Asset) {
		t.Helper()
		cfg, err := config.Load(layout.Config)
		if err != nil {
			t.Fatal(err)
		}
		if err = e.bindTools(ctx, cfg.Providers["linux"].Crosvm, asset.RuntimeSHA256, asset.LinuxHelperSHA256); err != nil {
			t.Fatal(err)
		}
		v := cfg.Providers["linux"].Crosvm
		for _, path := range []string{v.Binary, v.QemuImg, v.Helper, filepath.Join(filepath.Dir(v.QemuImg), version+".dll"), filepath.Join(install, setup.RuntimeNotices)} {
			if b, err := os.ReadFile(path); err != nil || string(b) != version {
				t.Fatalf("wrong %s for %s: %v", filepath.Base(path), version, err)
			}
		}
	}
	if err = e.stageRuntimeSet(ctx, releaseChange{host: host, stage: stage, install: install, asset: next}); err != nil {
		t.Fatal(err)
	}
	check("old", old)
	store := e.selfUpdateStore()
	store.InstalledRuntimeSHA256 = old.RuntimeSHA256
	if _, err = store.SwapFiles("old", "next", stage, install, bundleInstallFiles(host.Platform)); err != nil {
		t.Fatal(err)
	}
	check("next", next)
	oldDLL := filepath.Join(layout.BaselineInputs, "runtime", old.RuntimeSHA256, "qemu", "old.dll")
	if err = os.WriteFile(oldDLL, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = e.updateRollback(ctx, true, io.Discard); err == nil {
		t.Fatal("restored a damaged runtime")
	}
	check("next", next)
	if err = os.WriteFile(oldDLL, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = e.updateRollback(ctx, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	check("old", old)
	if b, err := os.ReadFile(layout.Config); err != nil || string(b) != string(data) {
		t.Fatal("rewrote configuration")
	}
	if err := os.WriteFile(filepath.Join(install, "reject-old"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.updateRollback(ctx, true, io.Discard); err == nil || !strings.Contains(err.Error(), "restored setup --check-runtime") {
		t.Fatalf("missed restored CLI failure: %v", err)
	}
}

func TestExternalRuntimePreserved(t *testing.T) {
	e := newUpdateTestEnv(t)
	stage, asset := runtimeFixture(t, "new")
	host := selfupdate.HostEnv{ExternalCrosvm: true}
	if err := e.stageRuntimeSet(t.Context(), releaseChange{host: host, stage: stage, install: t.TempDir(), asset: asset}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.layout.BaselineInputs, "runtime")); !os.IsNotExist(err) {
		t.Fatal("staged private files for external tools")
	}
	tools := config.Crosvm{Binary: "external", Helper: "pinned"}
	original := tools
	if err := e.bindTools(t.Context(), &tools, asset.RuntimeSHA256, asset.LinuxHelperSHA256); err != nil || tools != original {
		t.Fatal("changed operator tools")
	}
}
func TestRuntimeChangeGuard(t *testing.T) {
	e := newUpdateTestEnv(t)
	install, asset := runtimeFixture(t, "one")
	cfg := managedConfig(t, e, asset)
	if err := e.verifyRollbackRuntime(t.Context(), selfupdate.BackupRecord{InstallDir: install}); err == nil {
		t.Fatal("managed host accepted unbundled backup")
	}
	unlock, err := e.lockRuntimeChange(asset.RuntimeSHA256, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.lockRuntimeChange(asset.RuntimeSHA256, false); err == nil {
		t.Fatal("root not locked")
	}
	unlock()
	if err = os.Mkdir(filepath.Join(cfg.Root, "retained"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = e.lockRuntimeChange(asset.RuntimeSHA256, false); err == nil || !strings.Contains(err.Error(), "retained") {
		t.Fatalf("guard: %v", err)
	}
}

func TestForceRepairManagedCopies(t *testing.T) {
	e := newUpdateTestEnv(t)
	ctx := t.Context()
	stage, asset := runtimeFixture(t, "next")
	c := releaseChange{stage: stage, install: t.TempDir(), asset: asset, host: selfupdate.HostEnv{ManagedCrosvm: true, ManagedHelper: true}}
	if err := e.stageRuntimeSet(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(c.install, setup.RuntimeFolder, asset.RuntimeSHA256, "qemu", "next.dll"),
		filepath.Join(e.layout.BaselineInputs, "runtime", asset.RuntimeSHA256, "runtime", "gfxstream_backend.dll"),
		filepath.Join(e.layout.BaselineInputs, "bivouac-linux-"+asset.LinuxHelperSHA256)} {
		if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.stageRuntimeSet(ctx, c); err == nil {
		t.Fatal("silent repair")
	}
	c.force = true
	if err := e.stageRuntimeSet(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := e.verifyRuntimeSet(ctx, c.host, c.install, asset.RuntimeSHA256, asset.LinuxHelperSHA256); err != nil {
		t.Fatal(err)
	}
}
