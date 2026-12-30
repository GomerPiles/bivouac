//go:build windows && amd64

package main

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/perf"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func TestSetupGuestChoices(t *testing.T) {
	for _, args := range [][]string{
		{"--check-linux", "--pool", "pool.toml"},
		{"--check-linux", "--non-interactive", "--linux", "image.zip", "--ssh-key", "path"},
		{"--check-linux", "--linux", "image.zip", "--linux-user", "runner"},
		{"--linux", "image.zip", "--linux-source", "source.json"},
		{"--linux-source", "source.json", "--linux-sha256", "pin"},
		{"--linux", "options.json", "--linux-sha256", "pin"},
		{"--hcs-image-dir", "images", "--windows", "sandbox"},
		{"--hcs-image-dir", "images", "--windows-image", "one"},
		{"--hcs-image-dir", "images", "--non-interactive"},
		{"--pack-linux", "image.zip", "--save"},
		{"--prepare-linux"},
	} {
		w, err := parseWizard(args, noSetupInput{}, io.Discard)
		if err == nil {
			err = w.validate(setup.WindowsGuests{Windows: "sandbox", Linux: true}, false)
		}
		if err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	w, err := parseWizard([]string{"--plan", "--hcs-image-dir", "images"}, noSetupInput{}, io.Discard)
	if err != nil || w.flags["windows"] != "hcs" {
		t.Fatal("missing HCS selection", err)
	}
	w, err = parseWizard([]string{"--check-linux", "--non-interactive", "--linux-source", "options.json", "--linux-helper", "helper", "--ssh-key", "path"}, noSetupInput{}, io.Discard)
	if err != nil || w.validate(setup.WindowsGuests{Windows: "sandbox", Linux: true}, false) != nil {
		t.Fatal("standalone factory required unrelated inputs", err)
	}
}

func TestLinuxProvisionMemory(t *testing.T) {
	for _, tc := range []struct {
		available, headroom uint64
		want                int
	}{
		{12000, 8192, 4096}, {9000, 8192, 3072}, {8192, 4096, 2048},
		{7168, 4096, 2048}, {7167, 8192, 0}, {8192, 4095, 0},
	} {
		s := perf.Sample{AvailableBytes: tc.available << 20, Commit: &perf.CommitSpace{LimitBytes: tc.headroom << 20}}
		got, err := linuxProvisionMemory(s)
		if got != tc.want || (err != nil) != (tc.want == 0) {
			t.Errorf("%+v got %d, %v", tc, got, err)
		}
	}
	if _, err := linuxProvisionMemory(perf.Sample{}); err == nil {
		t.Fatal("missing commit counter")
	}
}

func TestStageLinuxHelper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helper")
	data := []byte("linux helper")
	pin := fmt.Sprintf("%x", sha256.Sum256(data))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	dest, err := stageLinuxHelper(parent, path, pin)
	if err != nil || filepath.Dir(dest) != parent {
		t.Fatal("private helper staging failed", err)
	}
	if err := os.WriteFile(dest, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := stageLinuxHelper(parent, path, pin); err == nil {
		t.Fatal("accepted modified staged helper")
	}
	if _, err := stageLinuxHelper(t.TempDir(), path, strings.Repeat("a", 64)); err == nil {
		t.Fatal("accepted modified package helper")
	}
}

func TestSetupLinuxColdBoots(t *testing.T) {
	l := setupHome(t)
	trial := linuxTrial(l, config.Crosvm{Root: filepath.Join(l.VMs, "linux"), SSHKey: "path"})
	if !trial.setup || !trial.ssh.RequirePrepared || trial.ssh.Key != "path" || trial.options.Root == filepath.Join(l.VMs, "linux") || !trial.options.GPU {
		t.Fatal("trial settings")
	}
	for _, mode := range []string{"success", "cleanup", "machine_id_sha256", "ssh_host_key_sha256", "missing"} {
		calls := 0
		err := verifyColdBoots(t.Context(), &trial, func(tr *crosvmTrial, _ context.Context, _ io.Writer) error {
			calls++
			if mode == "cleanup" {
				return errors.New("incomplete cleanup")
			}
			if mode == "missing" {
				return nil
			}
			tr.identity = map[string]string{}
			for _, name := range []string{"machine_id_sha256", "ssh_host_key_sha256"} {
				id := calls
				if name == mode {
					id = 1
				}
				tr.identity[name] = fmt.Sprintf("%064x", id)
			}
			return nil
		})
		if (err == nil) != (mode == "success") || (calls == 1) != (mode == "cleanup" || mode == "missing") {
			t.Errorf("%s after %d runs: %v", mode, calls, err)
		}
	}
}

func TestSetupLinuxBuildPackInstall(t *testing.T) {
	ctx := t.Context()
	l := setupHome(t)
	dir := t.TempDir()
	write := func(root, name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	header := elf.Header64{Ident: [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1}
	helper, err := binary.Append(nil, binary.LittleEndian, header)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("fixture")
	pin := fmt.Sprintf("%x", sha256.Sum256(data))
	dll := []byte("renderer")
	write(dir, "gfxstream_backend.dll", dll)
	src := config.Crosvm{
		Root: filepath.Join(dir, "root"), User: "runner",
		Binary: write(dir, "crosvm.exe", data), BinarySHA256: pin, GfxstreamSHA256: fmt.Sprintf("%x", sha256.Sum256(dll)), QemuImg: write(dir, "qemu-img.exe", data),
		CloudRoot: true, BaselineName: "generic", Baseline: write(dir, "source.raw", data),
		Kernel: write(dir, "kernel", data), KernelSHA256: pin, Initrd: write(dir, "initrd", data), InitrdSHA256: pin,
		Helper: write(dir, "helper", helper), SSHKey: write(dir, "placeholder", data),
	}
	id, err := linuxBuildID(ctx, src, "")
	if err != nil {
		t.Fatal(err)
	}
	other := src
	other.SSHKey = ""
	if same, err := linuxBuildID(ctx, other, ""); err != nil || same != id {
		t.Fatal("local key in build fingerprint")
	}
	other.User = "different"
	if changed, err := linuxBuildID(ctx, other, ""); err != nil || changed == id {
		t.Fatal("missing account in build fingerprint")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := linuxBuildID(stopped, src, ""); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	builds := 0
	run := func(tr *crosvmTrial, _ context.Context, _ io.Writer) error {
		builds++
		if tr.options.Root == src.Root || tr.ssh.RequirePrepared || !tr.setup || tr.options.Baseline != src.Baseline || tr.options.GfxstreamSHA256 != src.GfxstreamSHA256 || filepath.Base(tr.outputRoot) != "Linux-Images" {
			t.Fatal("unsafe factory inputs")
		}
		if err := os.Mkdir(tr.outputRoot, 0700); err != nil {
			return err
		}
		write(tr.outputRoot, "disk.raw", data)
		receipt := fmt.Sprintf(`{"owner":{"HelperSHA256":"%x"},"bytes":%d,"sanitized":true,"clean_shutdown":true,"native_absent":true}`, sha256.Sum256(helper), len(data))
		write(tr.outputRoot, "manifest.json", []byte(receipt))
		return nil
	}
	w := wizard{out: io.Discard}
	built, err := w.buildLinux(ctx, l, src, run)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := w.buildLinux(ctx, l, src, run); err != nil || again.Baseline != built.Baseline || builds != 1 {
		t.Fatal("failed to reuse complete capture", err)
	}
	c := &config.Config{Providers: map[string]config.Provider{"linux": {Type: "crosvm", Crosvm: &built}}}
	archive := filepath.Join(dir, "bivouac-linux.zip")
	var out strings.Builder
	w.out = &out
	digest, err := w.exportLinux(ctx, l, c, "", archive)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(out.String())
	if digest != fields[len(fields)-1] {
		t.Fatal("missing ZIP digest")
	}
	p := setup.Pool{URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42, RunnerGroup: "Default", WindowsLabels: []string{"Windows"}, LinuxLabels: []string{"Linux"}, LinuxSHA256: digest}
	encoded, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	poolPath := write(dir, "pool.toml", encoded)
	p, err = readPool(poolPath)
	if err != nil {
		t.Fatal(err)
	}
	fromPool, err := parseWizard([]string{"--non-interactive", "--pool", poolPath, "--ssh-key", src.SSHKey, "--trust-sandbox", "--app-key-file", "path", "--save"}, noSetupInput{}, io.Discard)
	if err != nil || fromPool.poolLinux(poolPath, p) != nil || fromPool.validate(setup.WindowsGuests{Windows: "sandbox", Linux: true}, false) != nil || fromPool.flags["linux"] != archive || fromPool.flags["linux-sha256"] != digest {
		t.Fatal("pool ZIP discovery failed", err)
	}
	fromPool.flags["linux-sha256"] = strings.Repeat("0", 64)
	if fromPool.poolLinux(poolPath, p) == nil {
		t.Fatal("ignored conflicting ZIP pin")
	}
	if _, err := parseWizard([]string{"--export-pool", "pool.toml", "--pack-linux", "bivouac-linux.zip", "--prepare-linux"}, noSetupInput{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	w, err = parseWizard([]string{"--non-interactive", "--check-linux", "--linux", archive, "--linux-sha256", digest, "--ssh-key", src.SSHKey}, noSetupInput{}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.validate(setup.WindowsGuests{Windows: "sandbox", Linux: true}, false); err != nil {
		t.Fatal(err)
	}
	got, err := w.linuxImage(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	if err := setup.CheckLinux(got); err != nil {
		t.Fatal(err)
	}
	if !got.CloudRoot || got.Baseline == built.Baseline || got.Root != filepath.Join(l.VMs, "linux") || got.SSHKey != src.SSHKey || !got.GPU {
		t.Fatal("import did not rebase paths")
	}
	write(filepath.Dir(built.Baseline), "manifest.json", []byte("{}"))
	if _, err := w.buildLinux(ctx, l, src, run); err == nil || builds != 1 {
		t.Fatal("overwrote incomplete capture")
	}
}

func TestLinuxSetupRequiresIdleHome(t *testing.T) {
	l := setupHome(t)
	if err := os.MkdirAll(l.State, 0700); err != nil {
		t.Fatal(err)
	}
	files := control.Files{Dir: l.State}
	if err := files.WriteMode(control.ModeOn); err != nil {
		t.Fatal(err)
	}
	if idleForSetup(l) == nil {
		t.Fatal("allowed CI on")
	}
	if err := files.WriteMode(control.ModeOff); err != nil {
		t.Fatal(err)
	}
	if err := idleForSetup(l); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"invalid", `{"controller_id":"test","instances":{"one":{"phase":"running"}}}`, `{"controller_id":"test","instances":{"one":{"phase":"failed","cleanup_pending":true}}}`} {
		if err := os.WriteFile(filepath.Join(l.State, "instances.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if idleForSetup(l) == nil {
			t.Fatal("allowed ambiguous state or retained instance")
		}
	}
}
