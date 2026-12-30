//go:build windows && amd64

package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/secret"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vmhost"
)

func setupHome(t *testing.T) paths.Layout {
	t.Helper()
	t.Setenv("BIVOUAC_HOME", filepath.Join(t.TempDir(), "home"))
	l, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestSetupOnPreparedHost(t *testing.T) {
	l := setupHome(t)
	sizing, err := setup.Size(hostinfo.Info{CPUs: 12, MemoryBytes: 16 << 30})
	if err != nil {
		t.Fatal(err)
	}
	w := wizard{in: bufio.NewScanner(strings.NewReader("n\n")), out: io.Discard}
	info := vmhost.Info{Images: []string{"windows"}, ImageContracts: map[string]int{"windows": guestagent.WindowsContract}, ImageGuests: map[string]vmhost.ImageGuest{"windows": {Name: "ci-image", User: "ciuser"}}, MaxCPU: 8, MaxMemoryMB: 8192}
	h, err := w.windowsImage(info, sizing)
	if err != nil {
		t.Fatal(err)
	}
	info.ImageGuests = nil
	if _, err = w.windowsImage(info, sizing); err == nil {
		t.Fatal("missing guest accepted")
	}
	pool := setup.Pool{URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42, RunnerGroup: "Default", WindowsLabels: []string{"Windows"}, LinuxLabels: []string{"Linux"}}
	pin := strings.Repeat("a", 64)
	linux := config.Crosvm{Root: filepath.Join(l.VMs, "linux"), Binary: "D:\\runtime.exe", BinarySHA256: pin, GfxstreamSHA256: pin, QemuImg: "D:\\qemu-img.exe", BaselineName: "linux", Baseline: "D:\\disk.raw", Kernel: "D:\\kernel", KernelSHA256: pin, Initrd: "D:\\initrd", InitrdSHA256: pin, Helper: "D:\\helper", User: "ciuser", SSHKey: "D:\\identity"}
	const id = "1234567890abcdef"
	data, err := sizing.Config(pool, id, setup.WindowsOptions{Windows: config.Provider{HCS: &h}, Linux: &linux})
	if err != nil {
		t.Fatal(err)
	}
	store := secret.Memory{}
	if w.finish(t.Context(), l, data, store) == nil {
		t.Fatal("declined setup succeeded")
	}
	if _, err = os.Stat(l.State); !errors.Is(err, os.ErrNotExist) || len(store) != 0 {
		t.Fatal("declined setup changed home")
	}
	name := "github-app-" + id
	if err = saveSetup(t.Context(), l, data, name, []byte("fixture"), store); err != nil {
		t.Fatal(err)
	}
	if err = saveSetup(t.Context(), l, []byte("changed"), name, nil, store); err == nil {
		t.Fatal("rerun replaced config")
	}
	cfg, err := config.Load(l.Config)
	if err != nil || string(store[cfg.GitHub.PrivateKeySecret]) != "fixture" {
		t.Fatal("missing credential binding")
	}
	path := filepath.Join(t.TempDir(), "pool.toml")
	args := []string{"--export-pool", path}
	if err = setupCmd(t.Context(), args, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err = setupCmd(t.Context(), args, nil, io.Discard); err == nil {
		t.Fatal("overwrote pool profile")
	}
	b, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(b), id) || strings.Contains(string(b), "identity") {
		t.Fatal("pool export disclosed local settings")
	}
	if _, err = readPool(path); err != nil {
		t.Fatal(err)
	}
}

type racingStore struct {
	secret.Memory
	path string
}

func (s racingStore) Set(ctx context.Context, name string, b []byte) error {
	if err := os.WriteFile(s.path, []byte("other"), 0600); err != nil {
		return err
	}
	return s.Memory.Set(ctx, name, b)
}

func TestSetupConflict(t *testing.T) {
	l := setupHome(t)
	s := racingStore{secret.Memory{}, l.Config}
	if err := saveSetup(t.Context(), l, []byte("new"), "item", []byte("fixture"), s); err == nil {
		t.Fatal("concurrent configuration replaced")
	}
	data, err := os.ReadFile(l.Config)
	if err != nil || string(data) != "other" || len(s.Memory) != 0 {
		t.Fatal("failed publication left a credential or overwrote a file")
	}
}

func TestSetupPreservesExistingHome(t *testing.T) {
	for _, name := range []string{"mode", "instances.json", "daemon.pid"} {
		l := setupHome(t)
		if err := l.Ensure(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(l.State, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if freshHome(l) == nil {
			t.Fatalf("accepted existing %s", name)
		}
	}
}

func TestSetupEnrollment(t *testing.T) {
	ctx := t.Context()
	c := &config.Config{Providers: map[string]config.Provider{"windows": {Type: "hcs"}, "linux": {Type: "crosvm"}}}
	p := setup.Pool{URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42, RunnerGroup: "Default", WindowsLabels: []string{"Windows"}, LinuxLabels: []string{"Linux"}}
	if err := p.Apply(c, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	gh := github.NewFake()
	connected := false
	connect := func() (github.ScaleSets, error) { connected = true; return gh, nil }
	w := wizard{in: bufio.NewScanner(strings.NewReader("\ny\nyes\ny\n")), out: io.Discard}
	if ok, err := w.enroll(ctx, c, connect); err != nil || connected || ok {
		t.Fatal("default contacted GitHub")
	}
	for range 2 {
		if ok, err := w.enroll(ctx, c, connect); err != nil || !ok {
			t.Fatal(err)
		}
		for _, provider := range c.Providers {
			if len(gh.ScaleSetLabels(provider.ScaleSet)) != 2 {
				t.Fatal("shared label missing")
			}
		}
	}
	c.Providers["linux"].ScaleSetLabels[0] = "changed"
	if ok, err := w.enroll(ctx, c, connect); err == nil || ok {
		t.Fatal("accepted different routing")
	}
}

func TestSetupStartupRequiresSeparateConsent(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", ""}, {"n\ny\n", ""}, {"yes\n", "install"}, {"y\nn\n", "install"}, {"yes\ny\n", "install,start"},
	} {
		w := wizard{in: bufio.NewScanner(strings.NewReader(tc.input)), out: io.Discard}
		var calls string
		err := w.startup(t.Context(), func(context.Context) error { calls += "install"; return nil }, func(context.Context) error { calls += ",start"; return nil })
		if err != nil || calls != tc.want {
			t.Fatalf("input %q: %q, %v", tc.input, calls, err)
		}
	}
}
