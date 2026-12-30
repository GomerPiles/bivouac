//go:build windows && amd64

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func TestResumeSetup(t *testing.T) {
	l := setupHome(t)
	if c, err := resumeSetup(l, nil); err != nil || c != nil {
		t.Fatal("recognized a fresh home")
	}
	if _, err := os.Stat(l.State); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("resume created state")
	}
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	s, err := setup.Size(hostinfo.Info{CPUs: 12, MemoryBytes: 16 << 30})
	if err != nil {
		t.Fatal(err)
	}
	p := setup.Pool{URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42, RunnerGroup: "Default", WindowsLabels: []string{"Windows"}, LinuxLabels: []string{"Linux"}}
	h := config.HCS{Image: "windows", GuestName: "image", GuestUser: "ciuser", RunnerDir: `C:\actions-runner`}
	pin := strings.Repeat("a", 64)
	linux := config.Crosvm{
		Root: filepath.Join(l.VMs, "linux"), Binary: `D:\runtime.exe`, BinarySHA256: pin, GfxstreamSHA256: pin,
		QemuImg: `D:\qemu-img.exe`, BaselineName: "linux", Baseline: `D:\disk.raw`,
		Kernel: `D:\kernel`, KernelSHA256: pin, Initrd: `D:\initrd`, InitrdSHA256: pin,
		Helper: `D:\helper`, User: "ciuser", SSHKey: `D:\identity`,
	}
	data, err := s.Config(p, "0123456789abcdef", setup.WindowsOptions{Windows: config.Provider{HCS: &h}, Linux: &linux})
	if err != nil {
		t.Fatal(err)
	}
	if err := publishNew(l.Config, data); err != nil {
		t.Fatal(err)
	}
	if c, err := resumeSetup(l, &p); err != nil || c != nil {
		t.Fatal("recognized an unmanaged config")
	}
	if err := writeSetupReceipt(l, data); err != nil {
		t.Fatal(err)
	}
	if err := writeSetupReceipt(l, nil); err == nil {
		t.Fatal("replaced an existing receipt")
	}
	for _, pool := range []*setup.Pool{nil, &p} {
		c, err := resumeSetup(l, pool)
		if err != nil || c == nil || c.GitHub.PrivateKeySecret != "github-app-0123456789abcdef" {
			t.Fatalf("could not resume saved configuration: %v", err)
		}
	}
	p.LinuxLabels = []string{"different"}
	if c, err := resumeSetup(l, &p); err == nil || c != nil {
		t.Fatal("accepted a different pool")
	}
	files := control.Files{Dir: l.State}
	lock, err := files.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	c, err := resumeSetup(l, nil)
	if releaseErr := lock.Release(); releaseErr != nil {
		t.Fatal(releaseErr)
	}
	if err == nil || c != nil {
		t.Fatal("accepted a running manager")
	}
	if err := os.WriteFile(filepath.Join(l.State, "mode"), []byte("on"), 0600); err != nil {
		t.Fatal(err)
	}
	if c, err := resumeSetup(l, nil); err == nil || c != nil {
		t.Fatal("accepted on mode")
	}
	if err := os.WriteFile(filepath.Join(l.State, "mode"), []byte("off"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Config, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if c, err := resumeSetup(l, nil); err == nil || c != nil {
		t.Fatal("accepted changes to the saved config")
	}
}
