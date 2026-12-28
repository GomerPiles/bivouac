package setup

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
)

func stagedLinux(t *testing.T) (config.Crosvm, string) {
	t.Helper()
	dir := t.TempDir()
	stage := func(name string) string {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("sample"), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte("sample")))
	stage("runtime/graphics.DLL")
	stage("runtime/gfxstream_backend.dll")
	stage("linux/manifest.json")
	return config.Crosvm{
		Binary: stage("runtime/crosvm.exe"), BinarySHA256: pin, GfxstreamSHA256: pin, QemuImg: stage("runtime/qemu-img.exe"),
		Baseline: stage("linux/disk.raw"), Kernel: stage("linux/kernel"), KernelSHA256: pin,
		Initrd: stage("linux/initrd"), InitrdSHA256: pin, Helper: stage("helper"), User: "ciuser",
		SSHKey: filepath.Join(t.TempDir(), "identity"), CPU: 4, Root: t.TempDir(), BaselineName: "old-image",
	}, dir
}

func TestPortableLinux(t *testing.T) {
	src, dir := stagedLinux(t)
	b, err := ExportLinux(src, dir)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(`:\`)) || bytes.Contains(b, []byte("identity")) || bytes.Contains(b, []byte("old-image")) {
		t.Fatal("portable manifest includes local fields")
	}
	dst, target := stagedLinux(t)
	got, err := ImportLinux(b, target)
	if err != nil {
		t.Fatal(err)
	}
	dst.SSHKey, dst.Root, dst.CPU, dst.BaselineName = "", "", 0, "prepared"
	if got != dst {
		t.Fatal("staged paths or settings did not round trip")
	}
	for _, asset := range []string{dst.Baseline, dst.Helper, dst.QemuImg, filepath.Join(target, "runtime", "graphics.DLL"), filepath.Join(target, "runtime", "gfxstream_backend.dll")} {
		if err := os.WriteFile(asset, []byte("change"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ImportLinux(b, target); err == nil {
			t.Fatal("changed asset accepted")
		}
		if err := os.WriteFile(asset, []byte("sample"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"../helper", "/helper", "D:/helper", "helper:stream", "helper.", "linux/../helper"} {
		if _, err := ImportLinux(bytes.ReplaceAll(b, []byte(`"helper": "helper"`), []byte(`"helper": "`+name+`"`)), target); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	if err := os.WriteFile(filepath.Join(target, "runtime", "extra.dll"), []byte("extra"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportLinux(b, target); err == nil {
		t.Fatal("unexpected runtime DLL accepted")
	}
}

func TestPortableRuntimeLayout(t *testing.T) {
	c, dir := stagedLinux(t)
	c.QemuImg = filepath.Join(dir, "RUNTIME", "qemu-img.exe")
	b, err := ExportLinux(c, dir)
	if err != nil {
		t.Fatal("failed to deduplicate tool directory", err)
	}
	for _, ext := range []string{".local", ".manifest"} {
		if err := os.WriteFile(c.Binary+ext, []byte("unexpected"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ImportLinux(b, dir); err == nil {
			t.Fatal("accepted loader sidecar", ext)
		}
		if err := os.Remove(c.Binary + ext); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(c.Binary, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportLinux(b, dir); err == nil {
		t.Fatal("accepted hard-linked executable")
	}
}

func TestPortableRejectsInvalidSource(t *testing.T) {
	c, dir := stagedLinux(t)
	for _, change := range []func(*config.Crosvm){
		func(v *config.Crosvm) { v.SSHKey = filepath.Join(dir, "identity") },
		func(v *config.Crosvm) { v.KernelSHA256 = strings.Repeat("0", 64) },
		func(v *config.Crosvm) { v.GfxstreamSHA256 = strings.Repeat("0", 64) },
		func(v *config.Crosvm) { v.Binary = filepath.Join(t.TempDir(), "other") },
		func(v *config.Crosvm) { v.Helper = v.Kernel },
	} {
		bad := c
		change(&bad)
		if _, err := ExportLinux(bad, dir); err == nil || strings.Contains(err.Error(), dir) {
			t.Fatal("invalid source accepted or exposed a path")
		}
	}
}

func TestPortableRejectsSymlink(t *testing.T) {
	c, dir := stagedLinux(t)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(c.Helper, link); err != nil {
		t.Skip("symlinks unavailable")
	}
	c.Helper = link
	if _, err := ExportLinux(c, dir); err == nil {
		t.Fatal("symlink accepted")
	}
}
