package setup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
)

func linuxZipInput(t *testing.T) config.Crosvm {
	t.Helper()
	c, dir := stagedLinux(t)
	c.QemuImg = filepath.Join(t.TempDir(), "qemu-img.exe")
	for _, path := range []string{c.QemuImg, filepath.Join(filepath.Dir(c.QemuImg), "qemu.dll"), c.SSHKey, filepath.Join(dir, "runtime", "unrelated")} {
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	data := fmt.Sprintf(`{"owner":{"HelperSHA256":"%s","ControllerID":"source-id"},"source":"source-path","clean_shutdown":true,"sanitized":true,"native_absent":true,"bytes":6}`, c.BinarySHA256)
	if err := os.WriteFile(filepath.Join(dir, "linux", "manifest.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLinuxZip(t *testing.T) {
	c := linuxZipInput(t)
	parent := filepath.Join(t.TempDir(), "images")
	archive := filepath.Join(t.TempDir(), "linux.zip")
	pin, err := PackLinux(t.Context(), c, archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PackLinux(t.Context(), c, archive); err == nil {
		t.Fatal("replaced existing archive")
	}
	if _, err := UnpackLinux(t.Context(), archive, strings.Repeat("0", 64), parent); err == nil {
		t.Fatal("accepted wrong digest")
	}
	if _, err := os.Stat(parent); !os.IsNotExist(err) {
		t.Fatal("created output before digest verification")
	}
	got, err := UnpackLinux(t.Context(), archive, pin, parent)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, pin)
	if got.Baseline != filepath.Join(dir, linuxDisk) || got.User != c.User || got.SSHKey != "" || got.Root != "" || got.BinarySHA256 != c.BinarySHA256 || got.GfxstreamSHA256 != c.GfxstreamSHA256 {
		t.Fatal("incorrect portable settings")
	}
	for _, name := range []string{"qemu/qemu.dll", "runtime/graphics.DLL", "runtime/gfxstream_backend.dll", linuxReceipt, linuxIndex} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || bytes.Contains(b, []byte("source-")) || bytes.Contains(b, []byte("identity")) {
			t.Fatalf("missing or private data in %s", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "runtime", "unrelated")); !os.IsNotExist(err) {
		t.Fatal("included unrelated files")
	}
	if again, err := UnpackLinux(t.Context(), archive, pin, parent); err != nil || again != got {
		t.Fatalf("cannot reuse verified ZIP: %v", err)
	}
	index, err := os.ReadFile(filepath.Join(dir, linuxIndex))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := importLinux(ctx, index, dir); !errors.Is(err, context.Canceled) {
		t.Fatal("final verification ignored cancellation")
	}
	if err := os.WriteFile(got.Helper, []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := UnpackLinux(t.Context(), archive, pin, parent); err == nil {
		t.Fatal("accepted modified unpacked helper")
	}
	if b, err := os.ReadFile(got.Helper); err != nil || string(b) != "altered" {
		t.Fatal("overwrote existing files")
	}
}

func TestLinuxZipExportRefusesChanges(t *testing.T) {
	c := linuxZipInput(t)
	out := filepath.Join(t.TempDir(), "linux.zip")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := PackLinux(ctx, c, out); err == nil {
		t.Fatal("ignored cancellation")
	}
	bad := c
	bad.Helper = c.SSHKey
	if _, err := PackLinux(t.Context(), bad, out); err == nil {
		t.Fatal("accepted SSH key as asset")
	}
	bad = c
	bad.GfxstreamSHA256 = strings.Repeat("0", 64)
	if _, err := PackLinux(t.Context(), bad, out); err == nil {
		t.Fatal("accepted a stale gfxstream pin")
	}
	c.KernelSHA256 = strings.Repeat("0", 64)
	if _, err := PackLinux(t.Context(), c, out); err == nil {
		t.Fatal("accepted stale pin")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("published failed export")
	}
}

func TestLinuxZipRejectsUnsafeEntries(t *testing.T) {
	c := linuxZipInput(t)
	dir := t.TempDir()
	source := filepath.Join(dir, "linux.zip")
	if _, err := PackLinux(t.Context(), c, source); err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(source)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = z.Close() }()
	for _, mutate := range []func(*zip.File){
		func(f *zip.File) { f.Name = "../escape" },
		func(f *zip.File) { f.Name = "runtime/../escape.dll" },
		func(f *zip.File) { f.Name = "runtime/bad:stream.dll" },
		func(f *zip.File) { f.SetMode(os.ModeSymlink) },
		func(f *zip.File) { f.UncompressedSize64 = maxLinuxDisk + 1 },
		func(f *zip.File) { f.Name = linuxIndex },
	} {
		entry := *z.File[0]
		mutate(&entry)
		files := append([]*zip.File{&entry}, z.File[1:]...)
		if _, _, err := linuxZipPlan(&zip.Reader{File: files}); err == nil {
			t.Fatal("accepted unsafe ZIP entry")
		}
	}
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnpackLinux(t.Context(), source, fmt.Sprintf("%x", sha256.Sum256(data)), dir); err != nil {
		t.Fatal(err)
	}
}
