package setup

import (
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

func preparedRuntime(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"runtime/crosvm.exe", "runtime/gfxstream_backend.dll", "runtime/render.dll", "qemu/qemu-img.exe", "qemu/codec.DLL", RuntimeNotices} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestImportRuntime(t *testing.T) {
	stage, parent := t.TempDir(), t.TempDir()
	pin, err := StageRuntime(t.Context(), preparedRuntime(t), stage)
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(stage, RuntimeFolder, pin)
	if err := VerifyRuntime(t.Context(), src, pin); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(parent, pin)
	want := config.Crosvm{
		Binary: filepath.Join(dst, "runtime", "crosvm.exe"), QemuImg: filepath.Join(dst, "qemu", "qemu-img.exe"),
		BinarySHA256:    fmt.Sprintf("%x", sha256.Sum256([]byte("runtime/crosvm.exe"))),
		GfxstreamSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("runtime/gfxstream_backend.dll"))),
	}
	for range 2 {
		got, err := ImportRuntime(t.Context(), src, strings.ToUpper(pin), parent)
		if err != nil || got != want {
			t.Fatalf("unexpected runtime: %v", err)
		}
	}
	extra := filepath.Join(dst, "qemu", "extra.dll")
	if err := os.WriteFile(extra, []byte("extra"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportRuntime(t.Context(), src, pin, parent); err == nil {
		t.Fatal("reused modified runtime")
	}
	if _, err := os.Stat(extra); err != nil {
		t.Fatal("changed an existing runtime")
	}
	if err := RepairRuntime(t.Context(), src, pin, parent); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRuntime(t.Context(), dst, pin); err != nil {
		t.Fatal(err)
	}
	kept, err := filepath.Glob(dst + ".damaged-*")
	if err != nil || len(kept) != 1 {
		t.Fatal("lost original tree")
	}
	if _, err := os.Stat(filepath.Join(kept[0], "qemu", "extra.dll")); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeRejectsChangedBundle(t *testing.T) {
	withoutDLL := preparedRuntime(t)
	if err := os.Remove(filepath.Join(withoutDLL, "runtime", "gfxstream_backend.dll")); err != nil {
		t.Fatal(err)
	}
	if _, err := StageRuntime(t.Context(), withoutDLL, t.TempDir()); err == nil {
		t.Fatal("packaged a runtime without gfxstream")
	}
	for _, change := range []string{"missing", "extra", "wrong", "executable", "unlisted"} {
		stage, parent := t.TempDir(), t.TempDir()
		pin, err := StageRuntime(t.Context(), preparedRuntime(t), stage)
		if err != nil {
			t.Fatal(err)
		}
		src := filepath.Join(stage, RuntimeFolder, pin)
		switch change {
		case "missing":
			err = os.Remove(filepath.Join(src, "runtime", "render.dll"))
		case "extra":
			err = os.WriteFile(filepath.Join(src, "runtime", "extra.dll"), []byte("file"), 0600)
		case "wrong":
			err = os.WriteFile(filepath.Join(src, "qemu", "qemu-img.exe"), []byte("wrong"), 0600)
		case "executable":
			err = os.WriteFile(filepath.Join(src, "qemu", "extra.exe"), []byte("extra"), 0600)
		case "unlisted":
			err = os.WriteFile(filepath.Join(src, "file"), []byte("other"), 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyRuntime(t.Context(), src, pin); err == nil {
			t.Fatalf("verified %s", change)
		}
		if _, err := ImportRuntime(t.Context(), src, pin, parent); err == nil {
			t.Fatalf("accepted %s", change)
		}
		if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
			t.Fatal("left unverified files")
		}
	}
}

func TestRuntimeRejectsAliasesAndCancellation(t *testing.T) {
	src := preparedRuntime(t)
	extra := filepath.Join(t.TempDir(), "identity")
	if err := os.Link(filepath.Join(src, "runtime", "render.dll"), extra); err != nil {
		t.Fatal(err)
	}
	if _, err := StageRuntime(t.Context(), src, t.TempDir()); err == nil {
		t.Fatal("accepted linked DLL")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := StageRuntime(ctx, src, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}
