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
)

func TestExportKit(t *testing.T) {
	for _, shared := range []bool{false, true} {
		src := preparedRuntime(t)
		c := poolSource()
		linux := c.Providers["lin"].Crosvm
		linux.Binary = filepath.Join(src, "runtime", "crosvm.exe")
		linux.QemuImg = filepath.Join(src, "qemu", "qemu-img.exe")
		if shared {
			dest := filepath.Join(src, "runtime", "qemu-img.exe")
			if err := os.Rename(linux.QemuImg, dest); err != nil {
				t.Fatal(err)
			}
			linux.QemuImg = dest
		}
		linux.BinarySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("runtime/crosvm.exe")))
		linux.GfxstreamSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("runtime/gfxstream_backend.dll")))
		for _, name := range []string{"identity", "settings.json", "other.exe", "disk.raw"} {
			if err := os.WriteFile(filepath.Join(src, "runtime", name), []byte("excluded"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		parent := t.TempDir()
		dest := filepath.Join(parent, "kit")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := ExportKit(ctx, c, dest); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		pin := linux.BinarySHA256
		linux.BinarySHA256 = strings.Repeat("0", 64)
		if err := ExportKit(t.Context(), c, dest); err == nil {
			t.Fatal("accepted changed binary")
		}
		if files, err := os.ReadDir(parent); err != nil || len(files) != 0 {
			t.Fatal("partial kit")
		}
		linux.BinarySHA256 = pin
		if err := ExportKit(t.Context(), c, dest); err != nil {
			t.Fatal(err)
		}
		if err := ExportKit(t.Context(), c, dest); err == nil {
			t.Fatal("overwrote kit")
		}
		data, err := os.ReadFile(filepath.Join(dest, "pool.toml"))
		if err != nil || strings.Contains(string(data), "local-") {
			t.Fatal("missing or private settings in profile")
		}
		pool, err := DecodePool(data)
		if err != nil || pool.RuntimeSHA256 == "" {
			t.Fatal(err)
		}
		if err := CheckPoolRuntime(t.Context(), c, pool.RuntimeSHA256); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(linux.QemuImg, []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := CheckPoolRuntime(t.Context(), c, pool.RuntimeSHA256); err == nil {
			t.Fatal("missed installed runtime drift")
		}
		runtime := filepath.Join(dest, RuntimeFolder)
		tools, err := ImportRuntime(t.Context(), runtime, pool.RuntimeSHA256, t.TempDir())
		if err != nil || tools.BinarySHA256 != pin {
			t.Fatal(err)
		}
		if files, err := os.ReadDir(filepath.Dir(tools.Binary)); err != nil || len(files) != 3 {
			t.Fatal("unexpected runtime payload")
		}
		if err := VerifyRuntime(t.Context(), runtime, pool.RuntimeSHA256); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(runtime, "runtime", "render.dll"), []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := VerifyRuntime(t.Context(), runtime, pool.RuntimeSHA256); err == nil {
			t.Fatal("accepted modified DLL")
		}
	}
}
