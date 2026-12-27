package winsandbox

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/wsb"
)

func stageFixture(t *testing.T, names ...string) (dir, exe, archive, pin string) {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range names {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("fixture")); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	exe = filepath.Join(base, "cli")
	archive = filepath.Join(base, "package.zip")
	if err := os.WriteFile(exe, []byte("cli"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(base, "input"), exe, archive, fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
}

func TestStageAndPrepareRunner(t *testing.T) {
	dir, exe, archive, pin := stageFixture(t, "bin/Runner.Listener.exe")
	if err := stage(dir, exe, archive, strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted a mismatched archive")
	}
	if err := stage(dir, exe, archive, pin); err != nil {
		t.Fatal(err)
	}
	if err := stage(dir, exe, archive, pin); err == nil {
		t.Fatal("reused an existing directory")
	}
	guest := t.TempDir()
	install, runner := filepath.Join(guest, "install"), filepath.Join(guest, "runner")
	if err := prepareRunner(t.Context(), dir, install, runner); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(install, "bivouac.exe")); err != nil || string(b) != "cli" {
		t.Fatal("incorrect guest executable")
	}
	if err := prepareRunner(t.Context(), dir, install, runner); err == nil {
		t.Fatal("reused guest installation")
	}
	for _, name := range []string{"delivery.ready", "delivery.bin", "unknown"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := unstage(dir); err == nil {
		t.Fatal("unexpected contents removed")
	}
	if err := os.Remove(filepath.Join(dir, "unknown")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := unstage(dir); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRejectSandboxRunner(t *testing.T) {
	for _, extra := range []string{"tampered", ".runner", "../escape"} {
		t.Run(extra, func(t *testing.T) {
			dir, exe, archive, pin := stageFixture(t, "bin/Runner.Listener.exe", extra)
			if err := stage(dir, exe, archive, pin); err != nil {
				t.Fatal(err)
			}
			if extra == "tampered" {
				if err := os.WriteFile(filepath.Join(dir, "runner.sha256"), []byte(strings.Repeat("0", 64)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			guest := t.TempDir()
			if err := prepareRunner(t.Context(), dir, filepath.Join(guest, "install"), filepath.Join(guest, "runner")); err == nil {
				t.Fatal("accepted unsafe runner")
			}
		})
	}
}

func TestSandboxBootstrapCommand(t *testing.T) {
	cmd, err := wsb.CommandLine(bootstrapCommand())
	if err != nil || cmd != `C:\BivouacInput\bivouac.exe guest sandbox bootstrap` {
		t.Fatalf("bootstrap command %q, %v", cmd, err)
	}
	if Bootstrap(t.Context()) == nil {
		t.Fatal("bootstrap must refuse execution outside its guest mapping")
	}
}
