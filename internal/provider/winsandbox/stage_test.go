package winsandbox

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/runner"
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
	if err := stage(dir, exe, runner.Archive{Path: archive, SHA256: strings.Repeat("0", 64)}); !runner.IsInvalid(err) {
		t.Fatal("accepted a mismatched archive")
	}
	input := runner.Archive{Path: archive, SHA256: pin}
	if err := stage(dir, exe, input); err != nil {
		t.Fatal(err)
	}
	if err := stage(dir, exe, input); err == nil {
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
	for _, extra := range []string{"tampered", ".runner", "_work/path", "_diag/path", "../escape"} {
		t.Run(extra, func(t *testing.T) {
			dir, exe, archive, pin := stageFixture(t, "bin/Runner.Listener.exe", extra)
			if err := stage(dir, exe, runner.Archive{Path: archive, SHA256: pin}); err != nil {
				t.Fatal(err)
			}
			if extra == "tampered" {
				if err := os.WriteFile(filepath.Join(dir, "runner.sha256"), []byte(strings.Repeat("0", 64)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			guest := t.TempDir()
			if err := prepareRunner(t.Context(), dir, filepath.Join(guest, "install"), filepath.Join(guest, "runner")); !runner.IsInvalid(err) {
				t.Fatal("accepted unsafe runner")
			}
		})
	}
}

func TestSandboxDirectoryFailureIsTransient(t *testing.T) {
	dir, exe, archive, pin := stageFixture(t, "bin/Runner.Listener.exe")
	if err := stage(dir, exe, runner.Archive{Path: archive, SHA256: pin}); err != nil {
		t.Fatal(err)
	}
	if err := prepareRunner(t.Context(), dir, filepath.Join(t.TempDir(), "install"), t.TempDir()); err == nil || runner.IsInvalid(err) {
		t.Fatal("directory collision attributed to runner", err)
	}
}

func TestSelectedRunner(t *testing.T) {
	_, _, path, pin := stageFixture(t, "bin/Runner.Listener.exe")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a := runner.Archive{Path: path, Size: int64(len(data)), Version: "2.345.1", SHA256: pin}
	ctx := runner.WithArchive(t.Context(), a)
	f := newFixture(t)
	f.create(t, instance)
	if err := f.p.Start(ctx, instance, io.Discard); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"runner.zip": string(data), "runner.version": a.Version, "runner.sha256": pin} {
		got, err := os.ReadFile(filepath.Join(f.p.input(instance), name))
		if err != nil || string(got) != want {
			t.Fatalf("staged %s differs", name)
		}
	}
	if f.p.opts.RunnerArchive == path {
		t.Fatal("changed provider defaults")
	}
	for _, operation := range []string{"bootstrap", "delivery"} {
		f.client.exec = func() (uint32, error) {
			if strings.HasSuffix(f.client.calls[len(f.client.calls)-1], operation) {
				return invalidRunnerCode, nil
			}
			return 0, nil
		}
		if err := f.p.WaitReady(ctx, instance); !runner.IsInvalid(err) {
			t.Fatalf("lost %s rejection: %v", operation, err)
		}
	}
}

func TestInvalidRunnerSelectionRefusesDispatch(t *testing.T) {
	f := newFixture(t)
	f.create(t, instance)
	a := runner.Archive{Path: f.p.opts.RunnerArchive, SHA256: f.p.opts.RunnerSHA256, Size: 1, Version: "2.345.1"}
	if err := f.p.Start(runner.WithArchive(t.Context(), a), instance, io.Discard); !runner.IsInvalid(err) {
		t.Fatal("accepted incorrect runner size", err)
	}
	if len(f.client.mutations()) > 0 {
		t.Fatal("dispatched invalid runner")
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
