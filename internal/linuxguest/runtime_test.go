package linuxguest

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/runner"
)

func TestRunnerDelivery(t *testing.T) {
	for _, kind := range []string{"ok", "digest", "version", "timeout", "traversal", "reserved-case", "state", "transport", "tampered", "size", "receipt"} {
		t.Run(kind, func(t *testing.T) {
			data, hash := runnerArchiveFixture(t)
			switch kind {
			case "traversal":
				data, hash = runnerArchiveFixture(t, &tar.Header{Name: "../escape", Typeflag: tar.TypeReg})
			case "reserved-case":
				data, hash = runnerArchiveFixture(t, &tar.Header{Name: ".RUNNER", Typeflag: tar.TypeReg})
			}
			a := runner.Archive{Path: filepath.Join(t.TempDir(), "runner.tar.gz"), Size: int64(len(data)), SHA256: hash, Version: "2.300.0"}
			if err := os.WriteFile(a.Path, data, 0600); err != nil {
				t.Fatal(err)
			}
			base := t.TempDir()
			switch kind {
			case "state":
				if err := os.WriteFile(filepath.Join(base, ".credentials"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "size":
				a.Size++
			case "digest":
				a.SHA256 = strings.Repeat("a", 64)
			}
			probed := false
			probe := func(ctx context.Context, dir string) (string, error) {
				probed = true
				if dir != filepath.Join(base, RuntimeDir) {
					t.Fatal("unexpected install path")
				}
				if info, err := os.Stat(dir); err != nil || info.Mode().Perm()&0o055 != 0o055 {
					t.Fatalf("runtime dir not traversable: %v %v", info, err)
				}
				if data, err := os.ReadFile(filepath.Join(dir, "bin", "Runner.Listener")); err != nil || string(data) != "fixture" {
					t.Fatal("listener missing", err)
				}
				if kind == "version" {
					return "2.100.0", nil
				}
				if kind == "timeout" {
					return "", context.DeadlineExceeded
				}
				return a.Version, ctx.Err()
			}
			send := func(in io.Reader) ([]byte, error) {
				if kind == "size" || kind == "digest" {
					t.Fatal("sent unverified archive")
				}
				if kind == "transport" {
					return nil, context.Canceled
				}
				if kind == "receipt" {
					return []byte("2.100.0"), nil
				}
				frame, err := io.ReadAll(in)
				if err != nil || bytes.Contains(frame, []byte("runner.tar.gz")) {
					t.Fatal("delivery included host path", err)
				}
				if kind == "tampered" {
					frame[len(frame)-1] ^= 1
				}
				version, err := installRunner(t.Context(), base, bytes.NewReader(frame), probe)
				if runner.IsInvalid(err) {
					return []byte("invalid"), nil
				}
				return []byte(version), err
			}
			err := DeliverRunner(a, send)
			if (err == nil) != (kind == "ok") || probed != (kind == "ok" || kind == "version" || kind == "timeout") {
				t.Fatal("unexpected result", err, probed)
			}
			if runner.IsInvalid(err) != (kind == "digest" || kind == "version" || kind == "traversal" || kind == "reserved-case" || kind == "tampered" || kind == "size") {
				t.Fatal("incorrect archive rejection", err)
			}
			if kind == "transport" && !errors.Is(err, context.Canceled) {
				t.Fatal("lost transport failure", err)
			}
			if kind == "ok" && DeliverRunner(a, send) == nil {
				t.Fatal("reused existing runner directory")
			}
		})
	}
}

func TestPlanArchiveCaseCollision(t *testing.T) {
	data, _ := runnerArchiveFixture(t,
		&tar.Header{Name: "bin/CaseFile", Typeflag: tar.TypeReg, Mode: 0644},
		&tar.Header{Name: "bin/casefile", Typeflag: tar.TypeReg, Mode: 0644},
	)
	if _, err := planVerifiedArchiveFor(bytes.NewReader(data), false, false); err != nil {
		t.Fatalf("case-sensitive plan rejected distinct names: %v", err)
	}
	if _, err := planVerifiedArchiveFor(bytes.NewReader(data), false, true); err == nil {
		t.Fatal("case-insensitive plan accepted APFS collision")
	}
	parentData, _ := runnerArchiveFixture(t,
		&tar.Header{Name: "Extra", Typeflag: tar.TypeReg, Mode: 0644},
		&tar.Header{Name: "extra/child", Typeflag: tar.TypeReg, Mode: 0644},
	)
	if _, err := planVerifiedArchiveFor(bytes.NewReader(parentData), false, true); err == nil {
		t.Fatal("case-insensitive plan accepted non-directory folded parent")
	}
}
