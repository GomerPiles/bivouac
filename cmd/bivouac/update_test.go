package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
)

type updateTestTransport func(*http.Request) (*http.Response, error)

func (f updateTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdateCheckStatusAndHint(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()
	archiveDigest := sha256.Sum256([]byte("archive"))
	manifest := selfupdate.Manifest{
		Schema:      selfupdate.SchemaVersion,
		Version:     "v9.9.9",
		PublishedAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Contracts:   selfupdate.Contracts{Crosvm: selfupdate.CrosvmContract, GuestAgentVersion: guestagent.Version, WindowsContract: guestagent.WindowsContract},
		Assets: map[string]selfupdate.Asset{
			"darwin/arm64": {
				Name:   "bivouac-darwin-arm64.tar.gz",
				URL:    "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/bivouac-darwin-arm64.tar.gz",
				SHA256: hex.EncodeToString(archiveDigest[:]),
				Size:   7,
			},
			"windows/amd64": {
				RuntimeSHA256: strings.Repeat("a", 64), VMHostSHA256: strings.Repeat("b", 64), LinuxHelperSHA256: strings.Repeat("c", 64),
				Name:   "bivouac-windows-amd64.zip",
				URL:    "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/bivouac-windows-amd64.zip",
				SHA256: hex.EncodeToString(archiveDigest[:]),
				Size:   7,
			},
		},
	}
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := selfupdate.Sign(priv, rawManifest)
	if err != nil {
		t.Fatal(err)
	}
	relBody, _ := json.Marshal(map[string]any{
		"tag_name": "v9.9.9",
		"assets": []map[string]any{
			{"name": "release.json", "state": "uploaded", "size": len(rawManifest), "browser_download_url": "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/release.json"},
			{"name": "release.json.sig", "state": "uploaded", "size": len(sig), "browser_download_url": "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/release.json.sig"},
			{"name": "bivouac-darwin-arm64.tar.gz", "state": "uploaded", "digest": "sha256:" + hex.EncodeToString(archiveDigest[:]), "size": 7, "browser_download_url": "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/bivouac-darwin-arm64.tar.gz"},
			{"name": "bivouac-windows-amd64.zip", "state": "uploaded", "digest": "sha256:" + hex.EncodeToString(archiveDigest[:]), "size": 7, "browser_download_url": "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/bivouac-windows-amd64.zip"},
		},
	})

	src := selfupdate.Source{
		Repo:      selfupdate.DefaultRepo,
		PublicKey: pub,
		Transport: updateTestTransport(func(r *http.Request) (*http.Response, error) {
			var b []byte
			switch r.URL.String() {
			case "https://api.github.com/repos/GomerPiles/bivouac/releases/latest":
				b = relBody
			case "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/release.json":
				b = rawManifest
			case "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/release.json.sig":
				b = []byte(sig)
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(b)), Body: io.NopCloser(bytes.NewReader(b))}, nil
		}),
	}

	stateDir := t.TempDir()
	e := env{layout: paths.Layout{State: stateDir}, files: control.Files{Dir: stateDir}}
	var out bytes.Buffer
	if err := e.runUpdateCheck(context.Background(), src, "", &out); err != nil {
		t.Fatalf("runUpdateCheck: %v", err)
	}
	want := "latest release:   v9.9.9 (compatible)"
	if platform := runtime.GOOS + "/" + runtime.GOARCH; platform != "darwin/arm64" && platform != "windows/amd64" {
		want = "latest release:   v9.9.9 (breaking)"
	}
	if !strings.Contains(out.String(), want) {
		t.Fatalf("unexpected status output:\n%s", out.String())
	}

	var hint bytes.Buffer
	printUpdateHint(&hint, e.selfUpdateStore())
	if !strings.Contains(hint.String(), "v9.9.9 available") {
		t.Fatalf("expected update hint, got %q", hint.String())
	}
}

func TestUpdateRollbackWithoutBackupLeavesDaemonRunning(t *testing.T) {
	stateDir := t.TempDir()
	files := control.Files{Dir: stateDir}
	if err := files.WriteMode(control.ModeDrain); err != nil {
		t.Fatal(err)
	}
	daemonLock, err := files.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemonLock.Release() }()

	e := env{layout: paths.Layout{State: stateDir}, files: files}
	if err := e.updateRollback(context.Background(), false, &bytes.Buffer{}); err == nil {
		t.Fatal("expected rollback without backup to fail")
	}
	mode, err := files.ReadMode()
	if err != nil || mode != control.ModeDrain {
		t.Fatalf("failed rollback changed daemon mode to %q (err=%v)", mode, err)
	}
}

func TestUpdateRejectsInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	badCfg := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(badCfg, []byte("not = [valid toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := env{layout: paths.Layout{State: dir, Config: badCfg}, files: control.Files{Dir: dir}}
	if _, err := e.buildHostEnv(""); err == nil {
		t.Fatal("buildHostEnv silently ignored corrupt config.toml")
	}
	if _, err := e.updateSource(); err == nil {
		t.Fatal("updateSource silently ignored corrupt config.toml")
	}
}

func newUpdateTestEnv(t *testing.T) env {
	t.Helper()
	t.Setenv("BIVOUAC_HOME", t.TempDir())
	layout, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	return env{
		layout: layout,
		files:  control.Files{Dir: layout.State},
		wake:   func() (bool, error) { return true, nil },
	}
}

func TestWithStoppedDaemonDoesNotRestartFailedUnrestoredSwap(t *testing.T) {
	e := newUpdateTestEnv(t)
	if err := e.files.WriteMode(control.ModeOn); err != nil {
		t.Fatal(err)
	}
	release := fakeManager(t, e, 10)
	launched := 0
	prepare := func(ctx context.Context) (backgroundLaunch, error) {
		return func(ctx context.Context) error {
			launched++
			return ctx.Err()
		}, ctx.Err()
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- e.withStoppedDaemon(ctx, true, prepare, func() (bool, error) {
			return false, errors.New("partial rollback failure")
		})
	}()
	waitLifecycleMode(t, ctx, e, control.ModeOff, done)
	if err := e.files.WriteStatus(&control.Status{PID: 10, Mode: control.ModeOff, Phase: "exiting"}); err != nil {
		t.Fatal(err)
	}
	release()

	err := <-done
	if err == nil || !strings.Contains(err.Error(), "partial rollback failure") {
		t.Fatalf("expected partial rollback failure, got %v", err)
	}
	if launched != 0 {
		t.Fatalf("daemon was restarted despite restoreDaemon=false on error (launched=%d)", launched)
	}
	if mode, err := e.files.ReadMode(); err != nil || mode != control.ModeOff {
		t.Fatalf("expected mode to stay off after failed swap, got %q err=%v", mode, err)
	}
}

func TestUpdateWithIdleManager(t *testing.T) {
	swapErr := errors.New("swap aborted")
	for _, tc := range []struct {
		name          string
		restart       bool
		err           error
		restored      bool
		during, after control.Mode
	}{
		{"breaking cutover", false, nil, false, control.ModeOff, control.ModeOff},
		{"compatible update", true, nil, false, control.ModeOff, control.ModeOn},
		{"failed verification", true, swapErr, false, control.ModeOff, control.ModeOff},
		{"originals restored", false, swapErr, true, control.ModeOff, control.ModeOn},
		{"partial restore", false, swapErr, false, control.ModeOff, control.ModeOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newUpdateTestEnv(t)
			if err := e.files.WriteMode(control.ModeOn); err != nil {
				t.Fatal(err)
			}
			err := e.withStoppedDaemon(t.Context(), tc.restart, nil, func() (bool, error) {
				if mode, err := e.files.ReadMode(); err != nil || mode != tc.during {
					t.Errorf("mode at swap = %q, %v, want %q", mode, err, tc.during)
				}
				return tc.restored, tc.err
			})
			if !errors.Is(err, tc.err) {
				t.Fatalf("unexpected swap result: %v", err)
			}
			if mode, err := e.files.ReadMode(); err != nil || mode != tc.after {
				t.Fatalf("mode after swap = %q, %v, want %q", mode, err, tc.after)
			}
		})
	}
}

func TestStartAndOnRefusePendingUpdateRecovery(t *testing.T) {
	e := newUpdateTestEnv(t)
	stateDir := e.layout.State
	txDir := filepath.Join(stateDir, "selfupdate")
	if err := os.MkdirAll(txDir, 0o700); err != nil {
		t.Fatal(err)
	}
	txData, _ := json.Marshal(selfupdate.Transaction{
		Operation:     "rollback",
		TargetVersion: "v0.1.0",
		Backup:        selfupdate.BackupRecord{ID: "0123456789abcdef", InstallDir: stateDir},
	})
	if err := os.WriteFile(filepath.Join(txDir, "transaction.json"), txData, 0o600); err != nil {
		t.Fatal(err)
	}
	err := e.manage(t.Context(), "start", false, func(context.Context) (backgroundLaunch, error) {
		return nil, errors.New("should not prepare launch")
	})
	if err == nil || !strings.Contains(err.Error(), "pending recovery") {
		t.Fatalf("expected pending recovery refusal, got %v", err)
	}
	for _, args := range [][]string{nil, {"--wait"}} {
		if err := e.setMode(t.Context(), control.ModeOn, args); err == nil || !strings.Contains(err.Error(), "pending recovery") {
			t.Errorf("on %v: expected pending recovery refusal, got %v", args, err)
		}
		if mode, err := e.files.ReadMode(); err != nil || mode != control.ModeOff {
			t.Fatalf("on %v changed mode during recovery: %q, %v", args, mode, err)
		}
	}
}

func TestVerifyBinaryVersionOutput(t *testing.T) {
	if err := verifyBinaryVersionOutput("bivouac v0.2.0\n", "v0.2.0"); err != nil {
		t.Fatalf("valid version rejected: %v", err)
	}
	if err := verifyBinaryVersionOutput("bivouac 0.2.0\n", "v0.2.0"); err != nil {
		t.Fatalf("valid untagged version rejected: %v", err)
	}
	if err := verifyBinaryVersionOutput("bivouac v0.1.0\n", "v0.2.0"); err == nil {
		t.Fatal("mislabeled binary version was accepted")
	}
	if err := verifyBinaryVersionOutput("unexpected output\n", "v0.2.0"); err == nil {
		t.Fatal("malformed version output was accepted")
	}
}

func TestUsesBundledCrosvmHelper(t *testing.T) {
	if !usesBundledCrosvmHelper(`C:\Program Files\Bivouac\bivouac-linux-amd64`, `C:\Program Files\Bivouac`) {
		t.Fatal("expected bundled crosvm helper match")
	}
	if usesBundledCrosvmHelper(`C:\Custom\bivouac-linux-amd64`, `C:\Program Files\Bivouac`) {
		t.Fatal("external crosvm helper matched bundled path")
	}
}
