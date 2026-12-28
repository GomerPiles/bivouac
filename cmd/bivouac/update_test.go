package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	archiveDigest := sha256.Sum256([]byte("archive"))
	manifest := selfupdate.Manifest{
		Schema:      selfupdate.SchemaVersion,
		Version:     "v9.9.9",
		PublishedAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Contracts:   selfupdate.Contracts{GuestAgentVersion: guestagent.Version, WindowsContract: guestagent.WindowsContract},
		Assets: map[string]selfupdate.Asset{
			"darwin/arm64": {
				Name:   "bivouac-darwin-arm64.tar.gz",
				URL:    "https://github.com/GomerPiles/bivouac/releases/download/v9.9.9/bivouac-darwin-arm64.tar.gz",
				SHA256: hex.EncodeToString(archiveDigest[:]),
				Size:   7,
			},
			"windows/amd64": {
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
	if _, err := e.buildHostEnv(); err == nil {
		t.Fatal("buildHostEnv silently ignored corrupt config.toml")
	}
	if _, err := e.updateSource(); err == nil {
		t.Fatal("updateSource silently ignored corrupt config.toml")
	}
}
