//go:build windows && amd64

package main

import (
	"archive/zip"
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
)

// Use real release metadata and signatures with an in-memory download transport.
func windowsRelease(t *testing.T, archive, tag string) selfupdate.Source {
	t.Helper()
	sums, err := selfupdate.InspectWindowsArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := selfupdate.WindowsRuntimePin(sums)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	base := "https://github.com/" + selfupdate.DefaultRepo + "/releases/download/" + tag + "/"
	name := "bivouac-windows-amd64.zip"
	asset := selfupdate.Asset{Name: name, URL: base + name, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), RuntimeSHA256: pin, LinuxHelperSHA256: sums["bivouac-linux-amd64"], VMHostSHA256: sums["bivouac-vmhost.exe"]}
	raw, err := json.Marshal(selfupdate.Manifest{Schema: selfupdate.SchemaVersion, Version: tag, PublishedAt: time.Now().UTC(), Contracts: selfupdate.Contracts{Crosvm: selfupdate.CrosvmContract, GuestAgentVersion: 1, WindowsContract: 1}, Assets: map[string]selfupdate.Asset{"windows/amd64": asset}})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()
	sig, err := selfupdate.Sign(priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"release.json": raw, "release.json.sig": []byte(sig), name: data}
	var assets []map[string]any
	for file, payload := range files {
		assets = append(assets, map[string]any{"name": file, "state": "uploaded", "size": len(payload), "browser_download_url": base + file})
	}
	files["latest"], err = json.Marshal(map[string]any{"tag_name": tag, "assets": assets})
	if err != nil {
		t.Fatal(err)
	}
	return selfupdate.Source{PublicKey: pub, Transport: updateTestTransport(func(r *http.Request) (*http.Response, error) {
		payload := files[filepath.Base(r.URL.Path)]
		return &http.Response{StatusCode: 200, ContentLength: int64(len(payload)), Body: io.NopCloser(bytes.NewReader(payload))}, nil
	})}
}

func fixtureArchive(t *testing.T, dir string) string {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	var sums strings.Builder
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(b), rel)
		w, err := z.Create(rel)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	w, err := z.Create("SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(w, sums.String()); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "update.zip")
	if err = os.WriteFile(archive, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return archive
}

func TestWindowsReleaseApply(t *testing.T) {
	e := newUpdateTestEnv(t)
	install, old := runtimeFixture(t, version())
	buildUpdateCLI(t, install)
	archive := os.Getenv("BIVOUAC_TEST_WINDOWS_ZIP")
	tag := os.Getenv("BIVOUAC_TEST_WINDOWS_VERSION")
	if archive == "" {
		tag = "v9.9.9"
		stage, _ := runtimeFixture(t, tag)
		buildUpdateCLI(t, stage)
		archive = fixtureArchive(t, stage)
	}
	src := windowsRelease(t, archive, tag)
	temp := filepath.Join(t.TempDir(), "other,temp")
	if err := os.Mkdir(temp, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMP", temp)
	t.Setenv("TEMP", temp)
	ctx := t.Context()
	if os.Getenv("BIVOUAC_TEST_WINDOWS_ZIP") == "" {
		if err := os.WriteFile(filepath.Join(install, "reject-"+tag), nil, 0600); err != nil {
			t.Fatal(err)
		}
		err := e.runUpdateApply(ctx, src, install, "", false, false, true, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "update rolled back") || !strings.Contains(err.Error(), "installed setup --check-runtime") || !strings.Contains(err.Error(), "fixture runtime failure") {
			t.Fatalf("automatic rollback: %v", err)
		}
		if err = os.Remove(filepath.Join(install, "reject-"+tag)); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.runUpdateApply(ctx, src, install, "", false, false, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := e.updateRollback(ctx, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	// A managed configuration cannot roll back to this unbundled test host.
	managedConfig(t, e, old)
	if err := e.runUpdateApply(ctx, src, install, "", false, false, true, io.Discard); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("unusable rollback target: %v", err)
	}
	var out strings.Builder
	if err := e.runUpdateApply(ctx, src, install, "", false, true, true, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Rollback unavailable") {
		t.Fatal("silent loss of rollback")
	}
	if err := e.updateRollback(ctx, true, io.Discard); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("unsafe rollback: %v", err)
	}
}
