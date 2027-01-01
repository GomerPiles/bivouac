package main

import (
	"archive/zip"
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func TestPackage(t *testing.T) {
	payloads := map[string]string{
		manager: "cli", helper: "guest", vmhost: "service",
		"README.txt": firstUse, "LICENSE": "license",
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	buildFixture := func() string {
		t.Helper()
		dir := t.TempDir()
		stage := t.TempDir()
		for _, name := range []string{manager, helper, vmhost} {
			if err := os.WriteFile(filepath.Join(stage, name), []byte(payloads[name]), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		overlay, err := pinPayloads(stage, "")
		if err != nil {
			t.Fatal(err)
		}
		var config struct{ Replace map[string]string }
		if err := json.Unmarshal(read(overlay), &config); err != nil {
			t.Fatal(err)
		}
		source := string(read(config.Replace["cmd/bivouac/bundle_windows.go"]))
		for name, constant := range map[string]string{vmhost: "bundledVMHostSHA256", helper: "bundledLinuxHelperSHA256"} {
			want := fmt.Sprintf("const %s = \"%x\"", constant, sha256.Sum256([]byte(payloads[name])))
			if !strings.Contains(source, want) {
				t.Fatalf("missing pin for %s", name)
			}
		}
		if err := publish(stage, dir, []byte(payloads["LICENSE"])); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(dir, archive)
	}
	path := buildFixture()
	data := read(path)
	if err := publish(t.TempDir(), filepath.Dir(path), nil); !os.IsExist(err) || !bytes.Equal(data, read(path)) {
		t.Fatal("existing output was not protected")
	}
	if !bytes.Equal(data, read(buildFixture())) {
		t.Fatal("different staging paths changed ZIP contents")
	}
	if string(read(path+".sha256")) != fmt.Sprintf("%x  %s\n", sha256.Sum256(data), archive) {
		t.Fatal("wrong archive checksum")
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if len(z.File) != len(payloads)+1 {
		t.Fatalf("unexpected number of files: %d", len(z.File))
	}
	sums, err := fs.ReadFile(z, "SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range payloads {
		content, err := fs.ReadFile(z, name)
		if err != nil || string(content) != want {
			t.Fatalf("wrong payload for %s: %v", name, err)
		}
		if !strings.Contains(string(sums), fmt.Sprintf("%x  %s\n", sha256.Sum256(content), name)) {
			t.Fatalf("wrong checksum for %s", name)
		}
	}
}

func TestPublishCleansUpIncompleteArchive(t *testing.T) {
	out := t.TempDir()
	if err := publish(t.TempDir(), out, nil); err == nil {
		t.Fatal("missing binaries accepted")
	}
	if entries, err := os.ReadDir(out); err != nil || len(entries) != 0 {
		t.Fatal("failed build left temporary files")
	}
	checksum := filepath.Join(out, archive+".sha256")
	if err := os.WriteFile(checksum, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publish(t.TempDir(), out, nil); !os.IsExist(err) {
		t.Fatal("existing checksum did not prevent publication")
	}
	if data, err := os.ReadFile(checksum); err != nil || string(data) != "existing" {
		t.Fatal("existing checksum was changed")
	}
}

func TestPackageRuntime(t *testing.T) {
	stage, src, out := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(dir, name string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{manager, vmhost, helper} {
		write(stage, file)
	}
	files := []string{"runtime/crosvm.exe", "runtime/gfxstream_backend.dll", "qemu/qemu-img.exe", "runtime/render.dll"}
	for _, file := range files {
		write(src, file)
	}
	if _, err := setup.StageRuntime(t.Context(), src, stage); err == nil {
		t.Fatal("packaged without notices")
	}
	write(src, setup.RuntimeNotices)
	pin, err := setup.StageRuntime(t.Context(), src, stage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pinPayloads(stage, pin); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(stage, "bundle_windows.go"))
	if err != nil || len(pin) != 64 || !strings.Contains(string(data), `const bundledCrosvmSHA256 = "`+pin+`"`) {
		t.Fatal("missing Windows runtime pin")
	}
	if err = publish(stage, out, []byte("license")); err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(filepath.Join(out, archive))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = z.Close() }()
	sums, err := fs.ReadFile(z, "SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range append(files, setup.RuntimeNotices) {
		name := file
		if file != setup.RuntimeNotices {
			name = setup.RuntimeFolder + "/" + pin + "/" + file
		}
		data, err := fs.ReadFile(z, name)
		if err != nil || string(data) != file || !strings.Contains(string(sums), fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name)) {
			t.Fatalf("missing package entry or checksum for %s", name)
		}
	}
}

func TestReleaseRequiresRuntime(t *testing.T) {
	for _, version := range []string{"v1.2.3", "1.2.3"} {
		if err := run(t.TempDir(), "", version, ""); err == nil || !strings.Contains(err.Error(), "--runtime-dir") {
			t.Fatal(err)
		}
	}
}

func TestCanonicalPublicKey(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	want, err := selfupdate.FormatPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	wrapped := "  " + want[:80] + "\n" + want[80:160] + "\r\n" + want[160:] + "\n"
	got, err := canonicalPublicKey(wrapped)
	if err != nil || got != want {
		t.Fatalf("canonicalPublicKey(wrapped) = %q, %v; want canonical key", got, err)
	}
	if strings.ContainsAny(got, " \t\r\n") {
		t.Fatal("canonical public key contains whitespace")
	}
	if got, err := canonicalPublicKey(""); err != nil || got != "" {
		t.Fatalf("canonicalPublicKey(\"\") = %q, %v", got, err)
	}
	if _, err := canonicalPublicKey("mldsa87:not-valid"); err == nil {
		t.Fatal("invalid public key accepted")
	}
}
