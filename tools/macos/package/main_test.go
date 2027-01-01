package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
)

func TestPackage(t *testing.T) {
	payloads := map[string]string{
		manager: "darwin-cli", helper: "linux-arm64-guest",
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
		for _, name := range []string{manager, helper} {
			if err := os.WriteFile(filepath.Join(stage, name), []byte(payloads[name]), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		overlay, err := pinHelper(stage)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct{ Replace map[string]string }
		if err := json.Unmarshal(read(overlay), &cfg); err != nil {
			t.Fatal(err)
		}
		source := string(read(cfg.Replace["cmd/bivouac/bundle_darwin.go"]))
		want := fmt.Sprintf(`const bundledLinuxHelperSHA256 = "%x"`, sha256.Sum256([]byte(payloads[helper])))
		if !strings.Contains(source, want) {
			t.Fatalf("missing pin for %s in:\n%s", helper, source)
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
		t.Fatal("different staging paths changed archive bytes")
	}
	if string(read(path+".sha256")) != fmt.Sprintf("%x  %s\n", sha256.Sum256(data), archive) {
		t.Fatal("wrong archive checksum")
	}

	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	got := map[string][]byte{}
	modes := map[string]int64{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		got[h.Name] = b
		modes[h.Name] = h.Mode
	}
	if len(got) != len(payloads)+1 {
		t.Fatalf("unexpected entry count: %d", len(got))
	}
	sums := string(got["SHA256SUMS"])
	for name, want := range payloads {
		if string(got[name]) != want {
			t.Fatalf("wrong payload for %s", name)
		}
		if !strings.Contains(sums, fmt.Sprintf("%x  %s\n", sha256.Sum256(got[name]), name)) {
			t.Fatalf("wrong checksum for %s", name)
		}
	}
	if modes[manager] != 0o755 || modes[helper] != 0o755 {
		t.Fatalf("binaries not executable: %o %o", modes[manager], modes[helper])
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
	if err := os.WriteFile(checksum, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := publish(t.TempDir(), out, nil); !os.IsExist(err) {
		t.Fatal("existing checksum did not prevent publication")
	}
	if data, err := os.ReadFile(checksum); err != nil || string(data) != "existing" {
		t.Fatal("existing checksum was changed")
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
