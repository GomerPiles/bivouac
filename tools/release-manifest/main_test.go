package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
)

func TestBuildManifestSignsAndVerifies(t *testing.T) {
	dir := t.TempDir()
	darwinPath := filepath.Join(dir, "bivouac-darwin-arm64.tar.gz")
	winPath := filepath.Join(dir, "bivouac-windows-amd64.zip")

	helperMac := sha256.Sum256([]byte("mac-helper"))
	helperWin := sha256.Sum256([]byte("win-helper"))
	vmhostWin := sha256.Sum256([]byte("win-vmhost"))

	// Create minimal tar.gz with SHA256SUMS.
	var tbuf bytes.Buffer
	gz := gzip.NewWriter(&tbuf)
	tw := tar.NewWriter(gz)
	macSums := []byte(hex.EncodeToString(helperMac[:]) + "  bivouac-linux-arm64\n")
	if err := tw.WriteHeader(&tar.Header{Name: "SHA256SUMS", Mode: 0o644, Size: int64(len(macSums)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write(macSums)
	_ = tw.Close()
	_ = gz.Close()
	if err := os.WriteFile(darwinPath, tbuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// Create minimal zip with SHA256SUMS.
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("SHA256SUMS")
	pin := strings.Repeat("d", 64)
	for _, name := range []string{"runtime/crosvm.exe", "runtime/gfxstream_backend.dll", "qemu/qemu-img.exe"} {
		_, _ = w.Write([]byte(pin + "  bivouac-runtime/" + pin + "/" + name + "\n"))
	}
	_, _ = w.Write([]byte(hex.EncodeToString(helperWin[:]) + "  bivouac-linux-amd64\n" +
		hex.EncodeToString(vmhostWin[:]) + "  bivouac-vmhost.exe\n"))
	_ = zw.Close()
	if err := os.WriteFile(winPath, zbuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "release.json")
	seed := base64.StdEncoding.EncodeToString(priv.Seed())
	if err := buildManifest("v0.3.0", selfupdate.DefaultRepo, darwinPath, winPath, outPath, seed); err != nil {
		t.Fatalf("buildManifest: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(outPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if err := selfupdate.VerifySignature(pub, raw, string(sig)); err != nil {
		t.Fatalf("signature check failed: %v", err)
	}
	m, err := selfupdate.DecodeManifest(raw)
	if err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if m.Assets["darwin/arm64"].LinuxHelperSHA256 != hex.EncodeToString(helperMac[:]) ||
		m.Assets["windows/amd64"].VMHostSHA256 != hex.EncodeToString(vmhostWin[:]) ||
		m.Assets["windows/amd64"].RuntimeSHA256 != pin || m.Contracts.Crosvm != selfupdate.CrosvmContract || m.Contracts.VZLinuxRunnerSHA256 == "" {
		t.Fatalf("unexpected companion hashes or runner pin: %+v %+v", m.Assets, m.Contracts)
	}

	pubEncoded := base64.StdEncoding.EncodeToString(pub)
	if err := verifyManifest(outPath, outPath+".sig", pubEncoded, seed); err != nil {
		t.Fatalf("verifyManifest failed: %v", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := verifyManifest(outPath, outPath+".sig", base64.StdEncoding.EncodeToString(otherPub), seed); err == nil {
		t.Fatal("verifyManifest accepted mismatched public key")
	}
}

func TestKeygenFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := keygen(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "PUBLIC_KEY=") || !strings.Contains(buf.String(), "PRIVATE_KEY_SEED=") {
		t.Fatalf("unexpected keygen output: %q", buf.String())
	}
}
