package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/winruntime"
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
	var sums strings.Builder
	add := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(content))
		sums.WriteString(hex.EncodeToString(digest[:]) + "  " + name + "\n")
	}
	files := map[string]string{}
	for _, name := range []string{"runtime/crosvm.exe", "runtime/gfxstream_backend.dll", "qemu/qemu-img.exe"} {
		digest := sha256.Sum256([]byte(name))
		files[name] = hex.EncodeToString(digest[:])
	}
	pin, err := winruntime.Digest(files)
	if err != nil {
		t.Fatal(err)
	}
	for name := range files {
		add("bivouac-runtime/"+pin+"/"+name, name)
	}
	add("bivouac.exe", "manager")
	add("bivouac-linux-amd64", "win-helper")
	add("bivouac-vmhost.exe", "win-vmhost")
	add("THIRD-PARTY-NOTICES.txt", "notices")
	add("SHA256SUMS", sums.String())
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(winPath, zbuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()
	outPath := filepath.Join(dir, "release.json")
	seed, err := selfupdate.FormatPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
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
		m.Assets["windows/amd64"].LinuxHelperSHA256 != hex.EncodeToString(helperWin[:]) || m.Assets["windows/amd64"].VMHostSHA256 != hex.EncodeToString(vmhostWin[:]) ||
		m.Assets["windows/amd64"].RuntimeSHA256 != pin || m.Contracts.Crosvm != selfupdate.CrosvmContract || m.Contracts.VZLinuxRunnerSHA256 == "" {
		t.Fatalf("unexpected companion hashes or runner pin: %+v %+v", m.Assets, m.Contracts)
	}

	pubEncoded, err := selfupdate.FormatPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyManifest(outPath, outPath+".sig", pubEncoded, seed); err != nil {
		t.Fatalf("verifyManifest failed: %v", err)
	}
	otherPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	otherPubEncoded, err := selfupdate.FormatPublicKey(otherPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyManifest(outPath, outPath+".sig", otherPubEncoded, seed); err == nil {
		t.Fatal("verifyManifest accepted mismatched public key")
	}
}

func TestKeygenFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := keygen(&buf); err != nil {
		t.Fatal(err)
	}
	var pubStr, privStr string
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if v, ok := strings.CutPrefix(line, "PUBLIC_KEY="); ok {
			pubStr = v
		}
		if v, ok := strings.CutPrefix(line, "PRIVATE_KEY_SEED="); ok {
			privStr = v
		}
	}
	pub, err := selfupdate.ParsePublicKey(pubStr)
	if err != nil {
		t.Fatalf("keygen produced unparseable public key: %v", err)
	}
	priv, err := selfupdate.ParsePrivateKey(privStr)
	if err != nil {
		t.Fatalf("keygen produced unparseable private key: %v", err)
	}
	if !priv.PublicKey().Equal(pub) {
		t.Fatal("keygen public and private keys do not match")
	}
}
