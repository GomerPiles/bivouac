package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func buildTestTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	var sums strings.Builder
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
		sums.WriteString(shaHex(data) + "  " + name + "\n")
	}
	sumBytes := []byte(sums.String())
	if err := tw.WriteHeader(&tar.Header{Name: "SHA256SUMS", Mode: 0o644, Size: int64(len(sumBytes)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(sumBytes); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var sums strings.Builder
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
		sums.WriteString(shaHex(data) + "  " + name + "\n")
	}
	w, err := zw.Create("SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(sums.String())); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestResolveVerifyDownloadExtractSwapAndRollback(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()
	binData := []byte("new-bivouac-binary")
	helperData := []byte("new-linux-helper")
	archive := buildTestTarGz(t, map[string][]byte{
		"bivouac":             binData,
		"bivouac-linux-arm64": helperData,
	})
	manifest := Manifest{
		Schema:      SchemaVersion,
		Version:     "v0.2.0",
		PublishedAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Contracts:   Contracts{GuestAgentVersion: 1, WindowsContract: 3},
		Assets: map[string]Asset{
			"darwin/arm64": {
				Name:              "bivouac-darwin-arm64.tar.gz",
				URL:               "https://github.com/GomerPiles/bivouac/releases/download/v0.2.0/bivouac-darwin-arm64.tar.gz",
				SHA256:            shaHex(archive),
				Size:              int64(len(archive)),
				LinuxHelperSHA256: shaHex(helperData),
			},
		},
	}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(priv, rawManifest)
	if err != nil {
		t.Fatal(err)
	}

	relJSON, _ := json.Marshal(githubRelease{
		Tag: "v0.2.0",
		Assets: []githubAsset{
			{Name: "release.json", State: "uploaded", Size: int64(len(rawManifest)), URL: "https://github.com/GomerPiles/bivouac/releases/download/v0.2.0/release.json"},
			{Name: "release.json.sig", State: "uploaded", Size: int64(len(sig)), URL: "https://github.com/GomerPiles/bivouac/releases/download/v0.2.0/release.json.sig"},
			{Name: "bivouac-darwin-arm64.tar.gz", State: "uploaded", Digest: "sha256:" + shaHex(archive), Size: int64(len(archive)), URL: "https://github.com/GomerPiles/bivouac/releases/download/v0.2.0/bivouac-darwin-arm64.tar.gz"},
		},
	})

	tamperSig := false
	src := Source{
		Repo:      DefaultRepo,
		PublicKey: pub,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body []byte
			switch r.URL.String() {
			case "https://api.github.com/repos/GomerPiles/bivouac/releases/latest":
				body = relJSON
			case "https://github.com/GomerPiles/bivouac/releases/download/v0.2.0/release.json":
				body = rawManifest
			case "https://github.com/GomerPiles/bivouac/releases/download/v0.2.0/release.json.sig":
				if tamperSig {
					body = []byte("invalid-sig")
				} else {
					body = []byte(sig)
				}
			case "https://github.com/GomerPiles/bivouac/releases/download/v0.2.0/bivouac-darwin-arm64.tar.gz":
				body = archive
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}, nil
		}),
	}

	tamperSig = true
	if _, err := src.Resolve(context.Background(), ""); err == nil {
		t.Fatal("accepted invalid signature")
	}
	tamperSig = false

	got, err := src.Resolve(context.Background(), "")
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}
	if got.Version != "v0.2.0" {
		t.Fatalf("unexpected version %q", got.Version)
	}

	tmp := t.TempDir()
	archivePath := filepath.Join(tmp, "bundle.tar.gz")
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Download(context.Background(), got.Assets["darwin/arm64"], f); err != nil {
		t.Fatalf("download: %v", err)
	}
	_ = f.Close()

	staged, err := ExtractAndVerify(archivePath, filepath.Join(tmp, "stage"), "darwin/arm64", got.Version, got.Assets["darwin/arm64"])
	if err != nil {
		t.Fatalf("extract: %v", err)
	}

	// Standalone install: only bivouac exists initially (companion helper is absent).
	installDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldBin := []byte("old-bivouac-binary")
	if err := os.WriteFile(filepath.Join(installDir, "bivouac"), oldBin, 0o600); err != nil {
		t.Fatal(err)
	}

	store := Store{Dir: filepath.Join(tmp, "state")}
	backup, err := store.SwapFiles("v0.1.0", "v0.2.0", staged.Dir, installDir, []string{"bivouac", "bivouac-linux-arm64"})
	if err != nil {
		t.Fatalf("swap standalone install: %v", err)
	}
	if len(backup.Added) != 1 || backup.Added[0] != "bivouac-linux-arm64" {
		t.Fatalf("expected newly added companion tracked, got %+v", backup)
	}
	if gotBin, _ := os.ReadFile(filepath.Join(installDir, "bivouac")); !bytes.Equal(gotBin, binData) {
		t.Fatal("new binary not installed")
	}

	// SaveCheck must never clobber the committed rollback backup.
	if err := store.SaveCheck(CheckStatus{CheckedAt: time.Now().UTC(), CheckError: "network timeout"}); err != nil {
		t.Fatalf("SaveCheck: %v", err)
	}
	st, err := store.Read()
	if err != nil || st.Backup == nil || st.Backup.ID != backup.ID {
		t.Fatalf("SaveCheck clobbered backup: st=%+v err=%v", st, err)
	}

	// VerifyBackup succeeds before rollback, and Rollback restores old binary AND removes added companion.
	if _, err := store.VerifyBackup(); err != nil {
		t.Fatalf("VerifyBackup: %v", err)
	}
	restored, err := store.Rollback()
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if restored.Version != "v0.1.0" {
		t.Fatalf("unexpected rollback version %q", restored.Version)
	}
	if gotBin, _ := os.ReadFile(filepath.Join(installDir, "bivouac")); !bytes.Equal(gotBin, oldBin) {
		t.Fatal("rollback did not restore old binary")
	}
	if _, err := os.Stat(filepath.Join(installDir, "bivouac-linux-arm64")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rollback did not remove newly added companion")
	}
}

func TestSwapFilesCrashRecoveryRetainsJournalAndRecovers(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "bin")
	stagedDir := filepath.Join(tmp, "staged")
	for _, d := range []string{installDir, stagedDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(installDir, "bivouac"), []byte("old-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "bivouac-linux-arm64"), []byte("old-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "bivouac"), []byte("new-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "bivouac-linux-arm64"), []byte("new-2"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fail on 2nd install file AND fail on undo restore -> transaction.json + backup must stay retained for Rollback().
	calls := 0
	store := Store{
		Dir: filepath.Join(tmp, "state"),
		replaceFn: func(src, dst string) (string, error) {
			calls++
			if calls == 2 || calls == 3 {
				return "", errors.New("injected rename failure")
			}
			return (Store{Dir: filepath.Join(tmp, "state")}).replaceFile(src, dst)
		},
	}
	if _, err := store.SwapFiles("v0.1.0", "v0.2.0", stagedDir, installDir, []string{"bivouac", "bivouac-linux-arm64"}); err == nil {
		t.Fatal("expected swap failure")
	}
	st, err := store.Read()
	if err != nil || st.PendingTx == nil {
		t.Fatalf("expected retained transaction journal after incomplete restore, got st=%+v err=%v", st, err)
	}
	// Starting another swap while a transaction is pending must be refused.
	store.replaceFn = nil
	if _, err := store.SwapFiles("v0.1.0", "v0.2.0", stagedDir, installDir, []string{"bivouac", "bivouac-linux-arm64"}); err == nil {
		t.Fatal("expected refusal while pending transaction exists")
	}
	// Rollback recovers from transaction.json and restores originals cleanly.
	if _, err := store.Rollback(); err != nil {
		t.Fatalf("Rollback from transaction journal failed: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, "bivouac")); string(got) != "old-1" {
		t.Fatalf("expected old-1 restored, got %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, "bivouac-linux-arm64")); string(got) != "old-2" {
		t.Fatalf("expected old-2 restored, got %q", got)
	}
	if st, err := store.Read(); err != nil || st.PendingTx != nil {
		t.Fatalf("transaction journal should be cleared after recovery, got %+v err=%v", st, err)
	}
}

func TestRollbackFailureRetainsPendingTransactionAndRecoversOnRetry(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "bin")
	stagedDir := filepath.Join(tmp, "staged")
	for _, d := range []string{installDir, stagedDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{"bivouac": "old-1", "bivouac-linux-arm64": "old-2"} {
		if err := os.WriteFile(filepath.Join(installDir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{"bivouac": "new-1", "bivouac-linux-arm64": "new-2"} {
		if err := os.WriteFile(filepath.Join(stagedDir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	store := Store{Dir: filepath.Join(tmp, "state")}
	backup, err := store.SwapFiles("v0.1.0", "v0.2.0", stagedDir, installDir, []string{"bivouac", "bivouac-linux-arm64"})
	if err != nil {
		t.Fatalf("initial swap: %v", err)
	}

	// Fail on the 2nd restored file during rollback.
	calls := 0
	store.replaceFn = func(src, dst string) (string, error) {
		calls++
		if calls == 2 {
			return "", errors.New("injected mid-rollback failure")
		}
		return (Store{Dir: store.Dir}).replaceFile(src, dst)
	}
	if _, err := store.Rollback(); err == nil {
		t.Fatal("expected mid-rollback failure")
	}
	tx, err := store.PendingTransaction()
	if err != nil || tx == nil || tx.Operation != "rollback" {
		t.Fatalf("expected pending rollback transaction after failure, got tx=%+v err=%v", tx, err)
	}

	// Retrying rollback clears transaction.json, restores all files, and keeps committed backup intact.
	store.replaceFn = nil
	if _, err := store.Rollback(); err != nil {
		t.Fatalf("retry rollback failed: %v", err)
	}
	if tx, err := store.PendingTransaction(); err != nil || tx != nil {
		t.Fatalf("expected transaction cleared after retry rollback, got tx=%+v err=%v", tx, err)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, "bivouac")); string(got) != "old-1" {
		t.Fatalf("expected old-1, got %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, "bivouac-linux-arm64")); string(got) != "old-2" {
		t.Fatalf("expected old-2, got %q", got)
	}
	if gotBackup, err := store.VerifyBackup(); err != nil || gotBackup.ID != backup.ID {
		t.Fatalf("committed backup should remain valid after rollback retry, got %+v err=%v", gotBackup, err)
	}
}

func TestExtractZipAndRejectTraversal(t *testing.T) {
	tmp := t.TempDir()
	pin := shaHex([]byte("qemu/qemu-img.exe\x00" + shaHex([]byte("qemu")) + "\nruntime/crosvm.exe\x00" + shaHex([]byte("crosvm")) + "\nruntime/gfxstream_backend.dll\x00" + shaHex([]byte("renderer")) + "\n"))
	root := "bivouac-runtime/" + pin + "/"
	goodZip := buildTestZip(t, map[string][]byte{
		"THIRD-PARTY-NOTICES.txt":              []byte("test notices"),
		root + "runtime/crosvm.exe":            []byte("crosvm"),
		root + "runtime/gfxstream_backend.dll": []byte("renderer"),
		root + "qemu/qemu-img.exe":             []byte("qemu"),
		"bivouac.exe":                          []byte("exe"),
		"bivouac-vmhost.exe":                   []byte("vmhost"),
		"bivouac-linux-amd64":                  []byte("helper"),
	})
	goodPath := filepath.Join(tmp, "good.zip")
	if err := os.WriteFile(goodPath, goodZip, 0o600); err != nil {
		t.Fatal(err)
	}
	asset := Asset{
		Name:              "bivouac-windows-amd64.zip",
		URL:               "https://github.com/GomerPiles/bivouac/releases/download/v0.2.0/bivouac-windows-amd64.zip",
		SHA256:            shaHex(goodZip),
		RuntimeSHA256:     pin,
		Size:              int64(len(goodZip)),
		LinuxHelperSHA256: shaHex([]byte("helper")),
		VMHostSHA256:      shaHex([]byte("vmhost")),
	}
	if _, err := ExtractAndVerify(goodPath, filepath.Join(tmp, "out"), "windows/amd64", "v0.2.0", asset); err != nil {
		t.Fatalf("valid zip rejected: %v", err)
	}

	asset.RuntimeSHA256 = strings.Repeat("b", 64)
	if _, err := ExtractAndVerify(goodPath, filepath.Join(tmp, "changed"), "windows/amd64", "v0.2.0", asset); err == nil {
		t.Fatal("accepted wrong runtime")
	}
	badZip := buildTestZip(t, map[string][]byte{"../evil.exe": []byte("bad")})
	badPath := filepath.Join(tmp, "bad.zip")
	if err := os.WriteFile(badPath, badZip, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractAndVerify(badPath, filepath.Join(tmp, "badout"), "windows/amd64", "v0.2.0", asset); err == nil {
		t.Fatal("accepted path traversal in zip")
	}
}

func TestCheckCompatibilityFlagsBreakingContractsAndRecipePins(t *testing.T) {
	m := Manifest{
		Schema:      SchemaVersion,
		Version:     "v1.0.0",
		PublishedAt: time.Now().UTC(),
		Contracts: Contracts{
			GuestAgentVersion:   1,
			WindowsContract:     4,
			VZLinuxRecipe:       "ubuntu-24.04-arm64-vz-runner",
			VZLinuxSourceSHA256: strings.Repeat("a", 64),
			VZLinuxRunnerSHA256: strings.Repeat("d", 64),
		},
		Assets: map[string]Asset{
			"darwin/arm64":  {Name: "bivouac-darwin-arm64.tar.gz", URL: "https://github.com/GomerPiles/bivouac/releases/download/v1.0.0/bivouac-darwin-arm64.tar.gz", SHA256: strings.Repeat("b", 64), Size: 100},
			"windows/amd64": {Name: "bivouac-windows-amd64.zip", URL: "https://github.com/GomerPiles/bivouac/releases/download/v1.0.0/bivouac-windows-amd64.zip", SHA256: strings.Repeat("c", 64), Size: 100},
		},
	}

	// Linux VZ bootstrap runner pin change must mark release incompatible (requires rebuild).
	runnerChanged := CheckCompatibility(m, HostEnv{
		Platform:          "darwin/arm64",
		GuestAgentVersion: 1,
		WindowsContract:   4,
		HasLinuxVZ:        true,
		VZLinuxRecipe:     "ubuntu-24.04-arm64-vz-runner",
		VZLinuxSourceSHA:  strings.Repeat("a", 64),
		VZLinuxRunnerSHA:  strings.Repeat("0", 64),
	})
	if runnerChanged.Compatible || len(runnerChanged.Breaking) != 1 {
		t.Fatalf("expected Linux VZ runner pin change to be breaking, got %+v", runnerChanged)
	}

	winCompat := CheckCompatibility(m, HostEnv{Platform: "windows/amd64", GuestAgentVersion: 1, WindowsContract: 3, HasHCS: true, VMHostInstalled: true})
	if winCompat.Compatible || len(winCompat.Breaking) != 1 || len(winCompat.Notices) == 0 {
		t.Fatalf("unexpected Windows compatibility: %+v", winCompat)
	}

	// HCS-only guest_agent_version change must be breaking even when WindowsContract is unchanged.
	hcsAgentChange := CheckCompatibility(m, HostEnv{Platform: "windows/amd64", GuestAgentVersion: 0, WindowsContract: 4, HasHCS: true})
	if hcsAgentChange.Compatible || len(hcsAgentChange.Breaking) != 1 || !strings.Contains(hcsAgentChange.Breaking[0], "Windows HCS images") {
		t.Fatalf("expected HCS guest agent mismatch to be breaking, got %+v", hcsAgentChange)
	}

	// Crosvm notice appears only when the configured helper is the bundled helper.
	mWithHelper := m
	a := m.Assets["windows/amd64"]
	a.LinuxHelperSHA256 = strings.Repeat("e", 64)
	mWithHelper.Assets = map[string]Asset{"windows/amd64": a}
	externalCrosvm := CheckCompatibility(mWithHelper, HostEnv{Platform: "windows/amd64", GuestAgentVersion: 1, WindowsContract: 4, CrosvmUsesBundledHelper: false})
	if len(externalCrosvm.Notices) != 0 {
		t.Fatalf("external crosvm helper should not emit bundled-helper notice: %+v", externalCrosvm)
	}
	bundledCrosvm := CheckCompatibility(mWithHelper, HostEnv{Platform: "windows/amd64", GuestAgentVersion: 1, WindowsContract: 4, CrosvmUsesBundledHelper: true})
	if len(bundledCrosvm.Notices) != 1 {
		t.Fatalf("bundled crosvm helper should emit helper notice: %+v", bundledCrosvm)
	}
}

func TestCompareVersion(t *testing.T) {
	if cmp, err := CompareVersion("v0.1.0", "0.2.0"); err != nil || cmp != -1 {
		t.Fatalf("expected -1, got %d err=%v", cmp, err)
	}
	if cmp, err := CompareVersion("v1.2.3", "1.2.3"); err != nil || cmp != 0 {
		t.Fatalf("expected 0, got %d err=%v", cmp, err)
	}
	if cmp, err := CompareVersion("v1.10.0", "v1.2.0"); err != nil || cmp != 1 {
		t.Fatalf("expected 1, got %d err=%v", cmp, err)
	}
}
func TestCrosvmContract(t *testing.T) {
	target := Manifest{Contracts: Contracts{Crosvm: CrosvmContract + 1}, Assets: map[string]Asset{"windows/amd64": {}}}
	for _, managed := range []bool{true, false} {
		host := HostEnv{Platform: "windows/amd64", ManagedCrosvm: managed, ExternalCrosvm: !managed}
		if got := CheckCompatibility(target, host); got.Compatible != managed {
			t.Fatal(got)
		}
	}
	target.Contracts.Crosvm = CrosvmContract
	if got := CheckCompatibility(target, HostEnv{Platform: "windows/amd64", ExternalCrosvm: true}); !got.Compatible {
		t.Fatal(got)
	}
}
func TestRejectInvalidInventory(t *testing.T) {
	pin := strings.Repeat("a", 64)
	root := "bivouac-runtime/" + pin + "/"
	files := map[string]string{root + "qemu/qemu-img.exe": pin, root + "runtime/gfxstream_backend.dll": pin, root + "runtime/crosvm.exe": pin}
	if _, err := WindowsRuntimePin(files); err == nil {
		t.Fatal("accepted a fabricated digest")
	}
	for _, name := range []string{"runtime/GFXSTREAM_BACKEND.dll", "runtime/more/x.dll", "runtime/extra.exe", "elsewhere/foo.dll"} {
		files[root+name] = pin
		if _, err := WindowsRuntimePin(files); err == nil || !strings.Contains(err.Error(), "unexpected Windows runtime file") {
			t.Fatalf("%s: %v", name, err)
		}
		delete(files, root+name)
	}
}

func TestMLDSA87KeyAndSignatureValidation(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pubEnc, err := FormatPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pubEnc, "mldsa87:") {
		t.Fatalf("expected mldsa87: prefix, got %q", pubEnc[:min(len(pubEnc), 16)])
	}
	parsedPub, err := ParsePublicKey(pubEnc)
	if err != nil || !parsedPub.Equal(priv.PublicKey()) {
		t.Fatalf("ParsePublicKey round-trip failed: err=%v", err)
	}

	privEnc, err := FormatPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	parsedPriv, err := ParsePrivateKey(privEnc)
	if err != nil || !parsedPriv.Equal(priv) {
		t.Fatalf("ParsePrivateKey round-trip failed: err=%v", err)
	}

	msg := []byte(`{"schema":1}`)
	sig, err := Sign(parsedPriv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sig, "mldsa87:") {
		t.Fatalf("expected mldsa87: signature prefix")
	}
	sig2, err := Sign(parsedPriv, msg)
	if err != nil || sig2 != sig {
		t.Fatalf("Sign is not deterministic: err=%v equal=%v", err, sig2 == sig)
	}
	rawSig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sig, "mldsa87:"))
	if err != nil {
		t.Fatalf("decode raw signature: %v", err)
	}
	// Independently pin the FIPS 204 signing context literal so accidental
	// constant changes cannot slip past Sign/VerifySignature round-trip tests.
	if err := mldsa.Verify(parsedPub, msg, rawSig, &mldsa.Options{Context: "bivouac-release-v1"}); err != nil {
		t.Fatalf("direct mldsa.Verify with literal context failed: %v", err)
	}
	if err := mldsa.Verify(parsedPub, msg, rawSig, &mldsa.Options{Context: "wrong-context"}); err == nil {
		t.Fatal("signature verified with wrong context")
	}
	if err := VerifySignature(parsedPub, msg, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := VerifySignature(parsedPub, []byte(`{"schema":2}`), sig); err == nil {
		t.Fatal("tampered message accepted")
	}
	if _, err := ParsePublicKey("ed25519:AAAA"); err == nil {
		t.Fatal("unsupported algorithm prefix accepted")
	}
	if err := VerifySignature(parsedPub, msg, strings.TrimPrefix(sig, "mldsa87:")); err == nil {
		t.Fatal("unprefixed signature accepted")
	}
	// Wrong ML-DSA parameter set must be rejected.
	priv65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(priv65, msg); err == nil {
		t.Fatal("ML-DSA-65 private key accepted")
	}
	if err := VerifySignature(priv65.PublicKey(), msg, sig); err == nil {
		t.Fatal("ML-DSA-65 public key accepted")
	}
}
