package crosvm

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func launchInputFixture(t *testing.T) Options {
	t.Helper()
	o, _ := fixture(t)
	if err := os.MkdirAll(filepath.Dir(o.Binary), 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("pinned small launch input")
	hash := sha256.Sum256(data)
	o.BinarySHA256 = hex.EncodeToString(hash[:])
	o.KernelSHA256, o.InitrdSHA256 = o.BinarySHA256, o.BinarySHA256
	dll := []byte("renderer")
	dllHash := sha256.Sum256(dll)
	o.GfxstreamSHA256 = hex.EncodeToString(dllHash[:])
	if err := os.WriteFile(filepath.Join(filepath.Dir(o.Binary), "gfxstream_backend.dll"), dll, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{o.Binary, o.Kernel, o.Initrd, o.Baseline} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return o
}

func TestGfxstreamPin(t *testing.T) {
	o := launchInputFixture(t)
	for _, bad := range []string{"", "short", strings.Repeat("z", 64)} {
		invalid := o
		invalid.GfxstreamSHA256 = bad
		if invalid.Validate() == nil {
			t.Fatal("invalid native DLL pin accepted")
		}
	}
	o.GfxstreamSHA256 = strings.ToUpper(o.GfxstreamSHA256)
	if err := verifySetupInputs(o); err != nil {
		t.Fatal(err)
	}
	dll := filepath.Join(filepath.Dir(o.Binary), "gfxstream_backend.dll")
	for _, gpu := range []bool{true, false} {
		o.GPU = gpu
		if err := os.WriteFile(dll, []byte("different renderer"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, check := range []func(Options) error{verifyLaunchInputs, verifySetupInputs} {
			if err := check(o); err == nil || !strings.Contains(err.Error(), "gfxstream_backend.dll") {
				t.Fatalf("changed DLL accepted or misdiagnosed: %v", err)
			}
		}
		if err := os.Remove(dll); err != nil {
			t.Fatal(err)
		}
		if verifyLaunchInputs(o) == nil || verifySetupInputs(o) == nil {
			t.Fatal("missing DLL accepted")
		}
	}
}

func TestLaunchUsesMetadataAndSetupChecksToolPins(t *testing.T) {
	o := launchInputFixture(t)
	if err := verifyLaunchInputs(o); err != nil {
		t.Fatal(err)
	}
	if err := verifySetupInputs(o); err != nil {
		t.Fatal(err)
	}
	// Images are operator-managed: contents are deliberately not fingerprinted.
	if err := os.WriteFile(o.Baseline, []byte("different image contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyLaunchInputs(o); err != nil {
		t.Fatal("baseline contents were hashed", err)
	}
	for _, path := range []string{o.Binary, o.Kernel, o.Initrd} {
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("changed tool"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := verifyLaunchInputs(o); err != nil {
			t.Fatal("static tool was rehashed at launch", err)
		}
		if verifySetupInputs(o) == nil {
			t.Fatal("changed setup tool accepted", path)
		}
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")} {
		o.Baseline = path
		if verifyLaunchInputs(o) == nil {
			t.Fatal("invalid baseline metadata accepted")
		}
	}
	o.Baseline = filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(o.Baseline, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if verifyLaunchInputs(o) == nil {
		t.Fatal("empty baseline accepted")
	}
}
