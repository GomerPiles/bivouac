//go:build darwin

package setup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverStoredBaselinesAndTartVMs(t *testing.T) {
	vms := t.TempDir()
	// Valid macOS baseline.
	macDir := filepath.Join(vms, "ci-macos")
	if err := os.MkdirAll(macDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(macDir, "vm.json"), []byte(`{"version":1,"os":"darwin","arch":"arm64","cpu":4,"memory_mib":8192,"mac":"12:34:56:78:9a:bc","macos":{"hardware_model":"AQ==","machine_id":"Ag=="},"guest":{"agent_version":1,"runner_dir":"/Users/admin/actions-runner","sudo":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ephemeral bivouac-* clone must be ignored.
	cloneDir := filepath.Join(vms, "bivouac-macos-abc")
	if err := os.MkdirAll(cloneDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cloneDir, "vm.json"), []byte(`{"version":1,"os":"darwin","arch":"arm64"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := discoverStoredBaselines(vms)
	if len(got) != 1 || got[0].Name != "ci-macos" || got[0].OS != "darwin" || !got[0].Sudo {
		t.Fatalf("discovered baselines = %+v", got)
	}

	// Tart discovery finds valid macOS VMs with disk.img.
	tart := t.TempDir()
	vmDir := filepath.Join(tart, "sequoia-base")
	if err := os.MkdirAll(vmDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vmDir, "config.json"), []byte(`{"version":1,"os":"darwin"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vmDir, "disk.img"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tartGot := discoverTartVMs(tart)
	if len(tartGot) != 1 || tartGot[0].Name != "sequoia-base" || tartGot[0].OS != "darwin" {
		t.Fatalf("discovered tart VMs = %+v", tartGot)
	}
}
