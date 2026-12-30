//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsUpdateLaunchTarget(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "bivouac.exe")
	if err := os.WriteFile(exe, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "bivouac.exe")
	if err := os.Link(exe, other); err != nil {
		t.Fatal(err)
	}
	if !launchesUpdateTarget(exe, dir) || !launchesUpdateTarget(filepath.Join(dir, "BIVOUAC.EXE"), dir) {
		t.Fatal("rejected the manager being replaced")
	}
	for _, candidate := range []string{other, "bivouac.exe", filepath.Join(dir, "missing.exe")} {
		if launchesUpdateTarget(candidate, dir) {
			t.Fatal("accepted a different launch target", candidate)
		}
	}
}
