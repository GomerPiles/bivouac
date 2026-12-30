//go:build windows && amd64

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestPreparedWindowsImage(t *testing.T) {
	dir := t.TempDir()
	add := func(name string) string {
		d := filepath.Join(dir, name)
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(d, "disk.vhdx")
	}
	add("invalid")
	add(strings.Repeat("a", 32))
	good := add(strings.Repeat("b", 32))
	if _, err := preparedWindowsImage(dir, func(string) bool { return false }); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected missing protected image")
	}
	if path, err := preparedWindowsImage(dir, func(p string) bool { return p == good }); err != nil || path != good {
		t.Fatal("single compatible image not selected")
	}
	if _, err := preparedWindowsImage(dir, func(string) bool { return true }); err == nil {
		t.Fatal("silently selected one of two images")
	}
}

func TestVerifyCompanion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "payload")
	data := []byte("fixture")
	pin := fmt.Sprintf("%x", sha256.Sum256(data))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := verifyCompanion(path, pin); err != nil || string(got) != string(data) {
		t.Fatal("valid pinned input rejected")
	}
	if _, err := verifyCompanion(path, ""); err == nil {
		t.Fatal("missing pin accepted")
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := verifyCompanion(path, pin); err == nil || got != nil {
		t.Fatal("changed companion accepted")
	}
}

func TestElevationBoundary(t *testing.T) {
	var info shellExecuteInfo
	if unsafe.Sizeof(info) != 112 || unsafe.Offsetof(info.Process) != 104 {
		t.Fatal("unexpected SHELLEXECUTEINFOW layout")
	}
	if !errors.Is(elevateSetup(t.Context(), "other", ""), errUsage) {
		t.Fatal("unexpected child operation accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(elevateSetup(ctx, repairWindows, "hcs"), context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		if err := setupAdmin(t.Context(), []string{installHost, "other"}); err == nil {
			t.Fatal("admin command accepted")
		}
	}
}

func TestAdminExitCodes(t *testing.T) {
	if err := setupAdminError(installHost, uint32(noHCSImage)); err.Error() != hcsImageHelp {
		t.Fatal("missing image diagnostic lost")
	}
	if err := setupAdminError(installHost, 2); err.Error() == hcsImageHelp {
		t.Fatal("CLI usage exit mistaken for missing image")
	}
	for _, op := range []string{repairWindows, repairSandbox} {
		for _, code := range []uint32{2, uint32(noHCSImage), uint32(windows.ERROR_MORE_DATA), uint32(windows.ERROR_BAD_FORMAT)} {
			if err := setupAdminError(op, code); !strings.Contains(err.Error(), "repair Windows") {
				t.Fatal("repair returned an HCS error", err)
			}
		}
	}
}

func TestRemoveServiceFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "service")
	if err := os.MkdirAll(filepath.Join(dir, "root"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"vmhost.json", "bivouac.exe", "unrelated"} {
		if err := os.WriteFile(filepath.Join(dir, file), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeServiceFiles(dir); err == nil {
		t.Fatal("unexpected directory contents ignored")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != "unrelated" {
		t.Fatal("incorrect cleanup")
	}
}
