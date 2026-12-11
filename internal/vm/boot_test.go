//go:build unix

package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// testKernel is the smallest file with the ARM64 Image header magic.
func testKernel() []byte {
	k := make([]byte, 4096)
	copy(k[56:], arm64ImageMagic)
	return k
}

// writeBootFiles writes a kernel and initrd into dir and returns their pins.
func writeBootFiles(t *testing.T, dir string) *LinuxBoot {
	t.Helper()
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	kernel, initrd := testKernel(), []byte("initrd")
	for name, data := range map[string][]byte{KernelFile: kernel, InitrdFile: initrd} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &LinuxBoot{KernelSHA256: sum(kernel), InitrdSHA256: sum(initrd), CommandLine: "root=UUID=0b0c6a9e-2f4e-4c9b-9a51-7a1d0d6f2a10 ro quiet"}
}

func TestDirectBootManifestAndFiles(t *testing.T) {
	m, err := NewLinuxManifest(4, 4)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.Files(), []string{DiskFile, NVRAMFile}) {
		t.Fatal("EFI manifest files changed", m.Files())
	}
	dir := t.TempDir()
	m.Boot = writeBootFiles(t, dir)
	if err := m.validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.Files(), []string{DiskFile, KernelFile, InitrdFile}) {
		t.Fatal("direct-boot manifest files", m.Files())
	}
	if err := verifyBootFiles(dir, *m.Boot); err != nil {
		t.Fatal(err)
	}
	kernelOnly := *m.Boot
	kernelOnly.InitrdSHA256 = ""
	if err := os.Remove(filepath.Join(dir, InitrdFile)); err != nil {
		t.Fatal(err)
	}
	if c := (Manifest{Boot: &kernelOnly}); !reflect.DeepEqual(c.Files(), []string{DiskFile, KernelFile}) || verifyBootFiles(dir, kernelOnly) != nil {
		t.Fatal("kernel-only direct boot", c.Files())
	}
	for _, kind := range []string{"darwin", "kernel-pin", "initrd-pin", "cmdline-empty", "cmdline-control", "cmdline-quote", "cmdline-spaces", "cmdline-root", "cmdline-clock", "cmdline-long"} {
		t.Run(kind, func(t *testing.T) {
			c := m
			boot := *m.Boot
			c.Boot = &boot
			switch kind {
			case "darwin":
				c.OS = "darwin"
				c.MacOS = &MacOSPlatform{HardwareModel: []byte{1}, MachineID: []byte{1}}
			case "kernel-pin":
				boot.KernelSHA256 = "bad"
			case "initrd-pin":
				boot.InitrdSHA256 = strings.ToUpper(boot.InitrdSHA256)
			case "cmdline-empty":
				boot.CommandLine = ""
			case "cmdline-control":
				boot.CommandLine += "\ninit=/bin/sh"
			case "cmdline-quote":
				boot.CommandLine += ` x="y z"`
			case "cmdline-spaces":
				boot.CommandLine += "  quiet"
			case "cmdline-root":
				boot.CommandLine = "ro quiet root="
			case "cmdline-clock":
				boot.CommandLine += " bivouac.clock=1700000000000"
			case "cmdline-long":
				boot.CommandLine += " " + strings.Repeat("a", maxCommandLine)
			}
			if c.validate() == nil {
				t.Fatal("invalid direct boot accepted")
			}
		})
	}
	for _, kind := range []string{"kernel-changed", "initrd-changed", "not-image", "missing", "oversize", "symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			boot := *writeBootFiles(t, dir)
			switch kind {
			case "kernel-changed":
				k := testKernel()
				k[100] = 1
				_ = os.WriteFile(filepath.Join(dir, KernelFile), k, 0o600)
			case "initrd-changed":
				_ = os.WriteFile(filepath.Join(dir, InitrdFile), []byte("other"), 0o600)
			case "not-image":
				k := make([]byte, 4096)
				h := sha256.Sum256(k)
				boot.KernelSHA256 = hex.EncodeToString(h[:])
				_ = os.WriteFile(filepath.Join(dir, KernelFile), k, 0o600)
			case "missing":
				_ = os.Remove(filepath.Join(dir, InitrdFile))
			case "symlink":
				// The link names the pinned bytes; only the path type is wrong.
				other := filepath.Join(t.TempDir(), KernelFile)
				if err := os.Rename(filepath.Join(dir, KernelFile), other); err != nil || os.Symlink(other, filepath.Join(dir, KernelFile)) != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(filepath.Join(dir, InitrdFile)); err != nil || syscall.Mkfifo(filepath.Join(dir, InitrdFile), 0o600) != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.Truncate(filepath.Join(dir, InitrdFile), MaxInitrdBytes+1); err != nil {
					t.Fatal(err)
				}
			}
			if verifyBootFiles(dir, boot) == nil {
				t.Fatal("unverified direct-boot files accepted")
			}
		})
	}
}
