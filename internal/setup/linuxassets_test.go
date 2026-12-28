package setup

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
)

func TestCheckLinux(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// Only the ELF header is inspected. Nothing in the fixture can run.
	header := elf.Header64{
		Ident: [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1},
		Type:  uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1,
	}
	helper, err := binary.Append(nil, binary.LittleEndian, header)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("fixture")
	pin := fmt.Sprintf("%x", sha256.Sum256(data))
	dll := []byte("renderer")
	write("gfxstream_backend.dll", dll)
	c := config.Crosvm{
		Root: filepath.Join(dir, "instances"), User: "runner",
		Binary: write("crosvm.exe", data), BinarySHA256: pin, GfxstreamSHA256: fmt.Sprintf("%x", sha256.Sum256(dll)),
		QemuImg: write("qemu-img.exe", data), BaselineName: "prepared",
		Baseline: write("disk.raw", data), Kernel: write("kernel", data), KernelSHA256: pin,
		Initrd: write("initrd", data), InitrdSHA256: pin, Helper: write("helper", helper),
		SSHKey: write("placeholder", data),
	}
	reject := func(bad config.Crosvm, want string) {
		t.Helper()
		if err := CheckLinux(bad); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), dir) {
			t.Fatalf("want redacted %q error, got %v", want, err)
		}
	}
	reject(c, "manifest")
	manifest := fmt.Sprintf(`{"owner":{"HelperSHA256":"%x"},"bytes":%d,"sanitized":true,"clean_shutdown":true,"native_absent":true}`, sha256.Sum256(helper), len(data))
	write("manifest.json", []byte(strings.Replace(manifest, "true", "false", 1)))
	reject(c, "manifest")
	write("manifest.json", []byte(manifest))
	if err := CheckLinux(c); err != nil {
		t.Fatal(err)
	}
	bad := c
	bad.GfxstreamSHA256 = pin
	reject(bad, "gfxstream_backend.dll")
	bad = c
	bad.KernelSHA256 = strings.Repeat("a", 64)
	reject(bad, "kernel")
	bad = c
	bad.SSHKey = ""
	reject(bad, "SSH key")
	bad = c
	bad.QemuImg = dir
	reject(bad, "qemu-img")
	bad = c
	bad.Helper = write("other", append(helper, 0))
	reject(bad, "helper differs")
	write("disk.raw", []byte("short"))
	reject(c, "size differs")
	if _, err := os.Stat(c.Root); !os.IsNotExist(err) {
		t.Fatal("setup created instance storage")
	}
}
