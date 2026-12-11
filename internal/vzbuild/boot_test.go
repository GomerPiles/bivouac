package vzbuild

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/vm"
	"github.com/klauspost/compress/zstd"
)

func arm64Image(size int) []byte {
	image := make([]byte, size)
	for i := range image {
		image[i] = byte((i * i >> 7) & 0xff)
	}
	copy(image[56:], "ARM\x64")
	return image
}

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(data); err != nil || z.Close() != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func zstded(t *testing.T, data []byte) []byte {
	t.Helper()
	z, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = z.Close() }()
	return z.EncodeAll(data, nil)
}

// zboot wraps a payload in the EFI zboot header: "MZ", "zimg", payload
// offset and size, and the compression name at 24; the uncompressed size
// follows the payload.
func zboot(method string, payload []byte) []byte {
	out := make([]byte, 0x200)
	copy(out, "MZ")
	copy(out[4:], "zimg")
	binary.LittleEndian.PutUint32(out[8:], 0x200)
	binary.LittleEndian.PutUint32(out[12:], uint32(len(payload))) //nolint:gosec // Test payloads are a few KiB.
	copy(out[24:], method)
	return append(append(out, payload...), 0, 0, 0, 0)
}

func hexSum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// exportFixture writes an export disk the way guest provisioning does.
func exportFixture(t *testing.T, kernel, initrd []byte, edit func(*linuxguest.BootExport)) string {
	t.Helper()
	header := linuxguest.BootExport{Release: "6.8.0-49-generic", RootUUID: "0b0c6a9e-2f4e-4c9b-9a51-7a1d0d6f2a10", RootPartUUID: "fae547bb-4216-4aee-853e-91e653bc3459", RootFSType: "ext4", KernelSize: int64(len(kernel)), KernelSHA256: hexSum(kernel), InitrdSize: int64(len(initrd)), InitrdSHA256: hexSum(initrd)}
	if edit != nil {
		edit(&header)
	}
	path := filepath.Join(t.TempDir(), bootExportFile)
	if err := writeBootExport(path); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	line, _ := json.Marshal(header)
	for offset, data := range map[int64][]byte{0: append(line, '\n'), header.KernelOffset(): kernel, header.InitrdOffset(): initrd} {
		if _, err := f.WriteAt(data, offset); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestCaptureBootPinsUncompressedKernelAndInitrd(t *testing.T) {
	image, initrd := arm64Image(10000), []byte("initramfs")
	for name, kernel := range map[string][]byte{"gzip": gzipped(t, image), "image": image, "zboot-zstd": zboot("zstd", zstded(t, image)), "zboot-gzip": zboot("gzip", gzipped(t, image))} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			boot, err := captureBoot(exportFixture(t, kernel, initrd, nil), dir)
			if err != nil {
				t.Fatal(err)
			}
			want := vm.LinuxBoot{KernelSHA256: hexSum(image), InitrdSHA256: hexSum(initrd), CommandLine: "root=UUID=0b0c6a9e-2f4e-4c9b-9a51-7a1d0d6f2a10 ro quiet cloud-init=disabled"}
			if *boot != want {
				t.Fatal("direct-boot pins differ", *boot)
			}
			gotKernel, _ := os.ReadFile(filepath.Join(dir, vm.KernelFile))
			gotInitrd, _ := os.ReadFile(filepath.Join(dir, vm.InitrdFile))
			if !bytes.Equal(gotKernel, image) || !bytes.Equal(gotInitrd, initrd) {
				t.Fatal("captured boot files differ")
			}
		})
	}
	// With built-in root drivers the kernel mounts its root partition itself.
	dir := t.TempDir()
	boot, err := captureBoot(exportFixture(t, zboot("zstd", zstded(t, image)), initrd, func(h *linuxguest.BootExport) { h.RootBuiltin = true }), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := vm.LinuxBoot{KernelSHA256: hexSum(image), CommandLine: "root=PARTUUID=fae547bb-4216-4aee-853e-91e653bc3459 rootfstype=ext4 rootwait ro quiet cloud-init=disabled"}
	if *boot != want {
		t.Fatal("kernel-only pins differ", *boot)
	}
	if _, err := os.Stat(filepath.Join(dir, vm.InitrdFile)); !os.IsNotExist(err) {
		t.Fatal("kernel-only capture wrote an initrd", err)
	}
	for name, c := range map[string]struct {
		kernel []byte
		edit   func(*linuxguest.BootExport)
	}{
		"not-image":      {gzipped(t, arm64Image(10000)[60:]), nil},
		"bare-zstd":      {zstded(t, image), nil},
		"zboot-lzma":     {zboot("lzma", gzipped(t, image)), nil},
		"zboot-bounds":   {zboot("zstd", zstded(t, image))[:0x300], nil},
		"zboot-corrupt":  {func() []byte { z := zboot("zstd", zstded(t, image)); z[0x210] ^= 0xff; return z }(), nil},
		"zboot-oversize": {zboot("zstd", zstded(t, arm64Image(vm.MaxKernelBytes+1))), nil},
		"truncated-gzip": {func() []byte { z := gzipped(t, image); return z[:len(z)/2] }(), nil},
		"kernel-pin":     {gzipped(t, image), func(h *linuxguest.BootExport) { h.KernelSHA256 = hexSum([]byte("other")) }},
		"initrd-pin":     {gzipped(t, image), func(h *linuxguest.BootExport) { h.InitrdSHA256 = hexSum([]byte("other")) }},
		"unused-initrd-pin": {gzipped(t, image), func(h *linuxguest.BootExport) {
			h.RootBuiltin, h.InitrdSHA256 = true, hexSum([]byte("other"))
		}},
		"oversize-image": {gzipped(t, arm64Image(vm.MaxKernelBytes+1)), nil},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := captureBoot(exportFixture(t, c.kernel, initrd, c.edit), t.TempDir()); err == nil {
				t.Fatal("unverified boot export captured")
			}
		})
	}
}
