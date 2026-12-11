package vzbuild

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/vm"
	"github.com/klauspost/compress/zstd"
)

// bootExportFile is the factory's blank boot export disk in the build
// directory; provisioning writes the guest's kernel and initrd there.
const bootExportFile = "boot.img"

// bootCommandLine is the direct-boot command line: fixed words and the
// exported, validated root identity. A kernel with built-in root drivers
// mounts the root partition itself; otherwise the initrd finds the root
// filesystem. Cloud-init stays off without probing.
func bootCommandLine(h linuxguest.BootExport) string {
	if h.RootBuiltin {
		return "root=PARTUUID=" + h.RootPartUUID + " rootfstype=" + h.RootFSType + " rootwait ro quiet cloud-init=disabled"
	}
	return "root=UUID=" + h.RootUUID + " ro quiet cloud-init=disabled"
}

func writeBootExport(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = f.Truncate(linuxguest.BootExportBytes)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// captureBoot verifies the export disk's files against its header, writes
// dir's uncompressed kernel Image, and the initrd unless the kernel mounts
// its root without one, and returns their pins.
func captureBoot(export, dir string) (*vm.LinuxBoot, error) {
	f, err := os.Open(export)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("boot export disk is not a regular file")
	}
	header, err := linuxguest.DecodeBootExport(f, info.Size())
	if err != nil {
		return nil, err
	}
	compressed := make([]byte, header.KernelSize)
	if _, err := f.ReadAt(compressed, header.KernelOffset()); err != nil {
		return nil, errors.New("boot export kernel unreadable")
	}
	if sum := sha256.Sum256(compressed); hex.EncodeToString(sum[:]) != header.KernelSHA256 {
		return nil, errors.New("boot export kernel differs from its header")
	}
	image, err := kernelImage(compressed)
	if err != nil {
		return nil, err
	}
	kernelSum := sha256.Sum256(image)
	if err := writeNew(filepath.Join(dir, vm.KernelFile), bytes.NewReader(image)); err != nil {
		return nil, err
	}
	boot := &vm.LinuxBoot{KernelSHA256: hex.EncodeToString(kernelSum[:]), CommandLine: bootCommandLine(header)}
	// The export must match its header even when the initrd goes unused.
	h := sha256.New()
	initrd := io.TeeReader(io.NewSectionReader(f, header.InitrdOffset(), header.InitrdSize), h)
	if header.RootBuiltin {
		_, err = io.Copy(io.Discard, initrd)
	} else {
		err = writeNew(filepath.Join(dir, vm.InitrdFile), initrd)
	}
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != header.InitrdSHA256 {
		return nil, errors.New("boot export initrd differs from its header")
	}
	if !header.RootBuiltin {
		boot.InitrdSHA256 = header.InitrdSHA256
	}
	return boot, vm.ValidCommandLine(boot.CommandLine)
}

// kernelImage returns the uncompressed ARM64 Image of an Image, a
// gzip-compressed Image, or an EFI zboot image with a gzip or zstd payload
// (Ubuntu's arm64 vmlinuz), bounded by vm.MaxKernelBytes.
func kernelImage(kernel []byte) ([]byte, error) {
	compressed, method := kernel, ""
	switch {
	case len(kernel) >= 0x38 && string(kernel[0:2]) == "MZ" && string(kernel[4:8]) == "zimg":
		offset, size := uint64(binary.LittleEndian.Uint32(kernel[8:12])), uint64(binary.LittleEndian.Uint32(kernel[12:16]))
		if offset < 0x40 || size == 0 || offset+size > uint64(len(kernel)) {
			return nil, errors.New("invalid EFI zboot payload bounds")
		}
		compressed = kernel[offset : offset+size]
		method, _, _ = strings.Cut(string(kernel[24:0x38]), "\x00")
	case len(kernel) >= 2 && kernel[0] == 0x1f && kernel[1] == 0x8b:
		method = "gzip"
	}
	var r io.Reader
	switch method {
	case "":
		return kernel, kernelBound(kernel)
	case "gzip":
		z, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return nil, errors.New("invalid gzip kernel")
		}
		z.Multistream(false)
		r = z
	case "zstd":
		z, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(vm.MaxKernelBytes+1), zstd.WithDecoderMaxWindow(vm.MaxKernelBytes))
		if err != nil {
			return nil, errors.New("invalid zstd kernel")
		}
		defer z.Close()
		r = z
	default:
		return nil, errors.New("unsupported kernel compression")
	}
	image, err := io.ReadAll(io.LimitReader(r, vm.MaxKernelBytes+1))
	if err != nil {
		return nil, errors.New("compressed kernel is invalid")
	}
	return image, kernelBound(image)
}

func kernelBound(image []byte) error {
	if len(image) > vm.MaxKernelBytes {
		return errors.New("kernel exceeds its bound")
	}
	return vm.CheckArm64Image(image)
}

func writeNew(path string, r io.Reader) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
