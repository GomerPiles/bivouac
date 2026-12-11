package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/linuxguest"
)

// Direct-boot files of a Linux VM directory, beside DiskFile. They replace
// NVRAMFile: the framework loads the kernel itself, without EFI firmware.
const (
	KernelFile = "kernel"
	InitrdFile = "initrd"
)

// Bounds of direct-boot files and the command line.
const (
	MaxKernelBytes  = 128 << 20
	MaxInitrdBytes  = 256 << 20
	maxCommandLine  = 1024
	arm64ImageMagic = "ARM\x64"
)

// LinuxBoot pins a direct kernel boot: the framework's Linux boot loader
// loads the uncompressed ARM64 kernel, and the initial ramdisk when pinned,
// with this command line. A Linux manifest without it boots through EFI from
// the disk's own boot loader, as imported baselines do.
type LinuxBoot struct {
	KernelSHA256 string `json:"kernel_sha256"`
	// InitrdSHA256 is empty for a kernel that mounts its root itself.
	InitrdSHA256 string `json:"initrd_sha256,omitempty"`
	CommandLine  string `json:"command_line"`
}

func (b LinuxBoot) validate(m Manifest) error {
	if m.OS != "linux" || !validDigest(b.KernelSHA256) || b.InitrdSHA256 != "" && !validDigest(b.InitrdSHA256) || ValidCommandLine(b.CommandLine) != nil {
		return errors.New("invalid Linux direct-boot pins")
	}
	return nil
}

// ValidCommandLine accepts single-space-separated printable ASCII words with
// a root= word. Bivouac composes it from fixed words and validated values;
// the host time is added only at launch.
func ValidCommandLine(s string) error {
	if s == "" || len(s) > maxCommandLine || linuxguest.HasClockWord(s) || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") || strings.Contains(s, "  ") ||
		strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' || r == '"' || r == '\'' || r == '\\' }) {
		return errors.New("invalid kernel command line")
	}
	for _, word := range strings.Fields(s) {
		if strings.HasPrefix(word, "root=") && len(word) > len("root=") {
			return nil
		}
	}
	return errors.New("kernel command line names no root")
}

// Files are the VM directory's image files, beside the manifest: the disk
// and either the direct-boot kernel (and initrd) or the NVRAM.
func (m Manifest) Files() []string {
	switch {
	case m.Boot != nil && m.Boot.InitrdSHA256 == "":
		return []string{DiskFile, KernelFile}
	case m.Boot != nil:
		return []string{DiskFile, KernelFile, InitrdFile}
	}
	return []string{DiskFile, NVRAMFile}
}

// CheckArm64Image requires the ARM64 Linux Image header: the framework's
// Linux boot loader takes only an uncompressed kernel on Apple Silicon.
func CheckArm64Image(header []byte) error {
	if len(header) < 64 || string(header[56:60]) != arm64ImageMagic {
		return errors.New("kernel is not an uncompressed ARM64 Linux Image")
	}
	return nil
}

// verifyBootFiles hashes the kernel and initrd against the manifest's pins
// before the framework loads them, and checks the kernel header.
func verifyBootFiles(dir string, b LinuxBoot) error {
	for _, f := range []struct {
		name, want string
		limit      int64
	}{{KernelFile, b.KernelSHA256, MaxKernelBytes}, {InitrdFile, b.InitrdSHA256, MaxInitrdBytes}} {
		if f.want == "" {
			continue
		}
		got, header, err := hashBootFile(filepath.Join(dir, f.name), f.limit)
		if err != nil {
			return err
		}
		if got != f.want {
			return fmt.Errorf("direct-boot %s differs from its manifest pin", f.name)
		}
		if f.name == KernelFile {
			if err := CheckArm64Image(header); err != nil {
				return err
			}
		}
	}
	return nil
}

func hashBootFile(path string, limit int64) (string, []byte, error) {
	// Refuse links and special files before opening: the framework opens
	// the same path, and a FIFO would block the open.
	link, err := os.Lstat(path)
	if err != nil {
		return "", nil, fmt.Errorf("direct-boot file: %w", err)
	}
	if !link.Mode().IsRegular() {
		return "", nil, errors.New("direct-boot file is not a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|bootOpenFlags, 0)
	if err != nil {
		return "", nil, fmt.Errorf("direct-boot file: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(link, info) || info.Size() > limit {
		return "", nil, errors.New("direct-boot file is not a bounded regular file")
	}
	h := sha256.New()
	header := make([]byte, 64)
	n, err := io.ReadFull(f, header)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", nil, err
	}
	header = header[:n]
	h.Write(header)
	if _, err := io.Copy(h, io.LimitReader(f, limit)); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), header, nil
}
