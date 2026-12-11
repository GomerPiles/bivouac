package linuxguest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// The factory attaches a blank raw disk with this identifier when it asks
// provisioning to export the boot files. Provisioning writes a header and the
// boot files there; the host pins them for a direct kernel boot.
const (
	BootExportDevice  = "/dev/disk/by-id/virtio-bivouac-boot"
	BootExportBytes   = 512 << 20
	bootExportHeader  = 4096
	maxBootKernel     = 64 << 20
	maxBootInitrd     = 256 << 20
	maxKernelRelease  = 64
	kernelReleaseChar = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.+_-"
)

// BootExport is the header line of the boot export disk. The kernel is the
// distribution's compressed file as installed; the host makes the Image.
type BootExport struct {
	Release      string `json:"release"`
	RootUUID     string `json:"root_uuid"`
	RootPartUUID string `json:"root_partuuid"`
	RootFSType   string `json:"root_fstype"`
	// RootBuiltin reports that the kernel itself has the virtio block and PCI
	// and root filesystem drivers, so it mounts the root without the initrd.
	RootBuiltin  bool   `json:"root_builtin"`
	KernelSize   int64  `json:"kernel_size"`
	KernelSHA256 string `json:"kernel_sha256"`
	InitrdSize   int64  `json:"initrd_size"`
	InitrdSHA256 string `json:"initrd_sha256"`
}

// KernelOffset and InitrdOffset place the two files on the export disk.
func (b BootExport) KernelOffset() int64 { return bootExportHeader }
func (b BootExport) InitrdOffset() int64 {
	return bootExportHeader + (b.KernelSize+bootExportHeader-1)/bootExportHeader*bootExportHeader
}

func validKernelRelease(s string) bool {
	return s != "" && len(s) <= maxKernelRelease && s[0] != '.' && s[0] != '-' &&
		!strings.ContainsFunc(s, func(r rune) bool { return !strings.ContainsRune(kernelReleaseChar, r) })
}

// validFilesystemUUID accepts only the canonical lowercase 8-4-4-4-12 form.
func validFilesystemUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func validFSType(s string) bool {
	return s != "" && len(s) <= 16 && !strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
}

// rootBuiltin reads a kernel configuration for the drivers a direct boot
// needs to mount an ext4 root on the framework's virtio disk.
func rootBuiltin(config []byte, fstype string) bool {
	if fstype != "ext4" {
		return false
	}
	lines := strings.Split(string(config), "\n")
	for _, symbol := range []string{"CONFIG_VIRTIO_PCI=y", "CONFIG_VIRTIO_BLK=y", "CONFIG_EXT4_FS=y"} {
		if !slices.Contains(lines, symbol) {
			return false
		}
	}
	return true
}

func (b BootExport) validate() error {
	if !validKernelRelease(b.Release) || !validFilesystemUUID(b.RootUUID) || !validFilesystemUUID(b.RootPartUUID) || !validFSType(b.RootFSType) || b.KernelSize < 64 || b.KernelSize > maxBootKernel || b.InitrdSize < 1 || b.InitrdSize > maxBootInitrd ||
		!digest(b.KernelSHA256) || b.KernelSHA256 != strings.ToLower(b.KernelSHA256) || !digest(b.InitrdSHA256) || b.InitrdSHA256 != strings.ToLower(b.InitrdSHA256) ||
		b.InitrdOffset()+b.InitrdSize > BootExportBytes {
		return errors.New("invalid boot export header")
	}
	return nil
}

// encode renders the header block: one JSON line, then zeros.
func (b BootExport) encode() ([]byte, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	line, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	block := make([]byte, bootExportHeader)
	if len(line)+1 > len(block) {
		return nil, errors.New("boot export header exceeds bound")
	}
	copy(block, append(line, '\n'))
	return block, nil
}

// DecodeBootExport reads the header block of an export disk of exactly
// BootExportBytes.
func DecodeBootExport(disk io.ReaderAt, size int64) (BootExport, error) {
	var b BootExport
	if size != BootExportBytes {
		return b, errors.New("invalid boot export disk size")
	}
	block := make([]byte, bootExportHeader)
	if _, err := disk.ReadAt(block, 0); err != nil {
		return b, errors.New("boot export header unreadable")
	}
	end := bytes.IndexByte(block, '\n')
	if end < 1 || bytes.ContainsFunc(block[end+1:], func(r rune) bool { return r != 0 }) {
		return b, errors.New("invalid boot export header framing")
	}
	d := json.NewDecoder(bytes.NewReader(block[:end]))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF {
		return BootExport{}, errors.New("invalid boot export header")
	}
	// Only the guest's exact encoding is accepted: no duplicate keys, other
	// field order or spacing.
	if canonical, err := b.encode(); err != nil || !bytes.Equal(canonical, block) {
		return BootExport{}, errors.New("invalid boot export header")
	}
	return b, nil
}
