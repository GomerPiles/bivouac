package linuxguest

import (
	"bytes"
	"strings"
	"testing"
)

func bootExportFixture() BootExport {
	return BootExport{Release: "6.8.0-49-generic", RootUUID: "0b0c6a9e-2f4e-4c9b-9a51-7a1d0d6f2a10", RootPartUUID: "fae547bb-4216-4aee-853e-91e653bc3459", RootFSType: "ext4", RootBuiltin: true, KernelSize: 5000, KernelSHA256: strings.Repeat("a", 64), InitrdSize: 7, InitrdSHA256: strings.Repeat("b", 64)}
}

// exportDisk is a sparse in-memory export disk.
type exportDisk struct{ data []byte }

func (d *exportDisk) ReadAt(p []byte, off int64) (int, error) {
	return copy(p, d.data[off:]), nil
}
func (d *exportDisk) WriteAt(p []byte, off int64) (int, error) {
	if need := int(off) + len(p); need > len(d.data) {
		d.data = append(d.data, make([]byte, need-len(d.data))...)
	}
	return copy(d.data[off:], p), nil
}

func TestBootExportHeaderRoundTripAndLayout(t *testing.T) {
	want := bootExportFixture()
	block, err := want.encode()
	if err != nil {
		t.Fatal(err)
	}
	disk := &exportDisk{data: make([]byte, bootExportHeader)}
	_, _ = disk.WriteAt(block, 0)
	got, err := DecodeBootExport(disk, BootExportBytes)
	if err != nil || got != want {
		t.Fatal("boot export header changed", got, err)
	}
	if want.KernelOffset() != 4096 || want.InitrdOffset() != 4096+8192 {
		t.Fatal("boot export layout", want.KernelOffset(), want.InitrdOffset())
	}
	if _, err := DecodeBootExport(disk, BootExportBytes-1); err == nil {
		t.Fatal("wrong export disk size accepted")
	}
	for _, kind := range []string{"release", "release-slash", "uuid", "uuid-upper", "partuuid-mbr", "fstype", "kernel-small", "kernel-large", "initrd-empty", "initrd-large", "digest", "digest-upper"} {
		t.Run(kind, func(t *testing.T) {
			b := bootExportFixture()
			switch kind {
			case "release":
				b.Release = ""
			case "release-slash":
				b.Release = "../../etc"
			case "uuid":
				b.RootUUID = "LABEL=cloudimg-rootfs"
			case "uuid-upper":
				b.RootUUID = strings.ToUpper(b.RootUUID)
			case "partuuid-mbr":
				b.RootPartUUID = "0a1b2c3d-01"
			case "fstype":
				b.RootFSType = "ext4 init=/bin/sh"
			case "kernel-small":
				b.KernelSize = 63
			case "kernel-large":
				b.KernelSize = maxBootKernel + 1
			case "initrd-empty":
				b.InitrdSize = 0
			case "initrd-large":
				b.InitrdSize = maxBootInitrd + 1
			case "digest":
				b.KernelSHA256 = "a"
			case "digest-upper":
				b.InitrdSHA256 = strings.Repeat("B", 64)
			}
			if _, err := b.encode(); err == nil {
				t.Fatal("invalid header encoded")
			}
		})
	}
	for _, kind := range []string{"no-newline", "trailing", "unknown-field", "second-value", "duplicate-key", "spacing"} {
		t.Run(kind, func(t *testing.T) {
			block, _ := bootExportFixture().encode()
			line := block[:bytes.IndexByte(block, '\n')]
			switch kind {
			case "no-newline":
				block = append(append([]byte{}, line...), bytes.Repeat([]byte{'x'}, bootExportHeader-len(line))...)
			case "trailing":
				block[len(block)-1] = 1
			case "unknown-field":
				block = make([]byte, bootExportHeader)
				copy(block, append(append(line[:len(line)-1:len(line)-1], []byte(`,"init":"/bin/sh"}`)...), '\n'))
			case "duplicate-key":
				// The decoder keeps the last value; the guest never writes two.
				block = make([]byte, bootExportHeader)
				copy(block, append(append([]byte(`{"release":"x",`), line[1:]...), '\n'))
			case "spacing":
				block = make([]byte, bootExportHeader)
				copy(block, append(append([]byte(`{ `), line[1:]...), '\n'))
			case "second-value":
				block = make([]byte, bootExportHeader)
				copy(block, append(append(append([]byte{}, line...), []byte(" {}")...), '\n'))
			}
			if _, err := DecodeBootExport(&exportDisk{data: block}, BootExportBytes); err == nil {
				t.Fatal("malformed boot export header accepted")
			}
		})
	}
}

func TestRootBuiltinNeedsEveryDriverBuiltIn(t *testing.T) {
	config := []byte("# CONFIG_FOO is not set\nCONFIG_VIRTIO_PCI=y\nCONFIG_VIRTIO_BLK=y\nCONFIG_EXT4_FS=y\nCONFIG_VSOCKETS=m\n")
	if !rootBuiltin(config, "ext4") {
		t.Fatal("built-in root drivers not recognized")
	}
	for name, c := range map[string]struct {
		config []byte
		fstype string
	}{
		"module":  {bytes.ReplaceAll(config, []byte("CONFIG_VIRTIO_BLK=y"), []byte("CONFIG_VIRTIO_BLK=m")), "ext4"},
		"missing": {bytes.ReplaceAll(config, []byte("CONFIG_EXT4_FS=y\n"), nil), "ext4"},
		"prefix":  {bytes.ReplaceAll(config, []byte("CONFIG_VIRTIO_PCI=y"), []byte("CONFIG_VIRTIO_PCI=yes")), "ext4"},
		"xfs":     {config, "xfs"},
	} {
		if rootBuiltin(c.config, c.fstype) {
			t.Fatal("initrd-free boot accepted without built-in root drivers:", name)
		}
	}
}
