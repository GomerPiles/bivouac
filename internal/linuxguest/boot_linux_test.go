//go:build linux

package linuxguest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"syscall"
	"testing"
)

func bootFixture(t *testing.T, mutate func(provisioner)) (provisioner, []byte, []byte) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	info, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	recorder := &provisionRecorder{respond: func(binary string, args []string, _ []byte) ([]byte, error) {
		if binary == "/usr/bin/findmnt" {
			return []byte("0b0c6a9e-2f4e-4c9b-9a51-7a1d0d6f2a10 fae547bb-4216-4aee-853e-91e653bc3459 ext4\n"), nil
		}
		return nil, nil
	}}
	p := provisioner{root: root, commands: recorder, ownerUID: info.Sys().(*syscall.Stat_t).Uid}
	const release = "6.8.0-49-generic"
	if err := p.directory("usr/lib/modules/" + release); err != nil {
		t.Fatal(err)
	}
	kernel, initrd := bytes.Repeat([]byte{0x1f, 0x8b}, 3000), []byte("initramfs")
	if err := p.install("boot/vmlinuz-"+release, kernel, 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.install("boot/initrd.img-"+release, initrd, 0644); err != nil {
		t.Fatal(err)
	}
	if err := p.install("boot/config-"+release, []byte("CONFIG_VIRTIO_PCI=y\nCONFIG_VIRTIO_BLK=y\nCONFIG_EXT4_FS=y\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"boot/vmlinuz": "vmlinuz-" + release, "boot/initrd.img": "initrd.img-" + release} {
		if err := root.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if mutate != nil {
		mutate(p)
	}
	return p, kernel, initrd
}

func TestBootExportWritesPinnedFiles(t *testing.T) {
	p, kernel, initrd := bootFixture(t, nil)
	disk := &exportDisk{}
	if err := p.writeBootExport(context.Background(), disk); err != nil {
		t.Fatal(err)
	}
	disk.data = append(disk.data, make([]byte, BootExportBytes-len(disk.data))...)
	header, err := DecodeBootExport(disk, BootExportBytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	if header.Release != "6.8.0-49-generic" || !header.RootBuiltin || header.RootPartUUID != "fae547bb-4216-4aee-853e-91e653bc3459" || header.RootFSType != "ext4" || header.KernelSHA256 != sum(kernel) || header.InitrdSHA256 != sum(initrd) ||
		!bytes.Equal(disk.data[header.KernelOffset():header.KernelOffset()+header.KernelSize], kernel) ||
		!bytes.Equal(disk.data[header.InitrdOffset():header.InitrdOffset()+header.InitrdSize], initrd) {
		t.Fatal("boot export contents differ", header)
	}
	if _, err := openBootExportDevice(os.DevNull); err == nil {
		t.Fatal("character device accepted as the export disk")
	}
}

func TestBootExportRefusesUnknownLayouts(t *testing.T) {
	for name, mutate := range map[string]func(provisioner){
		"absolute-link": func(p provisioner) {
			_ = p.root.Remove("boot/vmlinuz")
			_ = p.root.Symlink("/boot/vmlinuz-6.8.0-49-generic", "boot/vmlinuz")
		},
		"release-mismatch": func(p provisioner) {
			_ = p.install("boot/initrd.img-6.8.0-50-generic", []byte("other"), 0644)
			_ = p.root.Remove("boot/initrd.img")
			_ = p.root.Symlink("initrd.img-6.8.0-50-generic", "boot/initrd.img")
		},
		"no-modules": func(p provisioner) { _ = p.root.Remove("usr/lib/modules/6.8.0-49-generic") },
		"writable":   func(p provisioner) { _ = p.root.Chmod("boot/vmlinuz-6.8.0-49-generic", 0666) },
		"plain-file": func(p provisioner) {
			_ = p.root.Remove("boot/vmlinuz")
			_ = p.install("boot/vmlinuz", []byte("kernel"), 0600)
		},
		"root-uuid": func(p provisioner) {
			p.commands.(*provisionRecorder).respond = func(string, []string, []byte) ([]byte, error) {
				return []byte("LABEL=root fae547bb-4216-4aee-853e-91e653bc3459 ext4\n"), nil
			}
		},
		"root-fields": func(p provisioner) {
			p.commands.(*provisionRecorder).respond = func(string, []string, []byte) ([]byte, error) {
				return []byte("0b0c6a9e-2f4e-4c9b-9a51-7a1d0d6f2a10 ext4\n"), nil
			}
		},
		"no-config": func(p provisioner) { _ = p.root.Remove("boot/config-6.8.0-49-generic") },
	} {
		t.Run(name, func(t *testing.T) {
			p, _, _ := bootFixture(t, mutate)
			if err := p.writeBootExport(context.Background(), &exportDisk{}); err == nil {
				t.Fatal("unknown boot layout exported")
			}
		})
	}
}
