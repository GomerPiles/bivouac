//go:build linux

package linuxguest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// exportBoot writes the default boot entry's kernel and initrd, as Ubuntu's
// /boot/vmlinuz and /boot/initrd.img links name them, to the factory's export
// disk. Only protected root-owned files of one kernel release with installed
// modules are accepted; the factory's cold gate then boots them.
func (p provisioner) exportBoot(ctx context.Context, device string) error {
	disk, err := openBootExportDevice(device)
	if err != nil {
		return err
	}
	defer func() { _ = disk.Close() }()
	if err := p.writeBootExport(ctx, disk); err != nil {
		return err
	}
	return disk.Sync()
}

func openBootExportDevice(device string) (*os.File, error) {
	f, err := os.OpenFile(device, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	size, seekErr := f.Seek(0, io.SeekEnd)
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFBLK || seekErr != nil || size != BootExportBytes {
		_ = f.Close()
		return nil, errors.New("boot export device differs")
	}
	return f, nil
}

func (p provisioner) bootLink(name, prefix string) (string, error) {
	info, err := p.root.Lstat("boot/" + name)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return "", errors.New("unknown boot entry layout")
	}
	target, err := p.root.Readlink("boot/" + name)
	release, found := strings.CutPrefix(target, prefix)
	if err != nil || !found || !validKernelRelease(release) {
		return "", errors.New("unknown boot entry target")
	}
	return release, nil
}

func (p provisioner) openBootFile(name string, bound int64) (*os.File, int64, error) {
	f, err := p.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !p.protected(info) || info.Size() < 1 || info.Size() > bound {
		_ = f.Close()
		return nil, 0, errors.New("unprotected or unbounded boot file")
	}
	return f, info.Size(), nil
}

func (p provisioner) writeBootExport(ctx context.Context, disk io.WriterAt) error {
	release, err := p.bootLink("vmlinuz", "vmlinuz-")
	if err != nil {
		return err
	}
	initrdRelease, err := p.bootLink("initrd.img", "initrd.img-")
	if err != nil || initrdRelease != release {
		return errors.New("boot entry kernel and initrd differ")
	}
	if info, err := p.root.Lstat("usr/lib/modules/" + release); err != nil || !info.IsDir() || !p.protected(info) {
		return errors.New("boot entry kernel has no installed modules")
	}
	output, err := p.run(ctx, "/usr/bin/findmnt", []string{"--noheadings", "--output", "UUID,PARTUUID,FSTYPE", "--mountpoint", "/"}, nil)
	if err != nil {
		return err
	}
	root := strings.Fields(string(output))
	if len(root) != 3 {
		return errors.New("unknown root filesystem layout")
	}
	config, err := p.read("boot/config-"+release, 4<<20)
	if err != nil {
		return err
	}
	header := BootExport{Release: release, RootUUID: root[0], RootPartUUID: root[1], RootFSType: root[2], RootBuiltin: rootBuiltin(config, root[2])}
	kernel, kernelSize, err := p.openBootFile("boot/vmlinuz-"+release, maxBootKernel)
	if err != nil {
		return err
	}
	defer func() { _ = kernel.Close() }()
	initrd, initrdSize, err := p.openBootFile("boot/initrd.img-"+release, maxBootInitrd)
	if err != nil {
		return err
	}
	defer func() { _ = initrd.Close() }()
	header.KernelSize, header.InitrdSize = kernelSize, initrdSize
	if header.KernelSHA256, err = copyBootFile(disk, header.KernelOffset(), kernel, kernelSize); err != nil {
		return err
	}
	if header.InitrdSHA256, err = copyBootFile(disk, header.InitrdOffset(), initrd, initrdSize); err != nil {
		return err
	}
	block, err := header.encode()
	if err != nil {
		return err
	}
	_, err = disk.WriteAt(block, 0)
	return err
}

// copyBootFile copies exactly size bytes and hashes what it wrote.
func copyBootFile(disk io.WriterAt, offset int64, f fs.File, size int64) (string, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(io.NewOffsetWriter(disk, offset), h), io.LimitReader(f, size+1))
	if err != nil || n != size {
		return "", errors.New("boot file changed during export")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
