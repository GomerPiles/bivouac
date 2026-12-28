package setup

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// CloudImage identifies pinned QCOW2 inputs before staging and the expanded
// raw disk afterwards. The two disk hashes are necessarily different.
type CloudImage struct {
	Disk, Kernel, Initrd                   string
	DiskSHA256, KernelSHA256, InitrdSHA256 string
}

// Both SHA256SUMS and unpacked/SHA256SUMS must come from this dated release.
func UbuntuImage() CloudImage {
	const base = "https://cloud-images.ubuntu.com/releases/noble/release-20261213/"
	const name = "ubuntu-24.04-server-cloudimg-amd64"
	return CloudImage{
		Disk:         base + name + ".img",
		DiskSHA256:   "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2",
		Kernel:       base + "unpacked/" + name + "-vmlinuz-generic",
		KernelSHA256: "83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd",
		Initrd:       base + "unpacked/" + name + "-initrd-generic",
		InitrdSHA256: "96de9cf0abbc861b4e1ef1655f9bc76cf026a89a471a6ccac37485242921150d",
	}
}

const cloudDiskSize = 24 << 30

// StageCloudImage uses a trusted local qemu-img installation. Never modify the
// source disk or use a cache hit without rechecking its contents.
func StageCloudImage(ctx context.Context, parent, qemuImg string, src CloudImage) (CloudImage, error) {
	return stageCloud(ctx, parent, qemuImg, src, cloudDiskSize, convertCloud)
}

type cloudConverter func(context.Context, string, string, string) error

func stageCloud(ctx context.Context, parent, qemuImg string, src CloudImage, rawSize int64, convert cloudConverter) (CloudImage, error) {
	var zero CloudImage
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if checkLinuxParent(parent) != nil || !cloudPath(qemuImg) || !regularFile(qemuImg) || !strings.EqualFold(filepath.Ext(qemuImg), ".exe") {
		return zero, errors.New("expected a local staging directory and trusted qemu-img executable")
	}
	for _, pin := range []string{src.DiskSHA256, src.KernelSHA256, src.InitrdSHA256} {
		if len(pin) != 64 || strings.Trim(pin, "0123456789abcdefABCDEF") != "" {
			return zero, errors.New("pin disk, kernel and initrd with SHA-256")
		}
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return zero, errors.New("cannot create cloud image directory")
	}
	for _, asset := range []struct {
		file, pin *string
		limit     int64
	}{
		{&src.Kernel, &src.KernelSHA256, 512 << 20},
		{&src.Initrd, &src.InitrdSHA256, 512 << 20},
		{&src.Disk, &src.DiskSHA256, cloudDiskSize},
	} {
		*asset.pin = strings.ToLower(*asset.pin)
		file, err := cloudAsset(ctx, parent, *asset.file, *asset.pin, asset.limit)
		if err != nil {
			return zero, err
		}
		*asset.file = file
	}
	// Keep a read-only share from digest verification through both qemu calls.
	disk, err := openLinuxZip(src.Disk)
	if err != nil {
		return zero, errors.New("cannot open cached cloud disk")
	}
	defer func() { _ = disk.Close() }()
	if err := verifyCloud(ctx, disk, src.DiskSHA256, cloudDiskSize); err != nil {
		return zero, err
	}
	size, err := cloudGeometry(disk, rawSize)
	if err != nil {
		return zero, err
	}
	path, err := windows.UTF16PtrFromString(parent)
	var free uint64
	if err != nil || windows.GetDiskFreeSpaceEx(path, &free, nil, nil) != nil || free < size+(1<<30) {
		return zero, errors.New("cannot confirm room for cloud disk conversion and 1 GiB reserve")
	}
	dst, err := os.CreateTemp(parent, ".cloud-*.raw")
	if err != nil {
		return zero, errors.New("cannot stage raw cloud disk")
	}
	tmp := dst.Name()
	defer func() { _ = os.Remove(tmp) }()
	var returned uint32
	err = windows.DeviceIoControl(windows.Handle(dst.Fd()), windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &returned, nil)
	if err == nil {
		err = dst.Truncate(int64(size)) // #nosec G115 -- Bounded to 24 GiB by cloudGeometry.
	}
	if errors.Join(err, dst.Close()) != nil {
		return zero, errors.New("cloud image staging requires sparse file support")
	}
	if err := convert(ctx, qemuImg, src.Disk, tmp); err != nil {
		return zero, err
	}
	if err := os.Truncate(tmp, rawSize); err != nil {
		return zero, errors.New("cannot expand raw cloud disk")
	}
	raw, err := openLinuxZip(tmp)
	if err != nil {
		return zero, errors.New("cannot open converted cloud disk")
	}
	h := sha256.New()
	n, err := io.Copy(h, zipInput{ctx, raw})
	if err = errors.Join(err, raw.Close(), ctx.Err()); err != nil || n != rawSize {
		return zero, errors.Join(ctx.Err(), errors.New("cannot verify raw cloud disk size and digest"))
	}
	src.DiskSHA256 = hex.EncodeToString(h.Sum(nil))
	src.Disk = filepath.Join(parent, src.DiskSHA256+".raw")
	if err := os.Link(tmp, src.Disk); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return zero, errors.New("cannot publish raw cloud disk")
		}
		if err := verifyCloudFile(ctx, src.Disk, src.DiskSHA256, rawSize); err != nil {
			return zero, err
		}
	}
	return src, nil
}

func cloudPath(p string) bool {
	return filepath.IsAbs(p) && len(filepath.VolumeName(p)) == 2 && p == filepath.Clean(p) && !strings.ContainsAny(p[2:], ":,\r\n")
}

func verifyCloud(ctx context.Context, f *os.File, pin string, limit int64) error {
	info, err := f.Stat()
	if err != nil || reparse(info) || !info.Mode().IsRegular() || info.Size() > limit ||
		verifyLinuxStream(ctx, io.Discard, f, info.Size(), pin) != nil {
		return errors.Join(ctx.Err(), errors.New("cloud image file or SHA-256 mismatch"))
	}
	return nil
}

func verifyCloudFile(ctx context.Context, file, pin string, limit int64) error {
	f, err := openLinuxZip(file)
	if err != nil {
		return errors.New("cannot open cached cloud image file")
	}
	defer func() { _ = f.Close() }()
	return verifyCloud(ctx, f, pin, limit)
}

func cloudAsset(ctx context.Context, parent, source, pin string, limit int64) (string, error) {
	dest := filepath.Join(parent, pin+".img")
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		if err := verifyCloudFile(ctx, dest, pin, limit); err != nil {
			return "", err
		}
		return dest, nil
	}
	r, n, err := cloudSource(ctx, source)
	if err != nil {
		return "", err
	}
	defer func() { _ = r.Close() }()
	if n > limit || n == 0 {
		return "", errors.New("invalid cloud image input size")
	}
	tmp, err := os.CreateTemp(parent, ".cloud-*")
	if err != nil {
		return "", errors.New("cannot stage cloud image file")
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = verifyLinuxStream(ctx, tmp, io.LimitReader(r, limit+1), n, pin)
	if err == nil {
		err = tmp.Sync()
	}
	if errors.Join(err, tmp.Close(), ctx.Err()) != nil {
		return "", errors.Join(ctx.Err(), errors.New("cloud image input failed download or checksum verification"))
	}
	if err := os.Link(tmp.Name(), dest); err != nil {
		return "", errors.New("cannot publish verified cloud image file")
	}
	return dest, nil
}

func cloudSource(ctx context.Context, source string) (io.ReadCloser, int64, error) {
	if cloudPath(source) {
		f, err := openLinuxZip(source)
		if err != nil {
			return nil, 0, errors.New("cannot open local cloud image input")
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || reparse(info) {
			_ = f.Close()
			return nil, 0, errors.New("expected regular cloud image input")
		}
		return f, info.Size(), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil || !linuxHTTPS(req.URL) || strings.ContainsAny(source, "?#") {
		return nil, 0, errors.New("expected an absolute local file or HTTPS cloud image URL without credentials or query")
	}
	client := http.Client{Timeout: time.Hour, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) > 5 || !linuxHTTPS(next.URL) {
			return http.ErrUseLastResponse
		}
		next.Header.Del("Referer")
		return nil
	}}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, errors.Join(ctx.Err(), errors.New("cloud image download failed"))
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, 0, errors.New("cloud image download requires HTTP 200")
	}
	return resp.Body, resp.ContentLength, nil
}

// Reject backing and external data files before qemu-img can follow them.
func cloudGeometry(f *os.File, limit int64) (uint64, error) {
	var h [80]byte
	be := binary.BigEndian
	_, err := f.ReadAt(h[:], 0)
	version, size := be.Uint32(h[4:]), be.Uint64(h[24:])
	if err != nil || string(h[:4]) != "QFI\xfb" || (version != 2 && version != 3) ||
		be.Uint64(h[8:]) != 0 || be.Uint32(h[16:]) != 0 || be.Uint32(h[32:]) != 0 ||
		(version == 3 && be.Uint64(h[72:])&7 != 0) || size == 0 || size%512 != 0 ||
		limit < 1 || size > uint64(limit) {
		return 0, errors.New("expected a standalone clean QCOW2 cloud disk up to 24 GiB")
	}
	return size, nil
}

func convertCloud(ctx context.Context, tool, src, dst string) error {
	for _, args := range [][]string{
		{"convert", "-n", "-f", "qcow2", "-O", "raw", "-S", "4k", src, dst},
		{"compare", "-f", "qcow2", "-F", "raw", src, dst},
	} {
		if exec.CommandContext(ctx, tool, args...).Run() != nil {
			return errors.Join(ctx.Err(), errors.New("qemu-img could not convert or verify the cloud disk"))
		}
	}
	return nil
}
