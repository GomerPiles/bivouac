package setup

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"golang.org/x/sys/windows"
)

const (
	linuxIndex    = "bivouac-linux.json"
	linuxReceipt  = "linux/manifest.json"
	linuxDisk     = "linux/disk.raw"
	maxLinuxDisk  = 256 << 30
	maxLinuxTools = 8 << 30
	maxLinuxZip   = 266 << 30
)

// The factory receipt includes the source path and the building controller's
// identity. Only the facts consumed by CheckPreparedInputs travel with the disk.
type portableReceipt struct {
	Owner     struct{ HelperSHA256 string } `json:"owner"`
	Bytes     int64                         `json:"bytes"`
	Clean     bool                          `json:"clean_shutdown"`
	Absent    bool                          `json:"native_absent"`
	Sanitized bool                          `json:"sanitized"`
}

func linuxFiles(c config.Crosvm) (linuxManifest, map[string]string, error) {
	m := linuxManifest{
		CloudRoot: c.CloudRoot,
		User:      c.User, Binary: "runtime/crosvm.exe", QemuImg: "qemu/qemu-img.exe",
		Disk: linuxDisk, Kernel: "linux/kernel", Initrd: "linux/initrd", Helper: "bivouac-linux-amd64",
		SHA256: make(map[string]string),
	}
	if strings.EqualFold(filepath.Dir(c.Binary), filepath.Dir(c.QemuImg)) {
		m.QemuImg = "runtime/qemu-img.exe"
	}
	files := map[string]string{m.Binary: c.Binary, m.gfxstream(): filepath.Join(filepath.Dir(c.Binary), gfxstreamDLL), m.QemuImg: c.QemuImg, m.Disk: c.Baseline, m.Kernel: c.Kernel, m.Initrd: c.Initrd, m.Helper: c.Helper}
	for folder, src := range map[string]string{path.Dir(m.Binary): filepath.Dir(c.Binary), path.Dir(m.QemuImg): filepath.Dir(c.QemuImg)} {
		entries, err := os.ReadDir(src)
		if err != nil {
			return m, nil, errors.New("cannot inspect Linux runtime directory")
		}
		for _, e := range entries {
			if !strings.EqualFold(filepath.Ext(e.Name()), ".dll") || strings.EqualFold(path.Join(folder, e.Name()), m.gfxstream()) {
				continue
			}
			if len(files) >= 511 || !linuxDLL(e.Name()) {
				return m, nil, errors.New("unportable DLL layout")
			}
			files[path.Join(folder, e.Name())] = filepath.Join(src, e.Name())
		}
	}
	return m, files, nil
}

func linuxDLL(name string) bool {
	return strings.EqualFold(path.Ext(name), ".dll") && filepath.IsLocal(name) &&
		!strings.ContainsAny(name, "/\\,:\r\n") && len(name) <= 255
}

// PackLinux writes only the six configured inputs, sibling DLLs and a
// sanitized receipt. Publish only after the complete archive has been flushed.
func PackLinux(ctx context.Context, c config.Crosvm, zipPath string) (string, error) {
	if _, err := os.Lstat(zipPath); !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("choose a new Linux ZIP destination")
	}
	m, files, err := linuxFiles(c)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(filepath.Dir(zipPath), ".linux-*.zip")
	if err != nil {
		return "", errors.New("cannot create temporary Linux ZIP")
	}
	defer func() { _ = os.Remove(f.Name()) }()
	digest := sha256.New()
	z := zip.NewWriter(io.MultiWriter(f, digest))
	z.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestSpeed) })
	err = packLinuxFiles(ctx, z, m, files, c)
	if err = errors.Join(err, z.Close(), f.Sync(), f.Close(), ctx.Err()); err != nil {
		return "", err
	}
	if os.Link(f.Name(), zipPath) != nil {
		return "", errors.New("cannot publish Linux ZIP without replacing an existing file")
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func packLinuxFiles(ctx context.Context, z *zip.Writer, m linuxManifest, files map[string]string, c config.Crosvm) error {
	var receipt portableReceipt
	r, err := os.Open(filepath.Join(filepath.Dir(c.Baseline), "manifest.json"))
	if err != nil {
		return errors.New("missing Linux factory receipt")
	}
	data, err := io.ReadAll(io.LimitReader(r, 65537))
	if err = errors.Join(err, r.Close()); err != nil || len(data) > 65536 || json.Unmarshal(data, &receipt) != nil ||
		!receipt.Clean || !receipt.Absent || !receipt.Sanitized || receipt.Bytes <= 0 || receipt.Bytes > maxLinuxDisk {
		return errors.New("invalid Linux factory receipt")
	}
	var names []string
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	key, err := os.Stat(c.SSHKey)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot check SSH key exclusion")
	}
	var tools int64
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		src := files[name]
		info, err := os.Lstat(src)
		if err != nil || !info.Mode().IsRegular() || reparse(info) || info.Size() < 1 || (key != nil && os.SameFile(info, key)) {
			return errors.New("expected regular Linux ZIP inputs distinct from the SSH key")
		}
		switch {
		case name == m.Disk:
			if info.Size() != receipt.Bytes {
				return errors.New("prepared Linux disk size differs from the factory receipt")
			}
		case info.Size() > maxLinuxTools-tools:
			return errors.New("combined Linux tools exceed the ZIP limit")
		default:
			tools += info.Size()
		}
		f, err := os.Open(src)
		if err != nil {
			return errors.New("cannot read a Linux ZIP input")
		}
		err = m.add(ctx, z, name, f, info.Size())
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	for name, pin := range map[string]string{m.Binary: c.BinarySHA256, m.gfxstream(): c.GfxstreamSHA256, m.Kernel: c.KernelSHA256, m.Initrd: c.InitrdSHA256, m.Helper: receipt.Owner.HelperSHA256} {
		if !strings.EqualFold(m.SHA256[name], pin) {
			return errors.New("staged Linux input differs from its configured or factory digest")
		}
	}
	data, err = json.Marshal(receipt)
	if err != nil {
		return err
	}
	if err := m.add(ctx, z, linuxReceipt, bytes.NewReader(data), int64(len(data))); err != nil {
		return err
	}
	data, err = json.Marshal(m)
	if err != nil || len(data) > portableLimit {
		return errors.New("oversized Linux ZIP index")
	}
	return m.add(ctx, z, linuxIndex, bytes.NewReader(data), int64(len(data)))
}

func (m linuxManifest) add(ctx context.Context, z *zip.Writer, name string, r io.Reader, size int64) error {
	w, err := z.Create(name)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), zipInput{ctx, io.LimitReader(r, size+1)})
	if err != nil || n != size {
		return errors.Join(ctx.Err(), errors.New("failed to package a complete Linux asset"))
	}
	m.SHA256[name] = hex.EncodeToString(h.Sum(nil))
	return nil
}

func linuxEntryLimit(name string) uint64 {
	switch name {
	case linuxIndex:
		return portableLimit
	case linuxReceipt:
		return 65536
	case linuxDisk:
		return maxLinuxDisk
	case "runtime/crosvm.exe", "runtime/qemu-img.exe", "qemu/qemu-img.exe", "linux/kernel", "linux/initrd", "bivouac-linux-amd64":
		return maxLinuxTools
	}
	dir, file := path.Split(name)
	if (dir == "runtime/" || dir == "qemu/") && linuxDLL(file) {
		return maxLinuxTools
	}
	return 0
}

func linuxZipPlan(z *zip.Reader) ([]byte, uint64, error) {
	invalid := errors.New("invalid Linux ZIP layout or size")
	if len(z.File) > 513 {
		return nil, 0, invalid
	}
	var tools, disk uint64
	var index *zip.File
	seen := make(map[string]bool)
	for _, f := range z.File {
		name := strings.ToLower(f.Name)
		if seen[name] || f.NonUTF8 || !f.Mode().IsRegular() || f.UncompressedSize64 == 0 ||
			f.UncompressedSize64 > linuxEntryLimit(f.Name) || (f.Method != zip.Deflate && f.Method != zip.Store) {
			return nil, 0, invalid
		}
		seen[name] = true
		if f.Name == linuxDisk {
			disk = f.UncompressedSize64
		} else {
			tools += f.UncompressedSize64
		}
		if f.Name == linuxIndex {
			index = f
		}
	}
	if tools > maxLinuxTools || disk == 0 || index == nil {
		return nil, 0, invalid
	}
	r, err := index.Open()
	if err != nil {
		return nil, 0, invalid
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, portableLimit+1))
	var m linuxManifest
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err != nil || len(b) > portableLimit || d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || len(m.SHA256)+1 != len(z.File) ||
		m.Binary != "runtime/crosvm.exe" || len(m.SHA256[m.gfxstream()]) != 64 || (m.QemuImg != "qemu/qemu-img.exe" && m.QemuImg != "runtime/qemu-img.exe") ||
		m.Disk != linuxDisk || m.Helper != "bivouac-linux-amd64" || m.Kernel != "linux/kernel" || m.Initrd != "linux/initrd" {
		return nil, 0, invalid
	}
	for _, f := range z.File {
		if f.Name != linuxIndex && len(m.SHA256[f.Name]) != 64 {
			return nil, 0, invalid
		}
	}
	return b, tools + disk, nil
}

func extractLinux(ctx context.Context, z *zip.Reader, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, entry := range z.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := filepath.FromSlash(entry.Name)
		if err := root.MkdirAll(filepath.Dir(name), 0700); err != nil {
			return err
		}
		r, err := entry.Open()
		if err != nil {
			return err
		}
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			_ = r.Close()
			return err
		}
		size := int64(entry.UncompressedSize64) // #nosec G115 -- Linux entry sizes are capped at 256 GiB.
		n, err := io.Copy(f, zipInput{ctx, io.LimitReader(r, size+1)})
		if err = errors.Join(err, f.Sync(), f.Close(), r.Close()); err != nil || n != size {
			return errors.Join(ctx.Err(), errors.New("incomplete Linux ZIP payload"))
		}
	}
	return nil
}

// Hold a read-only share through extraction so the checked archive cannot
// change between the digest pass and the individual entry reads.
func openLinuxZip(file string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), file), nil
}

func checkLinuxParent(parent string) error {
	if !filepath.IsAbs(parent) || len(filepath.VolumeName(parent)) != 2 || filepath.Clean(parent) != parent || strings.ContainsAny(parent, ",\r\n") {
		return errors.New("choose an absolute path on a local drive without commas or line breaks")
	}
	for p := parent; p != filepath.Dir(p); p = filepath.Dir(p) {
		if info, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) && (err != nil || !info.IsDir() || reparse(info)) {
			return errors.New("choose a plain local directory without junctions or links")
		}
	}
	return nil
}

func UnpackLinux(ctx context.Context, zipPath, pin, parent string) (config.Crosvm, error) {
	var zero config.Crosvm
	if len(pin) != 64 || strings.Trim(pin, "0123456789abcdefABCDEF") != "" {
		return zero, errors.New("expected trusted Linux ZIP SHA-256")
	}
	if err := checkLinuxParent(parent); err != nil {
		return zero, err
	}
	pin = strings.ToLower(pin)
	f, err := openLinuxZip(zipPath)
	if err != nil {
		return zero, errors.New("cannot open Linux ZIP")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || reparse(info) || info.Size() > maxLinuxZip {
		return zero, errors.New("expected regular Linux ZIP within size limit")
	}
	if err := verifyLinuxStream(ctx, io.Discard, f, info.Size(), pin); err != nil {
		return zero, err
	}
	z, err := zip.NewReader(f, info.Size())
	if err != nil {
		return zero, errors.New("invalid Linux ZIP")
	}
	index, size, err := linuxZipPlan(z)
	if err != nil {
		return zero, err
	}
	dst := filepath.Join(parent, pin)
	if info, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		if err != nil || !info.IsDir() || reparse(info) || !matchesLinuxIndex(dst, index) {
			return zero, errors.New("existing Linux ZIP destination has different contents")
		}
		// Reuse only against the digest-pinned archive's original manifest.
		return importLinux(ctx, index, dst)
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return zero, errors.New("cannot create Linux asset directory")
	}
	p, err := windows.UTF16PtrFromString(parent)
	var free uint64
	if err != nil || windows.GetDiskFreeSpaceEx(p, &free, nil, nil) != nil || free < size+(1<<30) {
		return zero, errors.New("cannot confirm enough free space for expanded Linux ZIP plus 1 GiB")
	}
	tmp, err := os.MkdirTemp(parent, ".linux-*")
	if err != nil {
		return zero, errors.New("cannot create Linux staging directory")
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if err := extractLinux(ctx, z, tmp); err != nil {
		return zero, errors.Join(ctx.Err(), errors.New("could not extract Linux assets"))
	}
	c, err := importLinux(ctx, index, tmp)
	if err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	from, e1 := windows.UTF16PtrFromString(tmp)
	to, e2 := windows.UTF16PtrFromString(dst)
	if e1 != nil || e2 != nil || windows.MoveFile(from, to) != nil {
		return zero, errors.New("cannot publish Linux assets without replacing an existing directory")
	}
	for _, file := range []*string{&c.Binary, &c.QemuImg, &c.Baseline, &c.Kernel, &c.Initrd, &c.Helper} {
		*file = dst + strings.TrimPrefix(*file, tmp)
	}
	return c, nil
}

func matchesLinuxIndex(dir string, want []byte) bool {
	f, err := openLinuxZip(filepath.Join(dir, linuxIndex))
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || reparse(info) {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, portableLimit+1))
	return err == nil && bytes.Equal(data, want)
}
