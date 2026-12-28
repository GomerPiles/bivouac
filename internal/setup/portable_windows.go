package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/GomerPiles/bivouac/internal/config"
)

const portableLimit = 256 << 10

type linuxManifest struct {
	CloudRoot bool              `json:"cloud_root,omitempty"`
	User      string            `json:"user"`
	Binary    string            `json:"binary"`
	QemuImg   string            `json:"qemu_img"`
	Disk      string            `json:"disk"`
	Kernel    string            `json:"kernel"`
	Initrd    string            `json:"initrd"`
	Helper    string            `json:"helper"`
	SHA256    map[string]string `json:"sha256"`
}

func (m linuxManifest) gfxstream() string {
	return path.Join(path.Dir(m.Binary), gfxstreamDLL)
}

func ExportLinux(c config.Crosvm, dir string) ([]byte, error) {
	if rel, err := filepath.Rel(dir, c.SSHKey); err == nil && filepath.IsLocal(rel) {
		return nil, errors.New("keep the guest SSH key outside the portable Linux directory")
	}
	m := linuxManifest{User: c.User, CloudRoot: c.CloudRoot}
	for field, file := range map[*string]string{
		&m.Binary: c.Binary, &m.QemuImg: c.QemuImg, &m.Disk: c.Baseline,
		&m.Kernel: c.Kernel, &m.Initrd: c.Initrd, &m.Helper: c.Helper,
	} {
		rel, err := filepath.Rel(dir, file)
		if err != nil || !filepath.IsLocal(rel) || file != filepath.Clean(file) {
			return nil, errors.New("stage all Linux assets under the portable directory")
		}
		*field = filepath.ToSlash(rel)
	}
	hashes, err := m.hashes(context.Background(), dir)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(hashes[m.Binary], c.BinarySHA256) || !strings.EqualFold(hashes[m.gfxstream()], c.GfxstreamSHA256) ||
		!strings.EqualFold(hashes[m.Kernel], c.KernelSHA256) || !strings.EqualFold(hashes[m.Initrd], c.InitrdSHA256) {
		return nil, errors.New("staged Linux files differ from the configured pins")
	}
	m.SHA256 = hashes
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil || len(data) > portableLimit {
		return nil, errors.New("cannot encode a bounded Linux manifest")
	}
	return data, nil
}

// ImportLinux checks local files against a trusted manifest. The manifest
// must come from the operator, since its digests cannot authenticate itself.
func ImportLinux(data []byte, dir string) (config.Crosvm, error) {
	return importLinux(context.Background(), data, dir)
}

func importLinux(ctx context.Context, data []byte, dir string) (config.Crosvm, error) {
	var m linuxManifest
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) > portableLimit || d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || len(m.SHA256) == 0 {
		return config.Crosvm{}, errors.New("invalid portable Linux manifest")
	}
	hashes, err := m.hashes(ctx, dir)
	if err != nil {
		return config.Crosvm{}, err
	}
	if !maps.Equal(m.SHA256, hashes) {
		return config.Crosvm{}, errors.New("prepared Linux files differ from the trusted manifest")
	}
	local := func(file string) string { return filepath.Join(dir, filepath.FromSlash(file)) }
	return config.Crosvm{
		CloudRoot: m.CloudRoot, User: m.User, Binary: local(m.Binary), BinarySHA256: hashes[m.Binary], GfxstreamSHA256: hashes[m.gfxstream()],
		QemuImg: local(m.QemuImg), Baseline: local(m.Disk), BaselineName: "prepared",
		Kernel: local(m.Kernel), KernelSHA256: hashes[m.Kernel],
		Initrd: local(m.Initrd), InitrdSHA256: hashes[m.Initrd], Helper: local(m.Helper),
	}, nil
}

func (m linuxManifest) hashes(ctx context.Context, dir string) (map[string]string, error) {
	if ok, _ := regexp.MatchString(`^[a-z0-9][a-z0-9-]{0,30}$`, m.User); !ok || path.Base(m.Disk) != "disk.raw" {
		return nil, errors.New("expected a Linux guest account and prepared disk.raw")
	}
	if !filepath.IsAbs(dir) || len(filepath.VolumeName(dir)) != 2 || filepath.Dir(dir) == dir || dir != filepath.Clean(dir) || strings.ContainsAny(dir, ",\r\n") {
		return nil, errors.New("choose a dedicated local Linux directory")
	}
	for p := dir; p != filepath.Dir(p); p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || reparse(info) {
			return nil, errors.New("prepared Linux directory must exist without reparse points")
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("cannot open Linux directory")
	}
	defer func() { _ = root.Close() }()
	files := []string{m.Binary, m.gfxstream(), m.QemuImg, m.Kernel, m.Initrd, m.Helper, path.Join(path.Dir(m.Disk), "manifest.json"), m.Disk}
	for _, file := range files {
		if !portablePath(root, file) {
			return nil, errors.New("expected local Linux files without reparse points")
		}
	}
	// Loader sidecars can change how the pinned binaries execute.
	folders := []string{path.Dir(m.Binary)}
	if dir := path.Dir(m.QemuImg); !strings.EqualFold(dir, folders[0]) {
		folders = append(folders, dir)
	}
	for _, folder := range folders {
		entries, err := fs.ReadDir(root.FS(), folder)
		if err != nil {
			return nil, errors.New("cannot inspect Linux runtime directory")
		}
		for _, entry := range entries {
			file := path.Join(folder, entry.Name())
			if strings.EqualFold(file, m.Binary) || strings.EqualFold(file, m.QemuImg) || strings.EqualFold(file, m.gfxstream()) {
				continue
			}
			if len(files) >= 512 || !linuxDLL(entry.Name()) || !portablePath(root, file) {
				return nil, errors.New("runtime directories must contain only the selected executables and their DLLs")
			}
			files = append(files, file)
		}
	}
	hashes := make(map[string]string)
	seen := make(map[string]bool)
	remaining := int64(maxLinuxTools)
	for _, file := range files {
		key := strings.ToLower(file)
		if seen[key] {
			return nil, errors.New("duplicate Linux asset")
		}
		seen[key] = true
		limit := remaining
		if file == m.Disk {
			limit = maxLinuxDisk
		}
		pin, n, err := copyTool(ctx, root, filepath.FromSlash(file), "", limit)
		if err != nil {
			return nil, errors.Join(ctx.Err(), errors.New("cannot hash Linux asset"))
		}
		if file != m.Disk {
			remaining -= n
		}
		hashes[file] = pin
	}
	return hashes, nil
}

func reparse(info fs.FileInfo) bool {
	a, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || a.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func portablePath(root *os.Root, file string) bool {
	if !fs.ValidPath(file) || strings.ContainsAny(file, ":\\,\r\n") {
		return false
	}
	local, err := filepath.Localize(file)
	if err != nil {
		return false
	}
	for p := local; p != "."; p = filepath.Dir(p) {
		info, err := root.Lstat(p)
		if err != nil || reparse(info) || strings.TrimRight(p, " .") != p || (p == local && !info.Mode().IsRegular()) {
			return false
		}
	}
	return local != "."
}
