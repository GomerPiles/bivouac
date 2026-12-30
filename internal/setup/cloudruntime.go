package setup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
)

const (
	RuntimeFolder  = "bivouac-runtime"
	RuntimeNotices = "THIRD-PARTY-NOTICES.txt"
	gfxstreamDLL   = "gfxstream_backend.dll"
)

type zipInput struct {
	ctx context.Context
	r   io.Reader
}

func (r zipInput) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

// StageRuntime copies only the explicit distribution inputs into a fresh
// packaging workspace. The ordinary manager never reads a source home.
func StageRuntime(ctx context.Context, src, stage string) (string, error) {
	pin, _, err := copyRuntime(ctx, src, filepath.Join(stage, RuntimeFolder), true)
	return pin, err
}

// copyRuntime hashes the sorted slash paths and file digests. An empty
// destination checks an installed tree without writing to it.
func copyRuntime(ctx context.Context, src, dst string, packaging bool) (string, config.Crosvm, error) {
	var zero config.Crosvm
	if err := ctx.Err(); err != nil {
		return "", zero, err
	}
	info, err := os.Lstat(src)
	if err != nil || !info.IsDir() || reparse(info) {
		return "", zero, errors.New("expected a plain runtime directory")
	}
	expected := []string{"qemu", "runtime"}
	if packaging {
		expected = []string{RuntimeNotices, "qemu", "runtime"}
	}
	root, err := os.OpenRoot(src)
	if err != nil {
		return "", zero, err
	}
	defer func() { _ = root.Close() }()
	if current, err := root.Stat("."); err != nil || !os.SameFile(info, current) {
		return "", zero, errors.New("runtime directory changed")
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil || len(entries) != len(expected) {
		return "", zero, errors.New("unexpected runtime layout. Check the qemu and runtime directories and required packaging notices")
	}
	for i, entry := range entries {
		if entry.Name() != expected[i] {
			return "", zero, errors.New("unexpected runtime entry")
		}
	}
	base := src
	if dst != "" {
		if err := os.Mkdir(dst, 0700); err != nil {
			return "", zero, err
		}
		base = dst
	}
	if packaging {
		_, _, err := copyTool(ctx, root, RuntimeNotices, filepath.Join(filepath.Dir(dst), RuntimeNotices), 16<<20)
		if err != nil {
			return "", zero, errors.Join(ctx.Err(), errors.New("supply a regular THIRD-PARTY-NOTICES.txt for the Windows runtime"))
		}
	}
	pins := make(map[string]string)
	remaining := int64(8 << 30)
	var runtime config.Crosvm
	for _, dir := range []string{"qemu", "runtime"} {
		info, err := root.Lstat(dir)
		if err != nil || !info.IsDir() || reparse(info) {
			return "", zero, errors.New("missing or linked runtime subdirectory")
		}
		files, err := fs.ReadDir(root.FS(), dir)
		if err != nil || len(files) > 256 {
			return "", zero, errors.New("cannot inventory runtime tools")
		}
		if dst != "" {
			if err := os.Mkdir(filepath.Join(dst, dir), 0700); err != nil {
				return "", zero, err
			}
		}
		seen := map[string]bool{}
		for _, file := range files {
			name := file.Name()
			rel := dir + "/" + name
			key := strings.ToLower(name)
			if seen[key] || !filepath.IsLocal(name) || strings.ContainsAny(name, "/\\,:\r\n") ||
				(rel != "qemu/qemu-img.exe" && rel != "runtime/crosvm.exe" && !strings.EqualFold(filepath.Ext(name), ".dll")) {
				return "", zero, errors.New("unexpected Windows runtime file")
			}
			seen[key] = true
			var target string
			if dst != "" {
				target = filepath.Join(dst, dir, name)
			}
			pin, n, err := copyTool(ctx, root, filepath.FromSlash(rel), target, remaining)
			if err != nil {
				return "", zero, err
			}
			remaining -= n
			pins[rel] = pin
			switch rel {
			case "qemu/qemu-img.exe":
				runtime.QemuImg = filepath.Join(base, dir, name)
			case "runtime/crosvm.exe":
				runtime.Binary, runtime.BinarySHA256 = filepath.Join(base, dir, name), pin
			case "runtime/" + gfxstreamDLL:
				runtime.GfxstreamSHA256 = pin
			}
		}
	}
	if runtime.Binary == "" || runtime.GfxstreamSHA256 == "" || runtime.QemuImg == "" {
		return "", zero, errors.New("runtime requires runtime/crosvm.exe, runtime/gfxstream_backend.dll and qemu/qemu-img.exe")
	}
	return runtimeDigest(pins), runtime, ctx.Err()
}

func runtimeDigest(pins map[string]string) string {
	digest := sha256.New()
	for _, rel := range slices.Sorted(maps.Keys(pins)) {
		_, _ = fmt.Fprintf(digest, "%s\x00%s\n", rel, pins[rel])
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func copyTool(ctx context.Context, root *os.Root, name, dest string, limit int64) (string, int64, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || reparse(info) || info.Size() < 1 || info.Size() > limit {
		return "", 0, errors.New("expected a bounded regular runtime file")
	}
	f, err := root.Open(name)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	current, err := f.Stat()
	if err != nil || !current.Mode().IsRegular() || reparse(current) || !os.SameFile(info, current) || !singleRuntimeLink(f) {
		return "", 0, errors.New("runtime input changed or has multiple links")
	}
	h := sha256.New()
	var w io.Writer = h
	var out *os.File
	if dest != "" {
		out, err = os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return "", 0, err
		}
		w = io.MultiWriter(h, out)
	}
	n, err := io.Copy(w, zipInput{ctx, io.LimitReader(f, info.Size()+1)})
	if out != nil {
		err = errors.Join(err, out.Close())
	}
	if err != nil || n != info.Size() {
		return "", 0, errors.Join(ctx.Err(), errors.New("incomplete runtime copy"))
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
