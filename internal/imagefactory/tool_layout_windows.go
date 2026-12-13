package imagefactory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/winhost"
	"golang.org/x/sys/windows"
)

const (
	maxLayoutBytes     = 32 << 30
	maxLayoutEntries   = 32768
	maxLayoutLockBytes = 16 << 20
	// Free space required before (re)creating a layout; the VCTools subset is a
	// few GB, and the inventory bound above still caps what is accepted.
	layoutAdmitBytes = 16 << 30
)

type layoutFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func inventoryLayout(ctx context.Context, root string) ([]layoutFile, uint64, error) {
	var files []layoutFile
	var total uint64
	entries := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
		entries++
		if !ok || attrs.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || entries > maxLayoutEntries {
			return errors.New("layout entry type or count outside bounds")
		}
		if d.IsDir() {
			return nil
		}
		size := info.Size()
		if !info.Mode().IsRegular() || size < 0 || uint64(size) > maxLayoutBytes-total {
			return errors.New("layout file type or total size outside bounds")
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		n, hash, err := hashFile(ctx, path)
		if err != nil || n != size {
			return errors.New("layout file hash unavailable")
		}
		total += uint64(size)
		files = append(files, layoutFile{filepath.ToSlash(relative), n, hash})
		return nil
	})
	if err != nil || len(files) == 0 {
		return nil, 0, errors.New("cannot inventory bounded VS layout")
	}
	return files, total, nil
}

func readToolLock(path string, limit int64) ([]byte, error) {
	if err := winhost.CheckProtected(path); err != nil {
		return nil, err
	}
	f, err := openReadOnlyPinned(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("tool cache metadata exceeds bound or is unreadable")
	}
	return b, nil
}

func layoutLock(files []layoutFile) ([]byte, error) {
	b, err := json.Marshal(files)
	if err != nil || len(b) > maxLayoutLockBytes {
		return nil, errors.New("VS layout lock exceeds bound")
	}
	return b, nil
}

func verifyLayout(ctx context.Context, root string, lock []byte) ([]layoutFile, uint64, error) {
	files, total, err := inventoryLayout(ctx, root)
	if err != nil {
		return nil, 0, err
	}
	actual, err := layoutLock(files)
	if err != nil || !bytes.Equal(lock, actual) {
		return nil, 0, errors.New("VS layout inventory differs from lock")
	}
	return files, total, nil
}

func layoutArgs(path string) []string {
	args := append([]string{"--layout", path, "--lang", "en-US"}, vsComponentArgs()...)
	return append(args, "--quiet", "--wait")
}

func ensureLayout(ctx context.Context, cache, bootstrapper string, t tool, r *record) (string, ToolRecord, []layoutFile, error) {
	// The destination is derived from the key. Hash the argument vector with
	// its destination slot before resolving that slot to the owned directory.
	args, _ := json.Marshal(layoutArgs("{layout}"))
	key := hashBytes(append([]byte(t.PayloadSHA256), args...))
	slot := filepath.Join(cache, key[:16])
	layout := filepath.Join(slot, "VS")
	// Microsoft requires layout paths under 80 characters.
	if len(layout) >= 80 {
		return "", ToolRecord{}, nil, errors.New("VS layout requires an image root with a shorter path")
	}
	if err := ensureToolDirectory(slot); err != nil {
		return "", ToolRecord{}, nil, err
	}
	job := hostWorkerName(slot)
	jobPath, err := windows.UTF16PtrFromString(job)
	if err != nil {
		return "", ToolRecord{}, nil, err
	}
	// A terminated factory can leave the named worker job winding down.
	const jobObjectQuery = 4
	openJob := windows.NewLazySystemDLL("kernel32.dll").NewProc("OpenJobObjectW")
	h, _, jobErr := openJob.Call(jobObjectQuery, 0, uintptr(unsafe.Pointer(jobPath))) // #nosec G103 -- synchronous Windows UTF-16 input.
	if h != 0 {
		_ = windows.CloseHandle(windows.Handle(h))
	}
	if h != 0 || !errors.Is(jobErr, windows.ERROR_FILE_NOT_FOUND) {
		return "", ToolRecord{}, nil, errors.New("VS layout worker absence unconfirmed")
	}
	marker := filepath.Join(slot, "owner.json")
	if _, err := os.Lstat(marker); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(layout); !errors.Is(err, os.ErrNotExist) {
			return "", ToolRecord{}, nil, errors.New("unrecorded VS layout")
		}
		if err := writeJSON(marker, key); err != nil {
			return "", ToolRecord{}, nil, err
		}
	}
	owner, err := readToolLock(marker, 256)
	var recorded string
	if err != nil || json.Unmarshal(owner, &recorded) != nil || recorded != key {
		return "", ToolRecord{}, nil, errors.New("VS layout ownership unproven")
	}
	lockPath := filepath.Join(slot, "inventory.json")
	result := t.ToolRecord
	if lock, err := readToolLock(lockPath, maxLayoutLockBytes); err == nil && winhost.CheckProtected(layout) == nil {
		if files, total, err := verifyLayout(ctx, layout, lock); err == nil && completeLayout(files, t) {
			result.LayoutSHA256, result.LayoutBytes, result.LayoutFiles = hashBytes(lock), total, len(files)
			return layout, result, files, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return "", ToolRecord{}, nil, err
	}
	if _, err := os.Lstat(layout); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return "", ToolRecord{}, nil, err
		}
		if err := winhost.CheckProtected(layout); err != nil {
			return "", ToolRecord{}, nil, err
		}
		if err := os.RemoveAll(layout); err != nil {
			return "", ToolRecord{}, nil, err
		}
	}
	if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", ToolRecord{}, nil, err
	}
	space, err := admitRequiredSpace(cache, "vs_layout", 0, 0, layoutAdmitBytes)
	r.SpaceChecks = append(r.SpaceChecks, space)
	if err != nil {
		return "", ToolRecord{}, nil, err
	}
	if err := newProtectedDirectory(layout); err != nil {
		return "", ToolRecord{}, nil, err
	}
	layoutCtx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	code, err := runHostProcess(layoutCtx, append([]string{bootstrapper}, layoutArgs(layout)...), os.Environ(), nil, io.Discard, job)
	if err != nil {
		return "", ToolRecord{}, nil, fmt.Errorf("VS layout acquisition failed (exit=%d): %w", code, errors.Join(err, layoutCtx.Err()))
	}
	if code != 0 {
		return "", ToolRecord{}, nil, fmt.Errorf("VS layout acquisition failed (exit=%d)", code)
	}
	// The bootstrapper runs from the cache, not from inside the layout it
	// writes; the guest installs from the layout's copy, so add it if absent.
	localBootstrapper := filepath.Join(layout, t.File)
	if _, err := os.Lstat(localBootstrapper); errors.Is(err, os.ErrNotExist) {
		if _, _, err := copyPinned(ctx, bootstrapper, localBootstrapper, t.PayloadSHA256, t.MaxBytes); err != nil {
			return "", ToolRecord{}, nil, err
		}
	}
	files, total, err := inventoryLayout(ctx, layout)
	if err != nil || !completeLayout(files, t) {
		return "", ToolRecord{}, nil, errors.New("VS layout does not contain the pinned bootstrapper, channel, catalog and certificates")
	}
	lock, err := layoutLock(files)
	if err != nil {
		return "", ToolRecord{}, nil, err
	}
	if err := writeToolLock(lockPath, lock); err != nil {
		return "", ToolRecord{}, nil, err
	}
	result.LayoutSHA256, result.LayoutBytes, result.LayoutFiles = hashBytes(lock), total, len(files)
	return layout, result, files, nil
}

func writeToolLock(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Sync(), f.Close(), protect(filepath.Dir(path), path, false))
}

func completeLayout(files []layoutFile, t tool) bool {
	needed := map[string]bool{
		"catalog.json": false, "channelmanifest.json": false,
		"certificates/manifestrootcertificate.cer":            false,
		"certificates/manifestcountersignrootcertificate.cer": false,
		"certificates/vs_installer_opc.rootcertificate.cer":   false,
		strings.ToLower(t.File):                               false,
	}
	for _, f := range files {
		path := strings.ToLower(f.Path)
		if _, ok := needed[path]; ok {
			needed[path] = f.Size > 0 && (path != strings.ToLower(t.File) || f.SHA256 == t.PayloadSHA256)
		}
	}
	for _, present := range needed {
		if !present {
			return false
		}
	}
	return true
}
