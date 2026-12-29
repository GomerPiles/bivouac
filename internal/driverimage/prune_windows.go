//go:build windows

package driverimage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// DefaultKeep retains the two newest published generations per base image so a
// driver rollback stays fast while bounding disk growth.
const DefaultKeep = 2

// GenerationInfo describes one published GPU image generation.
type GenerationInfo struct {
	Key       string    `json:"key"`
	Base      string    `json:"base"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at,omitzero"`
}

// FailedWorkspaceInfo describes one retained failed preparation workspace.
type FailedWorkspaceInfo struct {
	Name           string    `json:"name"`
	ModTime        time.Time `json:"mod_time,omitzero"`
	HasFailureJSON bool      `json:"has_failure_json"`
}

// Status summarizes published generations, retained failed workspaces, and any
// unrecognized entries in the cache root (which are never deleted automatically).
type Status struct {
	Root      string                `json:"root"`
	Published []GenerationInfo      `json:"published"`
	Failed    []FailedWorkspaceInfo `json:"failed"`
	Unknown   []string              `json:"unknown,omitempty"`
}

// PruneResult reports the outcome of pruning unused cache directories.
type PruneResult struct {
	Removed          []string `json:"removed,omitempty"`
	Kept             int      `json:"kept"`
	SkippedInUse     int      `json:"skipped_in_use"`
	FailedWorkspaces int      `json:"failed_workspaces"`
}

type workspaceMarker struct {
	Workspace string   `json:"workspace"`
	Key       string   `json:"key"`
	Payload   []string `json:"payload,omitempty"`
}

func (c *Cache) recordRecent(source, key string) {
	if c.recent == nil {
		c.recent = map[string]string{}
	}
	c.recent[strings.ToLower(source)] = key
}

func payloadNames(packages []Package) []string {
	var names []string
	for _, pkg := range packages {
		for _, file := range pkg.Files {
			names = append(names, filepath.Join(pkg.Name, file.Path))
		}
	}
	return names
}

// Only remove staged paths recorded before preparation. A failed copy may
// have left any subset of the inventory, including empty directories.
func removePayload(dir string, names []string) error {
	root := filepath.Join(dir, "payload")
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	allowed := map[string]bool{root: true}
	for _, name := range names {
		if !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
			return errors.New("invalid GPU payload path")
		}
		path := filepath.Join(root, name)
		allowed[path] = false
		for parent := filepath.Dir(name); parent != "."; parent = filepath.Dir(parent) {
			allowed[filepath.Join(root, parent)] = true
		}
	}
	var paths []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		isDir, ok := allowed[path]
		if !ok || isDir != entry.IsDir() || (!isDir && !entry.Type().IsRegular()) {
			return errors.New("unexpected GPU payload entry")
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(paths) - 1; i >= 0; i-- {
		if err := os.Remove(paths[i]); err != nil {
			return err
		}
	}
	return nil
}

func checkContents(dir string, failed bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		switch e.Name() {
		case "owner.json", "receipt.json", "prepare.ps1", "disk.vhdx":
			if e.Type().IsRegular() {
				continue
			}
		case "failure.json":
			if failed && e.Type().IsRegular() {
				continue
			}
		case "payload":
			if e.IsDir() {
				continue
			}
		case "mount":
			if failed && e.IsDir() {
				children, err := os.ReadDir(filepath.Join(dir, "mount"))
				if err == nil && len(children) == 0 {
					continue
				}
			}
		}
		return errors.New("unexpected GPU workspace entry")
	}
	return nil
}

// Hold the exclusive VHDX handle through deletion. Closing it after a probe
// lets another opener strand a disk without its ownership record.
func removeDiskAndPayload(dir string, size int64, payload []string) (err error) {
	path := filepath.Join(dir, "disk.vhdx")
	p, err := windows.UTF16PtrFromString(`\\?\` + path)
	if err != nil {
		return err
	}
	disk, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err == nil {
		defer func() { err = errors.Join(err, windows.CloseHandle(disk)) }()
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(disk, &info); err != nil {
			return err
		}
		actual := int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow)
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (size > 0 && actual != size) {
			return errors.New("GPU disk identity differs")
		}
	} else if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return err
	}
	if err := removePayload(dir, payload); err != nil {
		return err
	}
	if disk != windows.InvalidHandle {
		dispose := byte(1)
		if err := windows.SetFileInformationByHandle(disk, windows.FileDispositionInfo, &dispose, 1); err != nil {
			return err
		}
	}
	return nil
}

// Remove the ownership record last so interrupted cleanup can resume.
// Only failed preparations lack a disk size.
func removeGeneration(dir string, size int64, payload []string) error {
	failed := size == 0
	if err := checkContents(dir, failed); err != nil {
		return err
	}
	if err := removeDiskAndPayload(dir, size, payload); err != nil {
		return err
	}
	first, last := "owner.json", "receipt.json"
	if failed {
		first, last = last, first
	}
	for _, file := range []string{"mount", "failure.json", "prepare.ps1", first, last} {
		if err := os.Remove(filepath.Join(dir, file)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.Remove(dir)
}

func isPublishedKey(name string) bool {
	return len(name) == sha256.Size*2 && strings.Trim(name, "0123456789abcdef") == ""
}

// isFailedWorkspaceName matches the exact 16-byte random hex suffix generated by Ensure.
func isFailedWorkspaceName(name string) bool {
	suffix, ok := strings.CutPrefix(name, "bivouac-gpu-")
	return ok && len(suffix) == 32 && strings.Trim(suffix, "0123456789abcdef") == ""
}

func readRegularBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > limit {
		return nil, errors.New("expected bounded regular metadata file")
	}
	return readBounded(path, limit)
}

func normalizeInUse(root string, inUse map[string]bool) map[string]bool {
	out := make(map[string]bool, len(inUse))
	cleanRoot := strings.ToLower(filepath.Clean(root))
	for item := range inUse {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(filepath.Clean(trimmed))
		if isPublishedKey(lower) {
			out[lower] = true
			continue
		}
		if strings.HasPrefix(lower, cleanRoot+string(filepath.Separator)) {
			rel := strings.TrimPrefix(lower, cleanRoot+string(filepath.Separator))
			first, _, _ := strings.Cut(rel, string(filepath.Separator))
			if first != "" {
				out[first] = true
			}
		}
	}
	return out
}

// Status inspects published generations and retained failed workspaces.
func (c *Cache) Status() (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return Status{}, errors.New("GPU cache is closed")
	}
	entries, err := os.ReadDir(c.root)
	if err != nil {
		return Status{}, err
	}
	st := Status{Root: c.root}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() {
			if !strings.EqualFold(name, "daemon.lock") {
				st.Unknown = append(st.Unknown, name)
			}
			continue
		}
		dir := filepath.Join(c.root, name)
		if isPublishedKey(name) {
			r, ok := c.readOwnedPublished(dir, name)
			if !ok {
				st.Unknown = append(st.Unknown, name)
				continue
			}
			ts := r.CreatedAt
			if ts.IsZero() {
				if info, err := e.Info(); err == nil {
					ts = info.ModTime().UTC()
				}
			}
			st.Published = append(st.Published, GenerationInfo{
				Key:       name,
				Base:      r.Base,
				Size:      r.Size,
				CreatedAt: ts,
			})
			continue
		}
		if strings.HasPrefix(name, "bivouac-gpu-") {
			var mt time.Time
			if info, err := e.Info(); err == nil {
				mt = info.ModTime().UTC()
			}
			_, failErr := os.Lstat(filepath.Join(dir, "failure.json"))
			st.Failed = append(st.Failed, FailedWorkspaceInfo{
				Name:           name,
				ModTime:        mt,
				HasFailureJSON: failErr == nil,
			})
			continue
		}
		st.Unknown = append(st.Unknown, name)
	}
	sort.Slice(st.Published, func(i, j int) bool {
		if !st.Published[i].CreatedAt.Equal(st.Published[j].CreatedAt) {
			return st.Published[i].CreatedAt.After(st.Published[j].CreatedAt)
		}
		return st.Published[i].Key < st.Published[j].Key
	})
	sort.Slice(st.Failed, func(i, j int) bool { return st.Failed[i].Name < st.Failed[j].Name })
	sort.Strings(st.Unknown)
	return st, nil
}

// Prune removes unused published generations beyond the newest keep per base.
// Generations referenced by inUse, the latest generation ensured per base, any
// generation whose ownership/receipt cannot be verified, and any generation
// whose disk.vhdx cannot be opened exclusively are preserved.
// Failed bivouac-gpu-* workspaces are never touched by Prune.
func (c *Cache) Prune(inUse map[string]bool, keep int) (PruneResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return PruneResult{}, errors.New("GPU cache is closed")
	}
	if keep < 1 {
		keep = 1
	}
	entries, err := os.ReadDir(c.root)
	if err != nil {
		return PruneResult{}, err
	}
	protected := normalizeInUse(c.root, inUse)
	for _, key := range c.recent {
		if key != "" {
			protected[strings.ToLower(key)] = true
		}
	}

	type gen struct {
		key       string
		payload   []string
		dir       string
		size      int64
		createdAt time.Time
	}
	byBase := map[string][]gen{}
	var res PruneResult
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "bivouac-gpu-") {
			res.FailedWorkspaces++
			continue
		}
		if !isPublishedKey(name) {
			continue
		}
		dir := filepath.Join(c.root, name)
		r, ok := c.readOwnedPublished(dir, name)
		if !ok {
			continue
		}
		ts := r.CreatedAt
		if ts.IsZero() {
			if info, err := e.Info(); err == nil {
				ts = info.ModTime().UTC()
			}
		}
		bk := strings.ToLower(r.Base)
		g := gen{key: name, dir: dir, size: r.Size, createdAt: ts}
		if _, err := os.Lstat(filepath.Join(dir, "payload")); err == nil {
			g.payload = payloadNames(r.Packages)
		}
		byBase[bk] = append(byBase[bk], g)
	}

	var errs []error
	for _, gens := range byBase {
		sort.Slice(gens, func(i, j int) bool {
			if !gens[i].createdAt.Equal(gens[j].createdAt) {
				return gens[i].createdAt.After(gens[j].createdAt)
			}
			return gens[i].key > gens[j].key
		})
		for i, g := range gens {
			if i < keep {
				res.Kept++
				continue
			}
			if protected[g.key] {
				res.Kept++
				res.SkippedInUse++
				continue
			}
			if err := removeGeneration(g.dir, g.size, g.payload); err != nil {
				res.Kept++
				if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
					res.SkippedInUse++
					continue
				}
				errs = append(errs, err)
				continue
			}
			res.Removed = append(res.Removed, g.key)
		}
	}
	sort.Strings(res.Removed)
	return res, errors.Join(errs...)
}

// PruneFailed explicitly removes retained bivouac-gpu-<32-hex> workspaces that
// pass protected-directory and owner.json ownership checks and whose disk.vhdx
// (if present) is a regular file not open or attached. Ambiguous directories
// are preserved untouched.
func (c *Cache) PruneFailed(inUse map[string]bool) (PruneResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return PruneResult{}, errors.New("GPU cache is closed")
	}
	entries, err := os.ReadDir(c.root)
	if err != nil {
		return PruneResult{}, err
	}
	protected := normalizeInUse(c.root, inUse)
	var res PruneResult
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !strings.HasPrefix(name, "bivouac-gpu-") {
			continue
		}
		if protected[strings.ToLower(name)] {
			res.SkippedInUse++
			res.FailedWorkspaces++
			continue
		}
		dir := filepath.Join(c.root, name)
		marker, ok := c.failedWorkspace(dir, name)
		if !ok {
			res.FailedWorkspaces++
			continue
		}
		if err := removeGeneration(dir, 0, marker.Payload); err != nil {
			res.FailedWorkspaces++
			if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				res.SkippedInUse++
				continue
			}
			errs = append(errs, err)
			continue
		}
		res.Removed = append(res.Removed, name)
	}
	sort.Strings(res.Removed)
	return res, errors.Join(errs...)
}

func (c *Cache) failedWorkspace(dir, name string) (workspaceMarker, bool) {
	if !isFailedWorkspaceName(name) || c.check(dir) != nil {
		return workspaceMarker{}, false
	}
	raw, err := readRegularBounded(filepath.Join(dir, "owner.json"), 4<<20)
	if err != nil {
		return workspaceMarker{}, false
	}
	var m workspaceMarker
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		return workspaceMarker{}, false
	}
	if !isPublishedKey(m.Key) || !strings.EqualFold(filepath.Clean(m.Workspace), filepath.Clean(dir)) {
		return workspaceMarker{}, false
	}
	return m, true
}

func (c *Cache) readOwnedPublished(dir, name string) (receipt, bool) {
	if !isPublishedKey(name) || c.check(dir) != nil {
		return receipt{}, false
	}
	raw, err := readRegularBounded(filepath.Join(dir, "receipt.json"), 4<<20)
	if err != nil {
		return receipt{}, false
	}
	var r receipt
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		return receipt{}, false
	}
	if r.Key != name || r.Base == "" || !isPublishedKey(r.BaseSHA256) || !isPublishedKey(r.SHA256) || r.Size <= 0 || len(r.Packages) == 0 {
		return receipt{}, false
	}
	// Ownership for pruning accepts both the current prepareScript hash and a
	// generation's recorded script_sha256, so upgrading prepare.ps1 does not
	// strand older published generations forever. Reuse in Ensure still
	// requires the current prepareScript hash via imageKey.
	scriptHash := prepareScriptHash()
	if r.ScriptSHA256 != "" {
		if !isPublishedKey(r.ScriptSHA256) {
			return receipt{}, false
		}
		decoded, err := hex.DecodeString(r.ScriptSHA256)
		if err != nil || len(decoded) != len(scriptHash) {
			return receipt{}, false
		}
		copy(scriptHash[:], decoded)
	}
	if imageKeyWithScript(scriptHash, r.BaseSHA256+"|"+strings.ToLower(r.Base), r.Packages) != r.Key {
		return receipt{}, false
	}
	return r, true
}
