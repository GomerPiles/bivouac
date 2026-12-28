//go:build windows

package driverimage

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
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

// Status summarizes published generations and retained failed workspaces.
type Status struct {
	Root      string                `json:"root"`
	Published []GenerationInfo      `json:"published"`
	Failed    []FailedWorkspaceInfo `json:"failed"`
}

// PruneResult reports the outcome of pruning unused cache directories.
type PruneResult struct {
	Removed          []string `json:"removed,omitempty"`
	Kept             int      `json:"kept"`
	SkippedInUse     int      `json:"skipped_in_use"`
	FailedWorkspaces int      `json:"failed_workspaces"`
}

func (c *Cache) recordRecent(source, key string) {
	if c.recent == nil {
		c.recent = map[string]string{}
	}
	c.recent[strings.ToLower(source)] = key
}

func (c *Cache) removeCheck(path string) error {
	if c.canRemove != nil {
		return c.canRemove(path)
	}
	return checkExclusiveOpen(path)
}

// checkExclusiveOpen proves no live VM or VHD mount holds disk.vhdx open.
func checkExclusiveOpen(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errors.New("invalid GPU image path")
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return errors.New("GPU image is in use")
	}
	return windows.CloseHandle(h)
}

func removePlainDir(path string) {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	_ = os.RemoveAll(path)
}

func isPublishedKey(name string) bool {
	return len(name) == sha256.Size*2 && strings.Trim(name, "0123456789abcdef") == ""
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
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		dir := filepath.Join(c.root, name)
		if isPublishedKey(name) {
			r, ok := readReceiptMeta(dir)
			if !ok || r.Key != name {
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
		}
	}
	sort.Slice(st.Published, func(i, j int) bool {
		if !st.Published[i].CreatedAt.Equal(st.Published[j].CreatedAt) {
			return st.Published[i].CreatedAt.After(st.Published[j].CreatedAt)
		}
		return st.Published[i].Key < st.Published[j].Key
	})
	sort.Slice(st.Failed, func(i, j int) bool { return st.Failed[i].Name < st.Failed[j].Name })
	return st, nil
}

// Prune removes unused published generations beyond the newest keep per base.
// Generations referenced by inUse, the latest generation ensured per base, and
// any generation whose disk.vhdx cannot be opened exclusively are preserved.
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
		baseKey   string
		dir       string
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
		r, ok := readReceiptMeta(dir)
		if !ok || r.Key != name {
			continue
		}
		ts := r.CreatedAt
		if ts.IsZero() {
			if info, err := e.Info(); err == nil {
				ts = info.ModTime().UTC()
			}
		}
		bk := strings.ToLower(r.Base)
		byBase[bk] = append(byBase[bk], gen{key: name, baseKey: bk, dir: dir, createdAt: ts})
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
			disk := filepath.Join(g.dir, "disk.vhdx")
			if err := c.removeCheck(disk); err != nil {
				res.Kept++
				res.SkippedInUse++
				continue
			}
			if err := os.RemoveAll(g.dir); err != nil {
				res.Kept++
				errs = append(errs, err)
				continue
			}
			res.Removed = append(res.Removed, g.key)
		}
	}
	sort.Strings(res.Removed)
	return res, errors.Join(errs...)
}

// PruneFailed explicitly removes retained bivouac-gpu-* workspaces that carry
// owner.json and whose disk.vhdx (if present) is not open or attached.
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
		if _, err := os.Lstat(filepath.Join(dir, "owner.json")); err != nil {
			res.FailedWorkspaces++
			continue
		}
		disk := filepath.Join(dir, "disk.vhdx")
		if _, err := os.Lstat(disk); err == nil {
			if err := c.removeCheck(disk); err != nil {
				res.SkippedInUse++
				res.FailedWorkspaces++
				continue
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			res.FailedWorkspaces++
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			res.FailedWorkspaces++
			errs = append(errs, err)
			continue
		}
		res.Removed = append(res.Removed, name)
	}
	sort.Strings(res.Removed)
	return res, errors.Join(errs...)
}

func readReceiptMeta(dir string) (receipt, bool) {
	raw, err := readBounded(filepath.Join(dir, "receipt.json"), 4<<20)
	if err != nil {
		return receipt{}, false
	}
	var r receipt
	if json.Unmarshal(raw, &r) != nil || !isPublishedKey(r.Key) || r.Base == "" {
		return receipt{}, false
	}
	return r, true
}
