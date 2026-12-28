//go:build darwin

package vzbuild

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/vm"
	"golang.org/x/sys/unix"
)

type rollbackRecord struct {
	Owner    string   `json:"owner"`
	Target   string   `json:"target"`
	Kind     string   `json:"kind"` // "build" or "prepared"
	Identity identity `json:"identity"`
}

type holdRecord struct {
	Owner  string    `json:"owner"`
	Target string    `json:"target"`
	HeldAt time.Time `json:"held_at"`
}

func rollbackRecordPath(factoryDirPath, target string) string {
	return filepath.Join(factoryDirPath, "rollback-"+target+".json")
}

func holdRecordPath(factoryDirPath, target string) string {
	return filepath.Join(factoryDirPath, "hold-"+target+".json")
}

func baselineKind(prepared bool) string {
	if prepared {
		return "prepared"
	}
	return "build"
}

func writeFactoryMeta(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".record-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(append(data, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

func readRollbackRecord(path, target string) (rollbackRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return rollbackRecord{}, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) > 4096 {
		return rollbackRecord{}, errors.New("rollback metadata exceeds bound")
	}
	var rec rollbackRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&rec) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		return rollbackRecord{}, errors.New("invalid rollback metadata")
	}
	if rec.Owner != factoryOwner || rec.Target != target || rec.Identity.empty() || (rec.Kind != "build" && rec.Kind != "prepared") {
		return rollbackRecord{}, errors.New("unrecognized rollback metadata")
	}
	return rec, nil
}

func (f *factory) writeRollbackRecord(target string, id identity, prepared bool) error {
	return writeFactoryMeta(rollbackRecordPath(f.dir, target), rollbackRecord{
		Owner:    factoryOwner,
		Target:   target,
		Kind:     baselineKind(prepared),
		Identity: id,
	})
}

func (f *factory) writeRollbackHold(target string) error {
	return writeFactoryMeta(holdRecordPath(f.dir, target), holdRecord{
		Owner:  factoryOwner,
		Target: target,
		HeldAt: time.Now().UTC(),
	})
}

func (f *factory) clearRollbackHold(target string) error {
	err := os.Remove(holdRecordPath(f.dir, target))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(f.dir)
}

// previousGuard verifies that .previous-<target> is either absent or an exact
// factory-recorded, unlocked baseline of matching kind. Any unrecognized file,
// symlink, or unrecorded directory at .previous-<target> is refused BEFORE
// performing any rename so unrelated data is never overwritten or deleted.
func (f *factory) previousGuard(target string, prepared bool) (identity, error) {
	prevPath := f.store.Dir(previousName(target))
	id, err := identityOrAbsent(prevPath)
	if err != nil {
		return identity{}, fmt.Errorf("rollback path %q is unrecognized; refusing to overwrite: %w", previousName(target), err)
	}
	if id.empty() {
		return identity{}, nil
	}
	rec, err := readRollbackRecord(rollbackRecordPath(f.dir, target), target)
	if err != nil {
		return identity{}, fmt.Errorf("rollback path %q lacks verified factory ownership; refusing to overwrite: %w", previousName(target), err)
	}
	if rec.Identity != id || rec.Kind != baselineKind(prepared) {
		return identity{}, fmt.Errorf("rollback path %q identity or kind does not match factory record; refusing to overwrite", previousName(target))
	}
	m, err := vm.ReadManifest(prevPath)
	if err != nil || (!prepared && m.Build == nil) || (prepared && m.Prepared == nil) {
		return identity{}, fmt.Errorf("rollback path %q has invalid or mismatched baseline manifest", previousName(target))
	}
	if pid, err := vm.Holder(prevPath); err != nil || pid != 0 {
		return identity{}, fmt.Errorf("rollback path %q is locked", previousName(target))
	}
	return id, nil
}

// PreviousBaseline inspects whether target has a factory-recorded rollback generation.
func PreviousBaseline(store, target string) (vm.Manifest, bool) {
	if !vm.ValidBaselineName(target) {
		return vm.Manifest{}, false
	}
	prevPath := vm.Store(store).Dir(previousName(target))
	id, err := fileIdentity(prevPath)
	if err != nil {
		return vm.Manifest{}, false
	}
	rec, err := readRollbackRecord(rollbackRecordPath(filepath.Join(store, factoryDir), target), target)
	if err != nil || rec.Identity != id {
		return vm.Manifest{}, false
	}
	m, err := vm.ReadManifest(prevPath)
	if err != nil {
		return vm.Manifest{}, false
	}
	return m, true
}

// RollbackHeld reports whether auto-refresh is paused because target was rolled back.
func RollbackHeld(store, target string) bool {
	if !vm.ValidBaselineName(target) {
		return false
	}
	_, err := os.Lstat(holdRecordPath(filepath.Join(store, factoryDir), target))
	return err == nil
}

// Rollback atomically swaps target with its factory-recorded .previous-<target>
// generation under the baseline lock and records a hold pausing opt-in
// auto-refresh until an explicit refresh clears it.
func Rollback(_ context.Context, layout paths.Layout, target string) (vm.Manifest, error) {
	if err := validTarget(target); err != nil {
		return vm.Manifest{}, err
	}
	f, err := openFactory(layout.VMs, control.Files{Dir: layout.State})
	if err != nil {
		return vm.Manifest{}, err
	}
	defer func() { _ = f.lock.Close() }()

	unlock, err := f.store.LockBaseline(true)
	if err != nil {
		return vm.Manifest{}, err
	}
	defer unlock()

	curPath := f.store.Dir(target)
	curM, err := vm.ReadManifest(curPath)
	if err != nil {
		return vm.Manifest{}, fmt.Errorf("read current baseline %q: %w", target, err)
	}
	if curM.Build == nil && curM.Prepared == nil {
		return vm.Manifest{}, errors.New("imported baselines cannot be rolled back")
	}
	prepared := curM.Prepared != nil
	curID, err := f.replaceGuard(target, prepared)
	if err != nil {
		return vm.Manifest{}, err
	}
	prevID, err := f.previousGuard(target, prepared)
	if err != nil {
		return vm.Manifest{}, err
	}
	if prevID.empty() {
		return vm.Manifest{}, fmt.Errorf("baseline %q has no previous generation to roll back to", target)
	}
	prevPath := f.store.Dir(previousName(target))
	prevM, err := vm.ReadManifest(prevPath)
	if err != nil {
		return vm.Manifest{}, fmt.Errorf("read previous baseline for %q: %w", target, err)
	}
	if curM.OS != prevM.OS || (curM.Build != nil) != (prevM.Build != nil) {
		return vm.Manifest{}, errors.New("previous baseline kind does not match current baseline")
	}
	if err := unix.RenamexNp(prevPath, curPath, unix.RENAME_SWAP); err != nil {
		return vm.Manifest{}, fmt.Errorf("swap rollback baseline: %w", err)
	}
	if err := syncDir(string(f.store)); err != nil {
		return vm.Manifest{}, err
	}
	// The previous active generation (curID) now occupies .previous-<target>.
	if err := f.writeRollbackRecord(target, curID, prepared); err != nil {
		return vm.Manifest{}, err
	}
	if err := f.writeRollbackHold(target); err != nil {
		return vm.Manifest{}, err
	}
	return prevM, nil
}
