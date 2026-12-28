//go:build darwin

package vzbuild

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/vm"
	"golang.org/x/sys/unix"
)

// PreviousBaseline inspects whether target has a retained rollback generation.
func PreviousBaseline(store, target string) (vm.Manifest, bool) {
	if !vm.ValidBaselineName(target) {
		return vm.Manifest{}, false
	}
	m, err := vm.ReadManifest(vm.Store(store).Dir(previousName(target)))
	if err != nil {
		return vm.Manifest{}, false
	}
	return m, true
}

// Rollback atomically swaps target with its retained .previous-<target>
// generation under the baseline lock. Running clones keep their own APFS forks.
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
	prevPath := f.store.Dir(previousName(target))
	if _, err := os.Lstat(prevPath); errors.Is(err, os.ErrNotExist) {
		return vm.Manifest{}, fmt.Errorf("baseline %q has no previous generation to roll back to", target)
	} else if err != nil {
		return vm.Manifest{}, err
	}
	curM, err := vm.ReadManifest(curPath)
	if err != nil {
		return vm.Manifest{}, fmt.Errorf("read current baseline %q: %w", target, err)
	}
	prevM, err := vm.ReadManifest(prevPath)
	if err != nil {
		return vm.Manifest{}, fmt.Errorf("read previous baseline for %q: %w", target, err)
	}
	if (curM.Build == nil && curM.Prepared == nil) || (prevM.Build == nil && prevM.Prepared == nil) {
		return vm.Manifest{}, errors.New("imported baselines cannot be rolled back")
	}
	if curM.OS != prevM.OS || (curM.Build != nil) != (prevM.Build != nil) {
		return vm.Manifest{}, errors.New("previous baseline kind does not match current baseline")
	}
	if pid, err := vm.Holder(curPath); err != nil || pid != 0 {
		return vm.Manifest{}, errors.New("cannot roll back a locked baseline")
	}
	if pid, err := vm.Holder(prevPath); err != nil || pid != 0 {
		return vm.Manifest{}, errors.New("cannot roll back: previous baseline is locked")
	}
	if err := unix.RenamexNp(prevPath, curPath, unix.RENAME_SWAP); err != nil {
		return vm.Manifest{}, fmt.Errorf("swap rollback baseline: %w", err)
	}
	if err := syncDir(string(f.store)); err != nil {
		return vm.Manifest{}, err
	}
	return prevM, nil
}
