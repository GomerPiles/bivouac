//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/redact"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/state"
)

// The CLI's embedded pins select immutable directories. Swapping the CLI
// switches all managed providers without editing config.toml or its receipt.
func resolveRuntime(ctx context.Context, inputs string, v *config.Crosvm, pin string) error {
	if !v.ManagedRuntime {
		return nil
	}
	if pin == "" {
		return errors.New("managed Crosvm requires the Windows release ZIP")
	}
	tools, err := setup.RuntimeTools(ctx, filepath.Join(inputs, "runtime", pin), pin)
	if err != nil {
		return err
	}
	v.Binary, v.BinarySHA256 = tools.Binary, tools.BinarySHA256
	v.QemuImg, v.GfxstreamSHA256 = tools.QemuImg, tools.GfxstreamSHA256
	return nil
}

func (e env) resolveManagedTools(ctx context.Context, v *config.Crosvm) error {
	return e.bindTools(ctx, v, bundledCrosvmSHA256, bundledLinuxHelperSHA256)
}

func (e env) bindTools(ctx context.Context, v *config.Crosvm, pin, helper string) error {
	if err := resolveRuntime(ctx, e.layout.BaselineInputs, v, pin); err != nil {
		return fmt.Errorf("private Crosvm runtime: %w", err)
	}
	// Factory checks and exports still need the helper used at capture.
	if v.ManagedHelper {
		v.Helper = filepath.Join(e.layout.BaselineInputs, "bivouac-linux-"+helper)
		return verifyPrivateHelper(v.Helper, helper)
	}
	return nil
}

func verifyPrivateHelper(path, pin string) error {
	if _, err := verifyCompanion(path, pin); err != nil {
		return errors.New("missing or damaged private Linux helper. Restore the matching helper in baseline inputs or run bivouac update apply --force")
	}
	return nil
}

func checkReleaseTools(ctx context.Context, bin, phase string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, bin, "setup", "--check-runtime").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s setup --check-runtime: %w: %.1024s", phase, errors.Join(ctx.Err(), err), redact.String(strings.TrimSpace(string(output))))
	}
	return nil
}

func (e env) checkInstalledTools(ctx context.Context, host selfupdate.HostEnv, install string, asset selfupdate.Asset) error {
	if err := checkReleaseTools(ctx, filepath.Join(install, "bivouac.exe"), "installed"); err != nil {
		return err
	}
	return e.verifyRuntimeSet(ctx, host, install, asset.RuntimeSHA256, asset.LinuxHelperSHA256)
}

func (e env) installedRuntime(ctx context.Context, host selfupdate.HostEnv, install string) error {
	if bundledCrosvmSHA256 == "" {
		if host.ManagedCrosvm || host.ManagedHelper {
			return errors.New("installed build has no managed runtime")
		}
		return nil
	}
	if err := verifyBundle(install, setup.WindowsGuests{Windows: "hcs", Linux: true}); err != nil {
		return err
	}
	return e.verifyRuntimeSet(ctx, host, install, bundledCrosvmSHA256, bundledLinuxHelperSHA256)
}

func (e env) prepareReleaseRuntime(ctx context.Context, change releaseChange, store *selfupdate.Store) error {
	if err := checkReleaseTools(ctx, filepath.Join(change.stage, "bivouac.exe"), "staged"); err != nil {
		return err
	}
	store.InstalledRuntimeSHA256 = bundledCrosvmSHA256
	if err := e.installedRuntime(ctx, change.host, change.install); err != nil {
		if !change.force || ctx.Err() != nil {
			return fmt.Errorf("installed tools cannot be backed up for rollback: %w. Use update apply --force to repair", err)
		}
		store.Repair = true
	}
	// A forced replacement must wait for the manager and its guests to stop.
	if change.force {
		return nil
	}
	if err := e.stageRuntimeSet(ctx, change); err != nil {
		return fmt.Errorf("stage managed tools: %w. Use update apply --force to repair damaged copies", err)
	}
	return nil
}

func (e env) stageRuntimeSet(ctx context.Context, change releaseChange) error {
	pin := change.asset.RuntimeSHA256
	src := filepath.Join(change.stage, setup.RuntimeFolder, pin)
	parents := []string{filepath.Join(change.install, setup.RuntimeFolder)}
	if change.host.ManagedCrosvm {
		parents = append(parents, filepath.Join(e.layout.BaselineInputs, "runtime"))
	}
	for _, parent := range parents {
		if change.force {
			if err := setup.RepairRuntime(ctx, src, pin, parent); err != nil {
				return err
			}
		} else if _, err := setup.ImportRuntime(ctx, src, pin, parent); err != nil {
			return err
		}
	}
	if !change.host.ManagedHelper {
		return nil
	}
	helper := change.asset.LinuxHelperSHA256
	source := filepath.Join(change.stage, "bivouac-linux-amd64")
	parent := e.layout.BaselineInputs
	if change.force {
		dest := filepath.Join(parent, "bivouac-linux-"+helper)
		if info, err := os.Lstat(dest); err == nil && info.Mode().IsRegular() && verifyPrivateHelper(dest, helper) != nil {
			data, err := verifyCompanion(source, helper)
			if err != nil {
				return err
			}
			if err = state.WriteAtomic(dest, data, 0600); err != nil {
				return err
			}
		}
	}
	_, err := stageLinuxHelper(parent, source, helper)
	return err
}

// Instance envelopes pin the runtime paths. Keep the backend locks from
// the post-drain inventory through the swap so cleanup can still use them.
func (e env) lockRuntimeChange(pin string, repair bool) (func(), error) {
	var locks []*control.Lock
	release := func() {
		for _, lock := range locks {
			_ = lock.Release()
		}
	}
	if !repair && pin == bundledCrosvmSHA256 {
		return release, nil
	}
	cfg, err := e.loadOptionalConfig()
	if err != nil || cfg == nil {
		return release, err
	}
	for _, name := range cfg.ProviderNames() {
		v := cfg.Providers[name].Crosvm
		if v == nil || !v.ManagedRuntime {
			continue
		}
		if err := os.MkdirAll(v.Root, 0700); err != nil {
			release()
			return nil, err
		}
		lock, err := (control.Files{Dir: v.Root}).Acquire()
		if err != nil {
			release()
			return nil, fmt.Errorf("lock Crosvm root for %s: %w", name, err)
		}
		locks = append(locks, lock)
		entries, err := os.ReadDir(v.Root)
		if err != nil {
			release()
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				release()
				return nil, fmt.Errorf("provider %s has retained directories. Inspect with bivouac vz list and bivouac vz cleanup --dry-run before switching tools", name)
			}
		}
	}
	return release, nil
}

func (e env) verifyRuntimeSet(ctx context.Context, host selfupdate.HostEnv, install, pin, helper string) error {
	if err := setup.VerifyRuntime(ctx, filepath.Join(install, setup.RuntimeFolder, pin), pin); err != nil {
		return err
	}
	if host.ManagedCrosvm {
		if err := setup.VerifyRuntime(ctx, filepath.Join(e.layout.BaselineInputs, "runtime", pin), pin); err != nil {
			return err
		}
	}
	if host.ManagedHelper {
		return verifyPrivateHelper(filepath.Join(e.layout.BaselineInputs, "bivouac-linux-"+helper), helper)
	}
	return nil
}

func (e env) verifyRollbackRuntime(ctx context.Context, backup selfupdate.BackupRecord) error {
	host, err := e.buildHostEnv(backup.InstallDir)
	if err != nil {
		return err
	}
	if backup.RuntimeSHA256 == "" {
		if host.ManagedCrosvm || host.ManagedHelper {
			return errors.New("the previous build lacks managed Windows tools required by this configuration")
		}
		return nil
	}
	return e.verifyRuntimeSet(ctx, host, backup.InstallDir, backup.RuntimeSHA256, backup.Files["bivouac-linux-amd64"])
}

func (e env) verifyRestoredTools(ctx context.Context, backup selfupdate.BackupRecord) error {
	if err := e.verifyRollbackRuntime(ctx, backup); err != nil {
		return err
	}
	bin := filepath.Join(backup.InstallDir, "bivouac.exe")
	if err := checkBinaryRuns(ctx, bin, backup.Version); err != nil {
		return err
	}
	if backup.RuntimeSHA256 != "" {
		return checkReleaseTools(ctx, bin, "restored")
	}
	return nil
}
