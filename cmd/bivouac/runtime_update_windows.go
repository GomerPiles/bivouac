//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/setup"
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

func checkReleaseTools(ctx context.Context, bin string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, bin, "setup", "--check-runtime").Run(); err != nil {
		return errors.New("installed tools failed setup --check-runtime")
	}
	return nil
}

func (e env) checkInstalledTools(ctx context.Context, host selfupdate.HostEnv, install string, asset selfupdate.Asset) error {
	if err := checkReleaseTools(ctx, filepath.Join(install, "bivouac.exe")); err != nil {
		return err
	}
	return e.verifyRuntimeSet(ctx, host, install, asset.RuntimeSHA256, asset.LinuxHelperSHA256)
}

func (e env) prepareReleaseRuntime(ctx context.Context, host selfupdate.HostEnv, asset selfupdate.Asset, stage, install string, store *selfupdate.Store) error {
	if err := checkReleaseTools(ctx, filepath.Join(stage, "bivouac.exe")); err != nil {
		return err
	}
	if bundledCrosvmSHA256 != "" {
		if err := verifyBundle(install, setup.WindowsGuests{Windows: "hcs", Linux: true}); err != nil {
			return err
		}
		if err := e.verifyRuntimeSet(ctx, host, install, bundledCrosvmSHA256, bundledLinuxHelperSHA256); err != nil {
			return err
		}
		store.InstalledRuntimeSHA256 = bundledCrosvmSHA256
	}
	return e.stageRuntimeSet(ctx, host, stage, install, asset)
}

func (e env) stageRuntimeSet(ctx context.Context, host selfupdate.HostEnv, stage, install string, asset selfupdate.Asset) error {
	pin := asset.RuntimeSHA256
	src := filepath.Join(stage, setup.RuntimeFolder, pin)
	if _, err := setup.ImportRuntime(ctx, src, pin, filepath.Join(install, setup.RuntimeFolder)); err != nil {
		return err
	}
	if host.ManagedCrosvm {
		if _, err := setup.ImportRuntime(ctx, src, pin, filepath.Join(e.layout.BaselineInputs, "runtime")); err != nil {
			return err
		}
	}
	if host.ManagedHelper {
		if _, err := stageLinuxHelper(e.layout.BaselineInputs, filepath.Join(stage, "bivouac-linux-amd64"), asset.LinuxHelperSHA256); err != nil {
			return err
		}
	}
	return nil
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
		_, err := verifyCompanion(filepath.Join(e.layout.BaselineInputs, "bivouac-linux-"+helper), helper)
		return err
	}
	return nil
}

func (e env) verifyRollbackRuntime(ctx context.Context, backup selfupdate.BackupRecord) error {
	if backup.RuntimeSHA256 == "" {
		return nil
	}
	host, err := e.buildHostEnv(backup.InstallDir)
	if err != nil {
		return err
	}
	return e.verifyRuntimeSet(ctx, host, backup.InstallDir, backup.RuntimeSHA256, backup.Files["bivouac-linux-amd64"])
}
