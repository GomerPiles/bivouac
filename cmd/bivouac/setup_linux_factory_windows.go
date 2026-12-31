//go:build windows && amd64

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/setup"
)

// Reuse only a completed capture for the same boot inputs. An SSH key path
// is local to a controller and never part of the image or the cache key.
func linuxBuildID(ctx context.Context, source config.Crosvm, verifiedDisk string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	helper, err := linuxguest.HelperSHA256(source.Helper)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	inputs := []string{helper, source.User, source.BinarySHA256, source.GfxstreamSHA256, source.KernelSHA256, source.InitrdSHA256}
	if verifiedDisk != "" {
		inputs = append(inputs, verifiedDisk)
	}
	if err := json.NewEncoder(h).Encode(inputs); err != nil {
		return "", err
	}
	// StageCloudImage has just hashed the entire raw disk.
	if verifiedDisk != "" {
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	disk, err := os.Open(source.Baseline)
	if err != nil {
		return "", errors.New("cannot open generic Linux source disk")
	}
	defer func() { _ = disk.Close() }()
	info, err := disk.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<40 {
		return "", errors.New("expected a bounded raw Linux source disk")
	}
	buf := make([]byte, 1<<20)
	for remaining := info.Size(); remaining > 0; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := io.ReadFull(disk, buf[:min(remaining, int64(len(buf)))])
		if err != nil {
			return "", errors.New("cannot fingerprint Linux source disk")
		}
		_, _ = h.Write(buf[:n])
		remaining -= int64(n)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (w wizard) buildLinux(ctx context.Context, l paths.Layout, source config.Crosvm, run func(*crosvmTrial, context.Context, io.Writer) error) (config.Crosvm, error) {
	return w.captureLinux(ctx, l, source, cloudInputs{}, run)
}

type cloudInputs struct {
	seed, seedPin, diskPin string
}

func (w wizard) captureLinux(ctx context.Context, l paths.Layout, source config.Crosvm, cloud cloudInputs, run func(*crosvmTrial, context.Context, io.Writer) error) (config.Crosvm, error) {
	if bundledLinuxHelperSHA256 != "" {
		exe, err := os.Executable()
		if err != nil {
			return source, err
		}
		if strings.EqualFold(filepath.Clean(source.Helper), filepath.Join(filepath.Dir(exe), "bivouac-linux-amd64")) {
			source.ManagedHelper = w.flags["linux-helper"] == ""
			source.Helper, err = stageLinuxHelper(l.BaselineInputs, source.Helper, bundledLinuxHelperSHA256)
			if err != nil {
				return source, err
			}
		}
	}
	trial := linuxTrial(l, source)
	trial.options.Seed, trial.options.SeedSHA256 = cloud.seed, cloud.seedPin
	if err := trial.options.Validate(); err != nil {
		return source, err
	}
	for _, path := range []string{source.SSHKey, source.Helper, source.Binary, source.Baseline, source.Kernel, source.Initrd, source.QemuImg} {
		if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 {
			return source, errors.New("use absolute local paths for all Linux build inputs")
		}
	}
	if info, err := os.Stat(source.QemuImg); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return source, errors.New("qemu-img is unavailable")
	}
	// A mismatched helper or damaged receipt must never turn a previously
	// captured disk back into a generic source.
	if strings.EqualFold(filepath.Base(source.Baseline), "disk.raw") {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(source.Baseline), "manifest.json")); !errors.Is(err, os.ErrNotExist) {
			return source, errors.New("disk.raw has a factory manifest or its status is unknown. Use --linux for a prepared image or choose an unprepared generic source")
		}
	}
	_, _ = fmt.Fprintln(w.out, "Checking the generic Linux source and looking for an existing local build.")
	id, err := linuxBuildID(ctx, source, cloud.diskPin)
	if err != nil {
		return source, err
	}
	if source.CloudRoot || cloud.seed != "" {
		// A replacement SSH identity must never select an inaccessible old disk.
		id = fmt.Sprintf("%x", sha256.Sum256([]byte(id+"/vda1/"+cloud.seedPin)))
	}
	dir := filepath.Join(l.BaselineInputs, "factory", id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return source, err
	}
	trial.ssh.RequirePrepared = false
	trial.outputRoot = filepath.Join(dir, "Linux-Images")
	prepared := source
	prepared.BaselineName = "prepared"
	prepared.Baseline = filepath.Join(trial.outputRoot, "disk.raw")
	if _, err := os.Lstat(trial.outputRoot); err == nil {
		if err := setup.CheckLinux(prepared); err != nil {
			return source, fmt.Errorf("existing Linux build cannot be reused. Inspect its factory output before retrying: %w", err)
		}
		_, _ = fmt.Fprintln(w.out, "Reusing the prepared Linux image for this source.")
		return prepared, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return source, err
	}
	if cloud.seed != "" {
		trial.memoryMB, err = linuxSetupMemory()
		if err != nil {
			return source, err
		}
		_, _ = fmt.Fprintf(w.out, "Using %d MiB of RAM for Ubuntu preparation.\n", trial.memoryMB)
	}
	_, _ = fmt.Fprintln(w.out, "Preparing a disposable clone with the guest helper and DNS settings. The original disk stays unchanged.")
	if err := run(&trial, ctx, io.Discard); err != nil {
		return source, fmt.Errorf("prepare Linux image: %w", err)
	}
	return prepared, setup.CheckLinux(prepared)
}

// Upload the verified bytes from private storage. A package update after
// setup starts must not change the helper that runs as root in the guest.
func stageLinuxHelper(parent, path, pin string) (string, error) {
	data, err := verifyCompanion(path, pin)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	dest := filepath.Join(parent, "bivouac-linux-"+pin)
	if _, err := os.Lstat(dest); errors.Is(err, os.ErrNotExist) {
		if err := publishNew(dest, data); err != nil {
			return "", err
		}
	}
	if _, err := verifyCompanion(dest, pin); err != nil {
		return "", errors.New("staged Linux helper does not match this build")
	}
	return dest, nil
}
