//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/vmhost"
)

func verifyStagedBundle(ctx context.Context, staged selfupdate.StagedBundle, wantVersion string) error {
	return checkBinaryRuns(ctx, filepath.Join(staged.Dir, "bivouac.exe"), wantVersion)
}

// Compare resolved paths, not file IDs. A second hard link would keep
// launching the original image after replacement.
func launchesUpdateTarget(exe, installDir string) bool {
	if !filepath.IsAbs(exe) || !filepath.IsAbs(installDir) {
		return false
	}
	slot := filepath.Join(installDir, "bivouac.exe")
	if info, err := os.Lstat(slot); err != nil || !info.Mode().IsRegular() {
		return false
	}
	target, err := filepath.EvalSymlinks(slot)
	if err != nil {
		return false
	}
	actual, err := filepath.EvalSymlinks(exe)
	return err == nil && actual == target
}

func vmhostServiceInstalled() bool {
	installed, _, err := vmhost.ServiceState()
	return err == nil && installed
}
