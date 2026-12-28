//go:build windows

package main

import (
	"context"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/vmhost"
)

func verifyStagedBundle(ctx context.Context, staged selfupdate.StagedBundle) error {
	return checkBinaryRuns(ctx, filepath.Join(staged.Dir, "bivouac.exe"))
}

func vmhostServiceInstalled() bool {
	installed, _, err := vmhost.ServiceState()
	return err == nil && installed
}
