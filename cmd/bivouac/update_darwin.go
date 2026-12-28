//go:build darwin

package main

import (
	"context"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/vm"
)

func verifyStagedBundle(ctx context.Context, staged selfupdate.StagedBundle) error {
	bin := filepath.Join(staged.Dir, "bivouac")
	if err := vm.CheckEntitlement(ctx, bin); err != nil {
		return err
	}
	return checkBinaryRuns(ctx, bin)
}

func vmhostServiceInstalled() bool { return false }
