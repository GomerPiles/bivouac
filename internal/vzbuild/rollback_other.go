//go:build !darwin

package vzbuild

import (
	"context"

	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/vm"
)

// PreviousBaseline is unavailable off macOS.
func PreviousBaseline(string, string) (vm.Manifest, bool) { return vm.Manifest{}, false }

// RollbackHeld is unavailable off macOS.
func RollbackHeld(string, string) bool { return false }

// Rollback is unavailable off macOS.
func Rollback(context.Context, paths.Layout, string) (vm.Manifest, error) {
	return vm.Manifest{}, vm.ErrUnsupported
}
