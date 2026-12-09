//go:build !darwin

package vzbuild

import (
	"context"

	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/vm"
)

func Prepare(context.Context, PrepareOptions) (PrepareReport, error) {
	return PrepareReport{}, vm.ErrUnsupported
}

// Cleanup is available only on macOS hosts.
func Cleanup(context.Context, paths.Layout) ([]error, error) { return nil, vm.ErrUnsupported }
