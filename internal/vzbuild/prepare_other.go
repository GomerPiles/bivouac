//go:build !darwin

package vzbuild

import (
	"context"

	"github.com/GomerPiles/bivouac/internal/vm"
)

func Prepare(context.Context, PrepareOptions) (PrepareReport, error) {
	return PrepareReport{}, vm.ErrUnsupported
}
