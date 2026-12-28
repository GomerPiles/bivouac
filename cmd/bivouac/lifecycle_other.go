//go:build !windows

package main

import (
	"context"

	"github.com/GomerPiles/bivouac/internal/control"
)

const lifecycleHelp = ""

func (env) lifecycle(context.Context, string, []string) error { return errUsage }
func (env) recordMode(context.Context, control.Mode) error    { return errUsage }
