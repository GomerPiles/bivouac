//go:build !darwin && !windows

package main

import (
	"context"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
)

func verifyStagedBundle(context.Context, selfupdate.StagedBundle) error { return nil }
func vmhostServiceInstalled() bool                                      { return false }
