//go:build !windows || !amd64

package main

import (
	"context"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
)

func (env) resolveManagedTools(context.Context, *config.Crosvm) error { return nil }
func (env) prepareReleaseRuntime(context.Context, selfupdate.HostEnv, selfupdate.Asset, string, string, *selfupdate.Store) error {
	return nil
}
func (env) verifyRollbackRuntime(context.Context, selfupdate.BackupRecord) error { return nil }
func (env) checkInstalledTools(context.Context, selfupdate.HostEnv, string, selfupdate.Asset) error {
	return nil
}
