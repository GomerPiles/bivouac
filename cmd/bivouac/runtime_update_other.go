//go:build !windows || !amd64

package main

import (
	"context"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
)

func (env) resolveManagedTools(context.Context, *config.Crosvm) error { return nil }
func (env) prepareReleaseRuntime(context.Context, releaseChange, *selfupdate.Store) error {
	return nil
}
func (env) verifyRollbackRuntime(context.Context, selfupdate.BackupRecord) error { return nil }
func (env) checkInstalledTools(context.Context, selfupdate.HostEnv, string, selfupdate.Asset) error {
	return nil
}
func (env) lockRuntimeChange(string, bool) (func(), error)                     { return func() {}, nil }
func (env) verifyRestoredTools(context.Context, selfupdate.BackupRecord) error { return nil }
func (env) stageRuntimeSet(context.Context, releaseChange) error               { return nil }
func (env) installedRuntime(context.Context, selfupdate.HostEnv, string) error { return nil }
