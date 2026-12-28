//go:build windows && amd64

package main

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/secret"
	"github.com/GomerPiles/bivouac/internal/winhost"
)

func ensureSetupHome(l paths.Layout) error {
	base := filepath.Dir(l.State)
	for _, dir := range []string{filepath.Dir(l.Config), base, l.State, l.BaselineInputs, l.VMs, l.Cache, l.Logs, l.Diagnostics, filepath.Join(base, "guest-keys")} {
		if err := winhost.EnsurePrivateDir(dir); err != nil {
			return fmt.Errorf("use a private local Bivouac home accessible only to your account and administrators: %w", err)
		}
	}
	return nil
}

func (w wizard) finish(ctx context.Context, l paths.Layout, data []byte, store secret.Store) error {
	return w.finishWithStore(ctx, l, data, store, "Windows Credential Manager", 2560)
}
