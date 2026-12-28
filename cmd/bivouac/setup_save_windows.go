//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/secret"
	"github.com/GomerPiles/bivouac/internal/winhost"
	"github.com/golang-jwt/jwt/v4"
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

func readSetupFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > limit {
		return nil, errors.New("expected a bounded regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("cannot read setup input")
	}
	return b, nil
}

// Link publishes a complete file without replacing a concurrent install.
func publishNew(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".bivouac-setup-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
		return errors.New("destination already exists. No file was replaced")
	}
	return err
}

func freshHome(l paths.Layout) error {
	for _, path := range []string{l.Config, filepath.Join(l.VMs, "linux")} {
		if _, err := os.Lstat(path); err == nil {
			return errors.New("existing configuration or guest storage found. Run bivouac doctor to inspect this installation")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	entries, err := os.ReadDir(l.State)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "daemon.lock" || !entry.Type().IsRegular() {
			return errors.New("existing controller state found. Setup requires a fresh home")
		}
	}
	return nil
}

func (w wizard) finish(ctx context.Context, l paths.Layout, data []byte, store secret.Store) error {
	c, err := config.Parse(data)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w.out, "Setup will save a new configuration and store the GitHub App key in Windows Credential Manager. CI will stay off."); err != nil {
		return err
	}
	confirm, err := w.confirm("save", "Save these settings and the App credential?", false)
	if err != nil {
		return err
	}
	if !confirm {
		return errors.New("setup cancelled before saving")
	}
	path, err := w.value("app-key-file", "GitHub App PEM file path (do not paste the key)", "")
	if err != nil {
		return err
	}
	key, err := readSetupFile(path, 2560)
	if err != nil {
		return errors.New("cannot read the GitHub App key file. Windows Credential Manager accepts up to 2560 bytes")
	}
	defer clear(key)
	if _, err = jwt.ParseRSAPrivateKeyFromPEM(key); err != nil {
		return errors.New("expected a GitHub App RSA private key in PEM format")
	}
	return saveSetup(ctx, l, data, c.GitHub.PrivateKeySecret, key, store)
}

func saveSetup(ctx context.Context, l paths.Layout, data []byte, name string, key []byte, store secret.Store) error {
	if err := freshHome(l); err != nil {
		return err
	}
	if err := l.Ensure(); err != nil {
		return err
	}
	lock, err := (control.Files{Dir: l.State}).Acquire()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	if err = freshHome(l); err != nil {
		return err
	}
	if _, err = store.Get(ctx, name); !errors.Is(err, secret.ErrNotFound) {
		return errors.New("cannot confirm a new Credential Manager entry. No settings saved")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = store.Set(ctx, name, key); err != nil {
		return err
	}
	if err = publishNew(l.Config, data); err != nil {
		return errors.Join(err, store.Delete(context.WithoutCancel(ctx), name))
	}
	if err = writeSetupReceipt(l, data); err != nil {
		return errors.New("settings saved but setup cannot resume. Run bivouac doctor before enrollment")
	}
	return nil
}
