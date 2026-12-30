//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/GomerPiles/bivouac/internal/install"
)

func (e env) updateLaunch(string) func(context.Context) (backgroundLaunch, error) {
	return e.prepareLaunch
}

// Prefer the installed login item when loaded; otherwise start a detached
// background daemon in its own session so closing the terminal does not stop it.
func (e env) prepareLaunch(ctx context.Context) (backgroundLaunch, error) {
	if _, err := e.loadConfig(""); err != nil {
		return nil, errors.New("cannot load configuration. Run bivouac config validate or bivouac setup")
	}
	_, loaded, err := install.Installed(ctx)
	if err != nil {
		return nil, err
	}
	if loaded {
		return install.Kickstart, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	logPath := filepath.Join(e.layout.Logs, "launchd.log")
	return func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.layout.Ensure(); err != nil {
			return err
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		devNull, err := os.Open(os.DevNull)
		if err != nil {
			return err
		}
		defer func() { _ = devNull.Close() }()
		cmd := exec.Command(exe, "run") // #nosec G204 -- re-executes the verified current bivouac binary.
		cmd.Dir = filepath.Dir(exe)
		cmd.Stdin = devNull
		cmd.Stdout = f
		cmd.Stderr = f
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}, nil
}
