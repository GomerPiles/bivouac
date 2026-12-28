//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/install"
	"golang.org/x/sys/windows"
)

// Prefer the verified sign-in task. A hidden window alone cannot detach a
// manager from a development app's process job or its kill-on-close policy.
func (e env) prepareLaunch(ctx context.Context) (backgroundLaunch, error) {
	if _, err := e.loadConfig(""); err != nil {
		return nil, errors.New("cannot load configuration. Run bivouac config validate or bivouac setup")
	}
	_, installed, err := install.Installed(ctx)
	if err != nil {
		return nil, err
	}
	if installed {
		return install.Kickstart, nil
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("start the background manager from a non-elevated terminal")
	}
	var contained int32
	check := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
	ok, _, _ := check.Call(uintptr(windows.CurrentProcess()), 0, uintptr(unsafe.Pointer(&contained))) // #nosec G103 -- IsProcessInJob writes one BOOL.
	if ok == 0 || contained != 0 {
		return nil, errors.New("cannot start an independent manager from this process job. Use a desktop terminal or run bivouac install to enable sign-in startup")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		cmd := exec.Command(exe, "run") // #nosec G204 -- re-executes the verified current bivouac binary.
		cmd.Dir = filepath.Dir(exe)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}, nil
}
