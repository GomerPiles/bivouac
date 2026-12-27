//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/setup"
	"golang.org/x/sys/windows"
)

func showChecks(out io.Writer, checks []setup.Check) bool {
	blocked := false
	for _, check := range checks {
		status := "    "
		if check.Blocked {
			status = "FIX "
			blocked = true
		}
		_, _ = fmt.Fprintf(out, "%s%-14s %s\n", status, check.Name, check.Detail)
	}
	return blocked
}

func (w wizard) repair(ctx context.Context, checks []setup.Check, run func(context.Context, string) error, inspect func() []setup.Check) error {
	changes := setup.Repairs(checks)
	if len(changes) == 0 {
		return errors.New("resolve the marked prerequisites and run setup again")
	}
	if _, err := fmt.Fprintln(w.out, "Proposed Windows changes\n  "+strings.Join(changes, "\n  ")); err != nil {
		return err
	}
	answer, err := w.ask("Apply these changes with administrator approval? Windows will not restart automatically (y/N)", "n")
	if err != nil || !affirmative(answer) {
		return errors.New("skipped prerequisite repair")
	}
	operation := repairWindows
	for _, c := range checks {
		if c.Blocked && c.Name == "Sandbox" {
			operation = repairSandbox
		}
	}
	if err = run(ctx, operation); err != nil {
		return err
	}
	if showChecks(w.out, inspect()) {
		return errors.New("resolve the remaining prerequisites and run setup again")
	}
	return nil
}

const (
	repairWindows = "--repair-windows"
	repairSandbox = "--repair-sandbox"
	installHost   = "--install-host"
)

func setupAdmin(ctx context.Context, args []string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("start bivouac setup normally to request administrator approval")
	}
	switch {
	case len(args) == 1 && (args[0] == repairWindows || args[0] == repairSandbox):
		reboot, err := setup.Repair(ctx, args[0] == repairSandbox)
		if err != nil {
			return err
		}
		if reboot {
			return guestTaskExit(windows.ERROR_SUCCESS_REBOOT_REQUIRED)
		}
		return nil
	case len(args) == 2 && args[0] == installHost:
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return err
		}
		// Elevation under another account must never grant that account access
		// or accept a caller-selected SID for the service.
		if user.User.Sid.String() != args[1] {
			return guestTaskExit(windows.ERROR_INVALID_ACCOUNT_NAME)
		}
		return installSetupHost(ctx, user.User.Sid.String())
	default:
		return errUsage
	}
}

// SHELLEXECUTEINFOW on Windows x64. Retain the process handle so the
// unprivileged wizard can distinguish a reboot from a failed installation.
type shellExecuteInfo struct {
	Size, Mask                        uint32
	Window                            windows.Handle
	Verb, File, Parameters, Directory *uint16
	Show                              int32
	Instance, IDList, Class, ClassKey uintptr
	HotKey                            uint32
	Icon                              uintptr
	Process                           windows.Handle
}

func elevateSetup(ctx context.Context, operation string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	args := []string{"setup", operation}
	switch operation {
	case installHost:
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return err
		}
		args = append(args, user.User.Sid.String())
	case repairWindows, repairSandbox:
	default:
		return errUsage
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err = windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err != nil && !errors.Is(err, windows.Errno(1)) {
		return err
	}
	defer windows.CoUninitialize()
	const noCloseProcess = 0x40
	const noAsync = 0x100
	var info shellExecuteInfo
	info.Size = uint32(unsafe.Sizeof(info))
	info.Mask = noCloseProcess | noAsync
	info.Verb, _ = windows.UTF16PtrFromString("runas")
	info.File, _ = windows.UTF16PtrFromString(exe)
	info.Directory, _ = windows.UTF16PtrFromString(system)
	info.Parameters, _ = windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	launch := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	ok, _, err := launch.Call(uintptr(unsafe.Pointer(&info))) // #nosec G103 -- synchronous Windows API uses the fixed structure above.
	if ok == 0 {
		return fmt.Errorf("administrator step did not start: %w", err)
	}
	if info.Process == 0 {
		return errors.New("missing process handle from Windows")
	}
	defer func() { _ = windows.CloseHandle(info.Process) }()
	// Do not cancel DISM or interrupt service registration halfway through.
	if _, err = windows.WaitForSingleObject(info.Process, windows.INFINITE); err != nil {
		return err
	}
	var code uint32
	if err = windows.GetExitCodeProcess(info.Process, &code); err != nil {
		return err
	}
	switch code {
	case 0:
		return ctx.Err()
	case uint32(windows.ERROR_SUCCESS_REBOOT_REQUIRED):
		return errors.New("restart the PC and run bivouac setup again")
	case uint32(windows.ERROR_INVALID_ACCOUNT_NAME):
		return errors.New("approve setup using the same Windows account, or have an administrator install the VM host manually")
	case uint32(windows.ERROR_FILE_NOT_FOUND):
		return errors.New("no compatible protected Windows image found. Stage a trusted factory disk.vhdx and manifest.json together under %ProgramFiles%\\bivouac\\vmhost\\incoming")
	case uint32(windows.ERROR_INVALID_DATA):
		return errors.New("failed to import Windows image. Check protected permissions, factory manifest, disk integrity and space for a second copy")
	default:
		if operation == installHost {
			return errors.New("failed to install VM host. Check for existing files and a single compatible image in the protected images directory")
		}
		return errors.New("failed to repair Windows prerequisites. Run bivouac setup --plan and check Windows servicing status")
	}
}
