//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/winhost"
	"golang.org/x/sys/windows"
)

func (w wizard) repair(ctx context.Context, guests setup.WindowsGuests, checks []setup.Check, inspect func() []setup.Check) error {
	changes := setup.Repairs(checks)
	if len(changes) == 0 {
		return errors.New("resolve the marked prerequisites and run setup again")
	}
	if _, err := fmt.Fprintln(w.out, "Proposed Windows changes\n  "+strings.Join(changes, "\n  ")); err != nil {
		return err
	}
	answer, err := w.confirm("", "Apply these changes with administrator approval? Windows will not restart automatically.", false)
	if err != nil || !answer {
		return errors.New("skipped prerequisite repair")
	}
	operation := repairWindows
	for _, c := range checks {
		if c.Blocked && c.Name == "Sandbox" {
			operation = repairSandbox
		}
	}
	scope := guests.Windows
	if guests.Linux {
		if scope == "" {
			scope = "linux"
		} else {
			scope += "+linux"
		}
	}
	if err = elevateSetup(ctx, operation, scope); err != nil {
		return err
	}
	if showChecks(w.out, inspect()) {
		return errors.New("resolve the remaining prerequisites and run setup again")
	}
	return nil
}

const (
	repairWindows               = "--repair-windows"
	repairSandbox               = "--repair-sandbox"
	installHost                 = "--install-host"
	noHCSImage    guestTaskExit = 0x12010001 // ERROR_FILE_NOT_FOUND collides with CLI usage.
)

func repairGuests(operation, scope string) (setup.WindowsGuests, error) {
	var guests setup.WindowsGuests
	switch scope {
	case "hcs", "sandbox", "hcs+linux", "sandbox+linux":
		guests.Windows, _, guests.Linux = strings.Cut(scope, "+")
	case "linux":
		guests.Linux = true
	default:
		return guests, errUsage
	}
	if operation == repairSandbox && guests.Windows != "sandbox" {
		return guests, errUsage
	}
	return guests, nil
}

func setupAdmin(ctx context.Context, args []string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("start bivouac setup normally to request administrator approval")
	}
	switch {
	case len(args) == 2 && (args[0] == repairWindows || args[0] == repairSandbox):
		guests, err := repairGuests(args[0], args[1])
		if err != nil {
			return err
		}
		reboot, err := guests.Repair(ctx, args[0] == repairSandbox)
		if err != nil {
			return err
		}
		if reboot {
			return guestTaskExit(windows.ERROR_SUCCESS_REBOOT_REQUIRED)
		}
		return nil
	case (len(args) == 2 || len(args) == 3) && args[0] == installHost:
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return err
		}
		// Elevation under another account must never grant that account access
		// or accept a caller-selected SID for the service.
		if user.User.Sid.String() != args[1] {
			return guestTaskExit(windows.ERROR_INVALID_ACCOUNT_NAME)
		}
		var source string
		if len(args) == 3 {
			source = args[2]
			if source == "" {
				return errUsage
			}
		}
		return installSetupHost(ctx, user.User.Sid.String(), source)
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

func elevateSetup(ctx context.Context, operation, source string) error {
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
		if source != "" {
			args = append(args, source)
		}
	case repairWindows, repairSandbox:
		if _, err := repairGuests(operation, source); err != nil {
			return err
		}
		args = append(args, source)
	default:
		return errUsage
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := winhost.CheckElevationSource(exe); err != nil {
		return fmt.Errorf("extract a fresh copy into a private local folder such as %%LOCALAPPDATA%%\\bivouac-bin before approving administrator changes: %w", err)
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
	if info.Verb, err = windows.UTF16PtrFromString("runas"); err != nil {
		return err
	}
	if info.File, err = windows.UTF16PtrFromString(exe); err != nil {
		return err
	}
	if info.Directory, err = windows.UTF16PtrFromString(system); err != nil {
		return err
	}
	if info.Parameters, err = windows.UTF16PtrFromString(windows.ComposeCommandLine(args)); err != nil {
		return err
	}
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
	if code == 0 {
		return ctx.Err()
	}
	return setupAdminError(operation, code)
}

func setupAdminError(operation string, code uint32) error {
	if operation != installHost {
		if code == uint32(windows.ERROR_SUCCESS_REBOOT_REQUIRED) {
			return errors.New("restart the PC and run bivouac setup again")
		}
		return errors.New("failed to repair Windows prerequisites. Run bivouac setup --plan and check Windows servicing status")
	}
	switch code {
	case uint32(windows.ERROR_INVALID_ACCOUNT_NAME):
		return errors.New("approve setup using the same Windows account, or have an administrator install the VM host manually")
	case uint32(noHCSImage):
		return errors.New(hcsImageHelp)
	case uint32(windows.ERROR_MORE_DATA):
		return errors.New("multiple compatible Windows images. Select a protected build directory with --hcs-image-dir")
	case uint32(windows.ERROR_BAD_FORMAT):
		return errors.New("cannot validate the Windows image. Check administrator protection, disk.vhdx and the matching factory manifest.json")
	case uint32(windows.ERROR_INVALID_DATA):
		return errors.New("failed to import Windows image. Check protected permissions, factory manifest, disk integrity and space for a second copy")
	default:
		return errors.New("failed to install VM host. Check for existing files and a single compatible image in the protected images directory")
	}
}
