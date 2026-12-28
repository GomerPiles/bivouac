package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/install"
	"github.com/GomerPiles/bivouac/internal/state"
	"golang.org/x/sys/windows"
)

const lifecycleHelp = `Windows background manager (Bivouac only, never shuts down the PC):
  start             wait for any shutdown, then start or resume accepting jobs
  shutdown          finish jobs and exit, waiting without a time limit
  shutdown --force  cancel active jobs, clean up owned guests and exit
  restart           finish jobs, exit and start again

`

type backgroundLaunch func(context.Context) error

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
		cmd := exec.Command(exe, "run")
		cmd.Dir = filepath.Dir(exe)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}, nil
}

func (e env) lifecycle(ctx context.Context, cmd string, args []string) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Print(lifecycleHelp)
		return nil
	}
	force := cmd == "shutdown" && len(args) == 1 && args[0] == "--force"
	if !force && len(args) != 0 {
		return errUsage
	}
	if err := e.layout.Ensure(); err != nil {
		return err
	}
	return e.manage(ctx, cmd, force, e.prepareLaunch)
}

func waitingForCommand() {
	fmt.Println("Waiting for the previous Bivouac command to finish...")
}

// Non-waiting commands serialize publication too. Never undo an exit already
// in progress, even if the CLI that requested it has gone away.
func (e env) recordMode(ctx context.Context, mode control.Mode) error {
	lock, err := e.files.AcquireLifecycle(ctx, false, waitingForCommand)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	if mode != control.ModeOff {
		if err := e.waitForExit(ctx); err != nil {
			return err
		}
		if err := e.checkForce(); err != nil {
			return err
		}
	}
	return e.publishMode(ctx, mode, false)
}

func (e env) checkForce() error {
	pending, err := e.files.ForceRequested()
	if err != nil {
		return err
	}
	if pending {
		return errors.New("command superseded by forced shutdown")
	}
	return nil
}

func (e env) manage(ctx context.Context, cmd string, force bool, prepare func(context.Context) (backgroundLaunch, error)) error {
	start := cmd == "start" || cmd == "on"
	restart := cmd == "restart"
	shutdown := cmd == "shutdown" || cmd == "off" || restart
	if force {
		signal, err := e.files.RequestForce(ctx, waitingForCommand)
		if err != nil {
			return err
		}
		defer func() { _ = signal.Release() }()
		fmt.Println("Requesting cancellation and cleanup of owned guests...")
	}
	queued := false
	lock, err := e.files.AcquireLifecycle(ctx, force, func() {
		queued = true
		waitingForCommand()
	})
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	if err := e.waitForExit(ctx); err != nil {
		return err
	}
	alive, err := e.files.Locked()
	if err != nil {
		return err
	}
	if queued && !alive && (start || restart) {
		mode, err := e.files.ReadMode()
		if err != nil {
			return err
		}
		if mode == control.ModeOff {
			if err := e.checkStopped(); err != nil {
				return err
			}
		}
	}
	if !alive && !start {
		kept, err := e.retained()
		if err != nil {
			return err
		}
		if !kept {
			switch {
			case restart:
				start = true
			case shutdown:
				return e.publishMode(ctx, control.ModeOff, false)
			default:
				return e.publishMode(ctx, control.Mode(cmd), false)
			}
		}
	}
	// Check that a replacement can start before stopping a working manager.
	var launch backgroundLaunch
	if restart || !alive {
		launch, err = prepare(ctx)
		if err != nil {
			return err
		}
	}
	if start {
		return e.requestMode(ctx, control.ModeOn, launch)
	}
	var recovery backgroundLaunch
	if !alive {
		recovery = launch
	}
	if !shutdown {
		return e.requestMode(ctx, control.Mode(cmd), recovery)
	}
	if err := e.requestMode(ctx, control.ModeOff, recovery); err != nil || !restart {
		return err
	}
	return e.requestMode(ctx, control.ModeOn, launch)
}

func (e env) waitForExit(ctx context.Context) error {
	mode, err := e.files.ReadMode()
	if err != nil || mode != control.ModeOff {
		return err
	}
	pid, err := e.files.ReadPID()
	if err != nil {
		return err
	}
	alive, err := e.files.Locked()
	if err != nil || !alive {
		return err
	}
	fmt.Println("Waiting for Bivouac to finish shutting down...")
	return e.awaitMode(ctx, control.ModeOff, time.Time{}, false, pid)
}

func (e env) checkStopped() error {
	kept, err := e.retained()
	if err != nil {
		return err
	}
	if kept {
		return errors.New("manager exited with retained guest records. Check bivouac status before restarting")
	}
	return nil
}

// A missing daemon can leave guests behind. Only the manager may reconcile
// their ownership and tear them down.
func (e env) retained() (bool, error) {
	b, err := state.ReadFile(filepath.Join(e.files.Dir, "instances.json"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	var f state.File
	if err != nil || json.Unmarshal(b, &f) != nil || f.ControllerID == "" {
		return false, errors.New("cannot verify existing guest records")
	}
	return len(f.Instances) > 0, nil
}

func (e env) requestMode(ctx context.Context, mode control.Mode, launch backgroundLaunch) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	requested := time.Now()
	if mode != control.ModeOff {
		if err := e.checkForce(); err != nil {
			return err
		}
	}
	if err := e.files.WriteMode(mode); err != nil {
		return err
	}
	switch mode {
	case control.ModeOn:
		fmt.Println("Starting Bivouac...")
	case control.ModeOff:
		fmt.Println("Finishing jobs and stopping Bivouac...")
	case control.ModeStop:
		fmt.Println("Cancelling jobs and cleaning up owned guests...")
	case control.ModeDrain:
		fmt.Println("Finishing jobs before going idle...")
	}
	if launch != nil {
		if err := launch(ctx); err != nil {
			return fmt.Errorf("mode %s saved but manager launch failed: %w", mode, err)
		}
	}
	return e.awaitMode(ctx, mode, requested, launch != nil, 0)
}

func (e env) awaitMode(ctx context.Context, mode control.Mode, requested time.Time, launching bool, exitingPID int) error {
	observed := time.Now()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		if mode != control.ModeOff {
			if err := e.checkForce(); err != nil {
				return err
			}
		}
		current, err := e.files.ReadMode()
		if err != nil {
			return err
		}
		if current != mode {
			return fmt.Errorf("another command changed the manager mode to %s", current)
		}
		alive, err := e.files.Locked()
		if err != nil {
			return err
		}
		s, err := e.files.ReadStatus()
		if err != nil {
			return err
		}
		fresh := s != nil && !s.UpdatedAt.Before(requested)
		if requested.IsZero() && fresh {
			fresh = (exitingPID > 0 && s.PID == exitingPID) || (exitingPID == 0 && !s.UpdatedAt.Before(observed))
		}
		if fresh && (!requested.IsZero() || !alive) && strings.HasPrefix(s.Phase, "error:") {
			return errors.New(s.Phase)
		}
		if !alive && fresh && mode == control.ModeOff && s.Mode == mode && s.Phase == "exiting" {
			if err := e.checkStopped(); err != nil {
				return err
			}
			fmt.Println("Bivouac stopped.")
			return nil
		}
		if alive {
			launching = false
			if fresh && s.Mode == mode && mode != control.ModeOff {
				pid, err := e.files.ReadPID()
				if err != nil {
					return err
				}
				if pid == 0 || pid != s.PID {
					return errors.New("manager identity changed. Check bivouac status")
				}
				if mode == control.ModeOn && (s.Phase == "polling" || s.Phase == "maintaining idle pool") {
					fmt.Println("Bivouac is on.")
					return nil
				}
				if (mode == control.ModeDrain || mode == control.ModeStop) && s.Phase == "idle" {
					return nil
				}
			}
		} else if !launching {
			return errors.New("manager exited unexpectedly. Check bivouac status")
		}
		if (launching || mode == control.ModeOn) && time.Since(requested) > 5*time.Minute {
			return errors.New("manager startup not confirmed. Check bivouac status")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
