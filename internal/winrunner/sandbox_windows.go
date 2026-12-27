package winrunner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/provider"
	"golang.org/x/sys/windows"
)

const sandboxRunnerDir = `C:\actions-runner`
const sandboxBinary = `C:\Program Files\Bivouac\bivouac.exe`
const sandboxJobHook = `$ErrorActionPreference='Stop'
& 'C:\Program Files\Bivouac\bivouac.exe' guest windows sandbox-hook
if($LASTEXITCODE -ne 0){throw 'Guest job identity capture failed'}
`
const sandboxCompletedHook = `& 'C:\Program Files\Bivouac\bivouac.exe' guest windows sandbox-hook-completed
exit 0
`

func sandboxInstalled() bool {
	self, err := os.Executable()
	return err == nil && strings.EqualFold(self, sandboxBinary)
}

// Sandbox uses an active RDP desktop, which need not own the console.
func sandboxDesktop() error {
	var session uint32
	if !sandboxInstalled() || windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session) != nil || session == 0 {
		return errors.New("sandbox requires the installed interactive task")
	}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || !token.IsElevated() {
		return errors.New("sandbox task requires elevation")
	}
	expected, _, kind, err := windows.LookupSID("", "WDAGUtilityAccount")
	if err != nil || kind != windows.SidTypeUser || !user.User.Sid.Equals(expected) {
		return errors.New("unexpected Sandbox task account")
	}
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count); err != nil || sessions == nil {
		return errors.New("sandbox session unavailable")
	}
	// #nosec G103 -- Free the WTS-owned session array after inspection.
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))
	// #nosec G103 -- WTS returns count entries, valid until WTSFreeMemory above.
	if !sandboxActive(session, unsafe.Slice(sessions, count)) || !defaultWindowStation() {
		return errors.New("sandbox needs an active WinSta0 desktop")
	}
	return nil
}

func sandboxActive(id uint32, sessions []windows.WTS_SESSION_INFO) bool {
	for _, s := range sessions {
		if id != 0 && s.SessionID == id && s.State == windows.WTSActive {
			return true
		}
	}
	return false
}

func SandboxReady() error {
	if err := sandboxDesktop(); err != nil {
		return err
	}
	if err := os.MkdirAll(guestBase, 0700); err != nil {
		return err
	}
	for _, file := range []string{".runner", ".credentials", ".credentials_rsaparams"} {
		if _, err := os.Lstat(filepath.Join(sandboxRunnerDir, file)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("sandbox requires an unconfigured runner")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sandboxRunnerDir, "bin", "Runner.Listener.exe"), "--version")
	cmd.Dir = sandboxRunnerDir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if cmd.Run() != nil {
		return errors.New("sandbox listener check failed")
	}
	return nil
}

// SandboxGPU checks the same desktop and hardware device as the listener.
func SandboxGPU() bool {
	return sandboxDesktop() == nil && hardwareD3D12() == nil
}

func RunSandbox(ctx context.Context, jit []byte) error {
	return runSandbox(ctx, jit, false)
}

// ProbeSandbox verifies the listener launch environment and exit reporting
// without supplying a registration or asking the listener to accept jobs.
func ProbeSandbox(ctx context.Context) error {
	return runSandbox(ctx, []byte{}, true)
}

func runSandbox(ctx context.Context, jit []byte, versionOnly bool) error {
	defer clear(jit)
	if err := sandboxDesktop(); err != nil {
		return err
	}
	root, err := os.OpenRoot(guestBase)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := createRecord(root, "sandbox.run", false); err != nil {
		return err
	}
	if (!versionOnly && len(jit) == 0) || len(jit) > 128<<10 {
		err = errors.New("invalid Sandbox JIT input")
	} else if err = ctx.Err(); err == nil {
		err = guestListener(ctx, Config{RunnerDir: sandboxRunnerDir}, listenerOptions{
			base: guestBase, desktop: sandboxDesktop, sandboxJIT: jit, versionOnly: versionOnly,
			cancel: func() error { return errors.New("sandbox launch cancelled") },
		})
	}
	if err != nil {
		return errors.Join(err, writeGuestJSON("runner.exit", map[string]int{"code": 1}))
	}
	return nil
}

func sandboxSystem() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) && sandboxInstalled()
}

func SandboxStatus() (provider.RunnerStatus, error) {
	if !sandboxSystem() {
		return provider.RunnerStatus{}, errors.New("sandbox control requires SYSTEM")
	}
	s, err := guestRunnerStatus(Config{RunnerDir: sandboxRunnerDir})
	if err == nil && s.State == provider.RunnerAbsent {
		if _, e := os.Stat(filepath.Join(guestBase, "sandbox.run")); e == nil {
			s.State = provider.RunnerStarting
		} else if !errors.Is(e, os.ErrNotExist) {
			return s, e
		}
	}
	return s, err
}

// SYSTEM cannot attach to the interactive console. The task delivers the
// cancellation in-session and rechecks the recorded listener identity.
func StopSandbox(ctx context.Context) error {
	if !sandboxSystem() {
		return errors.New("sandbox control requires SYSTEM")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(guestBase)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return createRecord(root, "cancelled", true)
}

func waitSandbox(ctx context.Context, root *os.Root, cmd *exec.Cmd, cfg Config) error {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			return <-done
		case <-tick.C:
			cancelled, err := guestFileExists(root, "cancelled")
			if err == nil && !cancelled {
				continue
			}
			if err != nil || signalListener(cfg) != nil {
				_ = cmd.Process.Kill()
				return <-done
			}
			timer := time.NewTimer(20 * time.Second)
			defer timer.Stop()
			select {
			case err := <-done:
				return err
			case <-timer.C:
			case <-ctx.Done():
			}
			_ = cmd.Process.Kill()
			return <-done
		}
	}
}
