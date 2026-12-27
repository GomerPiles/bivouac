package setup

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

const (
	installOpenSSH       = "Install OpenSSH Client"
	enableVirtualization = "Enable Hyper-V and Windows Hypervisor Platform"
	enableSandbox        = "Enable Windows Sandbox"
)

func SandboxCheck(available bool) Check {
	if !available {
		return Check{Name: "Sandbox", Blocked: true, repair: enableSandbox, Detail: "enable Windows Sandbox, update it in Microsoft Store and check the wsb.exe alias"}
	}
	return Check{Name: "Sandbox", Detail: "Windows Sandbox CLI available"}
}

// Repairs lists only changes setup can make. Leave firmware and driver changes to the owner.
func Repairs(checks []Check) []string {
	if ManualPrerequisite(checks) != nil {
		return nil
	}
	var steps []string
	for _, step := range []string{installOpenSSH, enableVirtualization, enableSandbox, "Start hns", "Start vmcompute"} {
		for _, check := range checks {
			if check.Blocked && check.repair == step {
				steps = append(steps, step)
				break
			}
		}
	}
	return steps
}

// Repair recomputes the plan in the elevated process. Never accept commands or paths from the caller.
func Repair(ctx context.Context, sandbox bool) (bool, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return false, errors.New("administrator privileges required to repair Windows prerequisites")
	}
	return repair(ctx, Preflight, systemCommand, sandbox)
}

type commandRunner func(ctx context.Context, exe string, args ...string) (int, error)

func repair(ctx context.Context, inspect func() []Check, run commandRunner, sandbox bool) (bool, error) {
	checks := inspect()
	if err := ManualPrerequisite(checks); err != nil {
		return false, err
	}
	// Only the ordinary account may execute its per-user wsb.exe alias.
	// The approved child enables the feature and leaves CLI verification to the parent.
	if sandbox {
		checks = append(checks, SandboxCheck(false))
	}
	for _, step := range Repairs(checks) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		var code int
		var err error
		switch step {
		case installOpenSSH:
			code, err = run(ctx, "dism.exe", "/Online", "/Quiet", "/NoRestart", "/Add-Capability", "/CapabilityName:OpenSSH.Client~~~~0.0.1.0")
		case enableVirtualization:
			args := []string{"/Online", "/Quiet", "/NoRestart", "/Enable-Feature", "/All", "/FeatureName:Microsoft-Hyper-V", "/FeatureName:HypervisorPlatform"}
			if sandbox {
				args = append(args, "/FeatureName:Containers-DisposableClientVM")
				sandbox = false
			}
			code, err = run(ctx, "dism.exe", args...)
		case enableSandbox:
			if !sandbox {
				continue
			}
			code, err = run(ctx, "dism.exe", "/Online", "/Quiet", "/NoRestart", "/Enable-Feature", "/All", "/FeatureName:Containers-DisposableClientVM")
		case "Start hns", "Start vmcompute":
			name := "hns"
			if step == "Start vmcompute" {
				name = "vmcompute"
			}
			code, err = run(ctx, "sc.exe", "start", name)
			if err == nil && (code == 0 || code == int(windows.ERROR_SERVICE_ALREADY_RUNNING)) {
				if err := waitRunning(ctx, name, inspect); err != nil {
					return false, err
				}
				continue
			}
		}
		if err != nil {
			return false, fmt.Errorf("%s failed: %w", step, err)
		}
		if code == int(windows.ERROR_SUCCESS_REBOOT_REQUIRED) {
			return true, nil
		}
		if code != 0 {
			return false, fmt.Errorf("%s failed with Windows exit code %d", step, code)
		}
	}
	checks = inspect()
	if err := ManualPrerequisite(checks); err != nil {
		return false, err
	}
	if steps := Repairs(checks); len(steps) > 0 {
		return false, fmt.Errorf("prerequisite still pending after repair: %s. Check Windows features and restart if needed", steps[0])
	}
	return false, nil
}

func waitRunning(ctx context.Context, name string, inspect func() []Check) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		for _, check := range inspect() {
			if check.Name == name && !check.Blocked {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s: %w", name, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func systemCommand(ctx context.Context, exe string, args ...string) (int, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return 0, errors.New("cannot resolve Windows system directory")
	}
	// #nosec G702 -- Only the fixed DISM and service operations above reach this call.
	cmd := exec.CommandContext(ctx, filepath.Join(system, exe), args...)
	cmd.Dir = system
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return 0, errors.New("cannot run Windows servicing command")
		}
		return exit.ExitCode(), nil
	}
	return 0, nil
}
