package setup

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestRepairPlan(t *testing.T) {
	checks := []Check{
		hypervisorCheck(false, true),
		describeService("vmcompute", 0, windows.ERROR_SERVICE_DOES_NOT_EXIST),
		describeService("hns", 0, windows.ERROR_ACCESS_DENIED),
		sshCheck(false),
		gpuCheck(0, errors.New("unavailable")),
	}
	if got := Repairs(checks); !slices.Equal(got, []string{installOpenSSH, enableVirtualization}) {
		t.Fatalf("repairs = %v", got)
	}
	var commands [][]string
	run := func(_ context.Context, exe string, args ...string) (int, error) {
		commands = append(commands, append([]string{exe}, args...))
		if len(commands) == 2 {
			return int(windows.ERROR_SUCCESS_REBOOT_REQUIRED), nil
		}
		return 0, nil
	}
	reboot, err := repair(t.Context(), func() []Check { return checks }, run, false)
	if err != nil || !reboot || len(commands) != 2 {
		t.Fatalf("reboot=%t commands=%v err=%v", reboot, commands, err)
	}
	for _, command := range commands {
		if command[0] != "dism.exe" || !slices.Contains(command, "/NoRestart") || !slices.Contains(command, "/Online") {
			t.Fatalf("unsafe command %v", command)
		}
	}
	if !slices.Contains(commands[0], "/CapabilityName:OpenSSH.Client~~~~0.0.1.0") ||
		!slices.Contains(commands[1], "/FeatureName:Microsoft-Hyper-V") ||
		!slices.Contains(commands[1], "/FeatureName:HypervisorPlatform") {
		t.Fatalf("wrong components %v", commands)
	}
}

func TestRepairServicesAndRepeat(t *testing.T) {
	checks := []Check{
		describeService("vmcompute", windows.SERVICE_STOPPED, nil),
		describeService("hns", windows.SERVICE_STOPPED, nil),
	}
	var started []string
	run := func(_ context.Context, exe string, args ...string) (int, error) {
		if exe != "sc.exe" || len(args) != 2 || args[0] != "start" {
			t.Fatalf("unexpected command %s %v", exe, args)
		}
		name := args[1]
		started = append(started, name)
		for i, check := range checks {
			if check.Name == name {
				checks[i] = describeService(name, windows.SERVICE_RUNNING, nil)
			}
		}
		if name == "vmcompute" {
			return int(windows.ERROR_SERVICE_ALREADY_RUNNING), nil
		}
		return 0, nil
	}
	for range 2 {
		if reboot, err := repair(t.Context(), func() []Check { return checks }, run, false); err != nil || reboot {
			t.Fatalf("reboot=%t err=%v", reboot, err)
		}
	}
	if !slices.Equal(started, []string{"hns", "vmcompute"}) {
		t.Fatalf("started %v", started)
	}
}

func TestRepairStopsOnFailureOrReboot(t *testing.T) {
	inspect := func() []Check { return []Check{sshCheck(false), hypervisorCheck(false, false)} }
	for _, code := range []int{5, int(windows.ERROR_SUCCESS_REBOOT_REQUIRED)} {
		calls := 0
		reboot, err := repair(t.Context(), inspect, func(context.Context, string, ...string) (int, error) {
			calls++
			return code, nil
		}, false)
		if calls != 1 || reboot != (code != 5) || (err != nil) != (code == 5) {
			t.Fatalf("code=%d calls=%d reboot=%t err=%v", code, calls, reboot, err)
		}
	}
}

func TestRepairRechecksPrerequisites(t *testing.T) {
	inspect := func() []Check { return []Check{sshCheck(false)} }
	run := func(context.Context, string, ...string) (int, error) { return 0, nil }
	if reboot, err := repair(t.Context(), inspect, run, false); reboot || err == nil || !strings.Contains(err.Error(), "still pending") {
		t.Fatalf("reboot=%t err=%v", reboot, err)
	}
}

func TestSandboxRequiresExplicitRepair(t *testing.T) {
	for _, sandbox := range []bool{false, true} {
		for _, hypervisor := range []bool{false, true} {
			var calls int
			inspect := func() []Check { return []Check{hypervisorCheck(hypervisor || calls > 0, true)} }
			run := func(_ context.Context, exe string, args ...string) (int, error) {
				calls++
				if exe != "dism.exe" || !slices.Contains(args, "/NoRestart") || slices.Contains(args, "/FeatureName:Containers-DisposableClientVM") != sandbox {
					t.Fatalf("unexpected repair %s %v", exe, args)
				}
				return 0, nil
			}
			if _, err := repair(t.Context(), inspect, run, sandbox); err != nil || (calls != 0) != (sandbox || !hypervisor) || calls > 1 {
				t.Fatalf("sandbox=%t hypervisor=%t calls=%d err=%v", sandbox, hypervisor, calls, err)
			}
		}
	}
}
