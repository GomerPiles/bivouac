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
		hypervisorCheck(whpInactive, false, true),
		WindowsGuests{Windows: "hcs"}.describeService("vmcompute", 0, windows.ERROR_SERVICE_DOES_NOT_EXIST),
		WindowsGuests{Windows: "hcs"}.describeService("hns", 0, windows.ERROR_ACCESS_DENIED),
		sshCheck(false),
		gpuCheck(0, errors.New("unavailable")),
	}
	if got := Repairs(checks); !slices.Equal(got, []string{installOpenSSH, enableWHP, enableHyperV}) {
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

func TestFirmwareBlockPrecedesAllRepairs(t *testing.T) {
	for _, platform := range []whpStatus{whpInactive, whpUnavailable} {
		checks := []Check{
			sshCheck(false),
			hypervisorCheck(platform, false, false),
			WindowsGuests{Windows: "hcs"}.describeService("vmcompute", 0, windows.ERROR_SERVICE_DOES_NOT_EXIST),
			SandboxCheck(false),
		}
		err := ManualPrerequisite(checks)
		if err == nil || !strings.Contains(err.Error(), "SVM") || !strings.Contains(err.Error(), "VT-x") || !strings.Contains(err.Error(), "UEFI") {
			t.Fatalf("missing firmware guidance: %v", err)
		}
		if steps := Repairs(checks); len(steps) != 0 {
			t.Fatalf("unexpected repairs: %v", steps)
		}
		run := func(context.Context, string, ...string) (int, error) {
			t.Fatal("ran an elevated command despite missing virtualization")
			return 0, nil
		}
		if reboot, err := repair(t.Context(), func() []Check { return checks }, run, true); reboot || err == nil {
			t.Fatalf("firmware block ignored: reboot=%t err=%v", reboot, err)
		}
	}
}

func TestHypervisorOverridesMissingFirmwareSignal(t *testing.T) {
	for _, platform := range []whpStatus{whpInactive, whpUnavailable, whpActive} {
		check := hypervisorCheck(platform, true, false)
		checks := []Check{check}
		if ManualPrerequisite(checks) != nil || strings.Contains(check.Detail, "BIOS") {
			t.Fatalf("misdiagnosed firmware: %v", check)
		}
		if wantRepair := platform != whpActive; wantRepair != slices.Contains(Repairs(checks), enableWHP) {
			t.Fatalf("unexpected platform repair plan: %v", check)
		}
	}
}

func TestRepairServicesAndRepeat(t *testing.T) {
	checks := []Check{
		WindowsGuests{Windows: "hcs"}.describeService("vmcompute", windows.SERVICE_STOPPED, nil),
		WindowsGuests{Windows: "hcs"}.describeService("vmms", windows.SERVICE_STOPPED, nil),
		WindowsGuests{Windows: "hcs"}.describeService("hns", windows.SERVICE_STOPPED, nil),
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
				checks[i] = WindowsGuests{Windows: "hcs"}.describeService(name, windows.SERVICE_RUNNING, nil)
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
	if !slices.Equal(started, []string{"hns", "vmcompute", "vmms"}) {
		t.Fatalf("started %v", started)
	}
}

func TestRepairStopsOnFailureOrReboot(t *testing.T) {
	inspect := func() []Check { return []Check{sshCheck(false), hypervisorCheck(whpUnavailable, false, true)} }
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
			inspect := func() []Check {
				platform := whpInactive
				if hypervisor || calls > 0 {
					platform = whpActive
				}
				return []Check{hypervisorCheck(platform, false, true)}
			}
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

func TestLinuxOnlyFeatureRepair(t *testing.T) {
	inspect := func() []Check { return []Check{{Blocked: true, repair: enableWHP}} }
	run := func(_ context.Context, exe string, args ...string) (int, error) {
		if exe != "dism.exe" || !slices.Equal(args, []string{"/Online", "/Quiet", "/NoRestart", "/Enable-Feature", "/All", "/FeatureName:HypervisorPlatform"}) {
			t.Fatal(exe, args)
		}
		return int(windows.ERROR_SUCCESS_REBOOT_REQUIRED), nil
	}
	if reboot, err := repair(t.Context(), inspect, run, false); err != nil || !reboot {
		t.Fatal(err)
	}
}
func TestSelectedFeatureRepairs(t *testing.T) {
	const sandbox = "/FeatureName:Containers-DisposableClientVM"
	const whp = "/FeatureName:HypervisorPlatform"
	const hyperV = "/FeatureName:Microsoft-Hyper-V"
	for _, tc := range []struct {
		g    WindowsGuests
		want []string
	}{
		{WindowsGuests{Windows: "sandbox"}, []string{sandbox}},
		{WindowsGuests{Windows: "hcs"}, []string{hyperV}},
		{WindowsGuests{Linux: true}, []string{whp}},
		{WindowsGuests{Windows: "sandbox", Linux: true}, []string{whp, sandbox}},
		{WindowsGuests{Windows: "hcs", Linux: true}, []string{whp, hyperV}},
	} {
		g := tc.g
		status := func() whpStatus {
			if !g.Linux {
				t.Fatal("queried WHP for Windows-only setup")
			}
			return whpUnavailable
		}
		signature := func() uint32 { return 0x31237648 }
		if c := g.platformCheck(status, true, false, signature); c.Blocked != g.Linux {
			t.Fatal(g, c)
		}
		inspect := func() []Check {
			checks := []Check{g.platformCheck(status, false, true, signature)}
			if g.Windows != "" {
				checks = append(checks, g.describeService("vmcompute", 0, windows.ERROR_SERVICE_DOES_NOT_EXIST))
			}
			return checks
		}
		run := func(_ context.Context, exe string, args ...string) (int, error) {
			if exe != "dism.exe" || !slices.Equal(args[5:], tc.want) {
				t.Fatal(g, args)
			}
			return int(windows.ERROR_SUCCESS_REBOOT_REQUIRED), nil
		}
		if reboot, err := repair(t.Context(), inspect, run, false); err != nil || !reboot {
			t.Fatal(g, err)
		}
	}
}
