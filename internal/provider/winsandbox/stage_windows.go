package winsandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/runner"
	"golang.org/x/sys/windows"
)

// Mapped files must inherit a private ACL from the moment they are created.
func freshPrivateDir(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	return windows.CreateDirectory(ptr, &sa)
}

// Bootstrap runs once through wsb exec as SYSTEM. Task Scheduler owns the
// interactive listener independently of the short-lived exec process.
func Bootstrap(ctx context.Context) error {
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(exe, inputCLI) {
		return bootstrapFailure(10)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return bootstrapFailure(11)
	}
	if err := prepareRunner(ctx, inputDir, filepath.Dir(guestCLI), `C:\actions-runner`); err != nil {
		if runner.IsInvalid(err) {
			return bootstrapFailure(invalidRunnerCode)
		}
		return bootstrapFailure(12)
	}
	cmd := exec.CommandContext(ctx, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command", registerListener)
	if err := cmd.Run(); err != nil {
		// The task can exit before the first scheduler poll.
		if _, err := os.Stat(filepath.Join(receiptDir, "runner.invalid")); err == nil {
			return bootstrapFailure(invalidRunnerCode)
		}
		if code := cmd.ProcessState.ExitCode(); code >= 14 && code <= 16 {
			return bootstrapFailure(code)
		}
		return bootstrapFailure(13)
	}
	return nil
}

const registerListener = `
$ErrorActionPreference = 'Stop'
$name = 'bivouac-sandbox-listener'
$exe = 'C:\Program Files\Bivouac\bivouac.exe'
$action = New-ScheduledTaskAction -Execute $exe -Argument 'guest sandbox listen'
$principal = New-ScheduledTaskPrincipal -UserId 'WDAGUtilityAccount' -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -Principal $principal -Action $action -Settings $settings | Out-Null
$task = Get-ScheduledTask -TaskName $name -TaskPath '\'
$account = ([Security.Principal.NTAccount]::new('WDAGUtilityAccount')).Translate([Security.Principal.SecurityIdentifier]).Value
$registered = $task.Principal.UserId
if ($registered -ne $account) {
    $registered = ([Security.Principal.NTAccount]::new($registered)).Translate([Security.Principal.SecurityIdentifier]).Value
}
if ($registered -ne $account -or
    $task.Principal.LogonType -ne 'Interactive' -or $task.Principal.RunLevel -ne 'Highest' -or
    $task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $exe -or
    $task.Actions[0].Arguments -cne 'guest sandbox listen') { exit 14 }
Start-ScheduledTask -TaskName $name
$deadline = [DateTime]::UtcNow.AddSeconds(15)
do {
    Start-Sleep -Milliseconds 200
    if (Test-Path -LiteralPath 'C:\ProgramData\Bivouac\Delivery\failed') { exit 16 }
    if (Test-Path -LiteralPath 'C:\ProgramData\Bivouac\Delivery\runner.invalid') { exit 16 }
    if ((Get-ScheduledTask -TaskName $name -TaskPath '\').State -eq 'Running') { exit 0 }
} while ([DateTime]::UtcNow -lt $deadline)
if ((Get-ScheduledTaskInfo -TaskName $name).LastTaskResult -eq 1) { exit 16 }
exit 15
`
