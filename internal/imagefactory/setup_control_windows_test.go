//go:build windows

package imagefactory

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestGuestSetupBootNonce(t *testing.T) {
	// Exercise the real volatile-key helper in a unique per-user test key.
	// Removing that test key simulates the loss of volatile state on restart.
	journal := strings.ReplaceAll(setupJournal, "LocalMachine.CreateSubKey('SOFTWARE\\BivouacImageBoot',", "CurrentUser.CreateSubKey($testKey,")
	out := runTestPS(t, "$ErrorActionPreference='Stop'\n"+journal+`
$testKey='SOFTWARE\BivouacFixture-'+[Guid]::NewGuid().ToString('N')
try {
 $first=Get-SetupBoot
 $second=Get-SetupBoot
 $key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($testKey,$true)
 try {
  try {
   $child=$key.CreateSubKey('NonvolatileProbe',[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,[Microsoft.Win32.RegistryOptions]::None)
   $child.Dispose()
   $key.DeleteSubKey('NonvolatileProbe')
   throw 'boot nonce key accepted a nonvolatile child'
  }catch{
   # ERROR_CHILD_MUST_BE_VOLATILE (1021).
   if(($_.Exception.GetBaseException().HResult -band 0xffff) -ne 1021){throw}
  }
 }finally{$key.Dispose()}
 [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($testKey)
 $nextBoot=Get-SetupBoot
 if($first -cne $second -or $first -ceq $nextBoot){throw 'unstable boot nonce'}
 [Console]::Out.Write('verified')
}finally{[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($testKey,$false)}
`, nil)
	if out != "verified" {
		t.Fatal("volatile boot nonce proof failed")
	}
}

func TestSetupControlActions(t *testing.T) {
	const journalPath = `'C:\ProgramData\Bivouac\Image\setup-journal.json'`
	base := setupCheckpoint{Phase: "firstlogon", Boot: fixtureFirstLogonBoot, SpecializeBoot: fixtureSpecializeBoot, Steps: map[string]int64{"specialize": 5, "firstlogon": 15}}
	base.Phase = "tools"
	policy := base
	policy.Phase = "policy"
	pending := base
	pending.RebootFrom, pending.Reboots = base.Boot, 1
	before := uint32(3)
	pending.ServicingBefore = &before
	corrupt := pending
	corrupt.RebootFrom = fixtureSpecializeBoot
	settled := pending
	settled.Phase, settled.Boot = "settle-reboot", fixtureSettledBoot
	quiescent := settled
	quiescent.Phase = "quiescence"
	sanitized := settled
	sanitized.Phase = "sanitize"

	for _, tc := range []struct {
		name, action, boot, requestedBoot, phase, ack string
		checkpoint                                    setupCheckpoint
		mask                                          uint32
		exit, calls                                   int
		installerExit                                 int
	}{
		{name: "boot reads nonce without journal", action: "boot", boot: base.Boot, checkpoint: pending, ack: base.Boot},
		{name: "reboot requires tools", action: "reboot", boot: base.Boot, requestedBoot: base.Boot, checkpoint: policy, exit: 18},
		{name: "empty tools checkpoint", action: "tools", boot: base.Boot, requestedBoot: base.Boot, checkpoint: policy, phase: "tools"},
		{name: "installer requests reboot", action: "install-tool", boot: base.Boot, requestedBoot: base.Boot, checkpoint: policy, installerExit: 3010, calls: 1},
		{name: "installer initiated reboot fails", action: "install-tool", boot: base.Boot, requestedBoot: base.Boot, checkpoint: policy, installerExit: 1641, exit: 67, calls: 1},
		{name: "unrequested reboot", action: "settled", boot: settled.Boot, requestedBoot: settled.Boot, checkpoint: base, exit: 45},
		{name: "reboot intent and ack", action: "reboot", boot: base.Boot, requestedBoot: base.Boot, checkpoint: base, mask: 3, ack: "settle-reboot-scheduled", calls: 1},
		{name: "reboot bound", action: "reboot", boot: base.Boot, requestedBoot: base.Boot, checkpoint: pending, exit: 42},
		{name: "wrong reboot origin", action: "settled", boot: settled.Boot, requestedBoot: settled.Boot, checkpoint: corrupt, exit: 45},
		{name: "old boot refuses mutation", action: "settled", boot: base.Boot, requestedBoot: base.Boot, checkpoint: pending, exit: 45},
		{name: "another boot after proof", action: "settled", boot: strings.Repeat("4", 32), requestedBoot: settled.Boot, checkpoint: pending, exit: 45},
		{name: "servicing still pending", action: "settled", boot: settled.Boot, requestedBoot: settled.Boot, checkpoint: pending, mask: 2, exit: 46},
		{name: "new boot clears mask", action: "settled", boot: settled.Boot, requestedBoot: settled.Boot, phase: "settle-reboot", checkpoint: pending},
		{name: "validates same boot", action: "validated", boot: settled.Boot, requestedBoot: settled.Boot, phase: "validate", checkpoint: quiescent},
		{name: "validation rejects changed boot", action: "validated", boot: base.Boot, requestedBoot: settled.Boot, checkpoint: quiescent, exit: 40},
		{name: "shutdown ack", action: "shutdown", boot: settled.Boot, requestedBoot: settled.Boot, phase: "shutdown", checkpoint: sanitized, ack: "shutdown-scheduled", calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mocks := `
function Get-SetupBoot {return $fixture.boot}
function Require-FactoryAutologon($Data){}
function Install-FactoryTool($Tool){
 if($Tool.name -ne 'git'){throw 'unexpected installer'}
 [IO.File]::AppendAllText($fixture.calls,'1')
 return [int]$fixture.installer_exit
}
function Test-Path {
 param($LiteralPath)
 if($fixture.data.action -ceq 'boot' -and $LiteralPath -ceq $fixture.path){throw 'boot probe read the journal'}
 if($LiteralPath -like '*\Component Based Servicing\RebootPending'){return [bool]($fixture.mask -band 1)}
 if($LiteralPath -like '*\Auto Update\RebootRequired'){return [bool]($fixture.mask -band 2)}
 Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
function Invoke-ImageTool([string]$Path,[string[]]$Arguments){
 if($Path -notlike '*\shutdown.exe'){throw 'unexpected tool'}
 $want=if($fixture.data.action -eq 'reboot'){'/r /t 5 /d p:0:0'}else{'/s /t 5 /d p:0:0'}
 if(($Arguments -join ' ') -cne $want){throw 'unexpected tool arguments'}
 [IO.File]::AppendAllText($fixture.calls,'1')
 return 0
}
`
			control := strings.Replace(setupControl, "\ntry{\n $ErrorActionPreference", mocks+"\ntry{\n $ErrorActionPreference", 1)
			root := t.TempDir()
			journal, calls := filepath.Join(root, "setup-journal.json"), filepath.Join(root, "calls")
			initial, _ := json.Marshal(tc.checkpoint)
			if err := os.WriteFile(journal, initial, 0600); err != nil {
				t.Fatal(err)
			}
			request := setupControlRequest{Action: tc.action, Boot: tc.requestedBoot, ElapsedMS: 40}
			if tc.action == "install-tool" {
				request.Tool = &guestToolsPlan(selectedTools([]string{"git"}))[0]
			}
			input, _ := json.Marshal(map[string]any{
				"path": journal, "calls": calls,
				"boot": tc.boot, "mask": tc.mask, "installer_exit": tc.installerExit,
				"data": request,
			})
			script := `
$ErrorActionPreference='Stop'
$fixture=[Console]::In.ReadToEnd()|ConvertFrom-Json
$data=$fixture.data
$data.name=$env:COMPUTERNAME
$data.user=$env:USERNAME
` + strings.ReplaceAll(setupJournal, journalPath, "$fixture.path") + control
			path := filepath.Join(root, "control.ps1")
			if err := os.WriteFile(path, []byte(script), 0600); err != nil {
				t.Fatal(err)
			}
			system, err := windows.GetSystemDirectory()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
			cmd.Env = hostPowerShellEnvironment(system)
			cmd.Stdin = strings.NewReader(string(input))
			output, err := cmd.Output()
			var exit *exec.ExitError
			gotExit := 0
			if errors.As(err, &exit) {
				gotExit = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			callsMade, err := os.ReadFile(calls)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if gotExit != tc.exit || len(callsMade) != tc.calls {
				t.Fatalf("unexpected setup response: exit=%d tool_calls=%d", gotExit, len(callsMade))
			}
			body, err := os.ReadFile(journal)
			var cp setupCheckpoint
			if err != nil || json.Unmarshal(body, &cp) != nil {
				t.Fatal("fixture checkpoint unreadable")
			}
			reply := string(output)
			phase := tc.phase
			if phase == "" {
				phase = tc.checkpoint.Phase
			}
			if cp.Phase != phase {
				t.Fatal("unexpected checkpoint phase")
			}
			if tc.ack != "" && reply != tc.ack {
				t.Fatal("missing native action acknowledgement")
			}
			switch tc.name {
			case "reboot intent and ack":
				if cp.ServicingBefore == nil || *cp.ServicingBefore != 3 || cp.RebootFrom != tc.boot || cp.Reboots != 1 {
					t.Fatal("reboot intent or servicing mask missing")
				}
			case "installer requests reboot", "installer initiated reboot fails":
				if len(cp.ToolResults) != 1 || cp.ToolResults[0] != (toolOutcome{Name: "git", ExitCode: tc.installerExit, RebootRequested: true}) || int(cp.FailedStep) != tc.exit {
					t.Fatal("installer outcome missing from journal")
				}
			case "boot reads nonce without journal":
				if !bytes.Equal(body, initial) {
					t.Fatal("read-only boot probe changed the checkpoint")
				}
			case "old boot refuses mutation", "wrong reboot origin", "unrequested reboot", "another boot after proof":
				if !bytes.Equal(body, initial) || reply != "" {
					t.Fatal("rejected boot mutated the checkpoint")
				}
			case "servicing still pending":
				if cp.ServicingAfter == nil || *cp.ServicingAfter != 2 || cp.FailedStep != 46 || reply != `{"servicing_reboot_pending":2}` {
					t.Fatal("pending servicing refusal lost its mask")
				}
			case "new boot clears mask":
				if cp.Boot != tc.boot || cp.ServicingAfter == nil || *cp.ServicingAfter != 0 || len(cp.Steps) != len(base.Steps) {
					t.Fatal("new boot proof or host-owned timing contract missing")
				}
			case "validates same boot":
				var validated setupCheckpoint
				if cp.Steps["validate"] != 40 || json.Unmarshal(output, &validated) != nil || validated.Phase != "validate" || validated.Boot != tc.boot {
					t.Fatal("validation checkpoint acknowledgement missing")
				}
			}
		})
	}
}

func TestWaitAgentRetryAndProtocolRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	attempts := 0
	dial := func(ctx context.Context) (net.Conn, error) {
		attempts++
		if attempts == 1 {
			return nil, context.DeadlineExceeded
		}
		if attempts == 4 {
			return fakeFactoryAgent(func([]string, []byte) ([]byte, int) { return nil, 0 })(ctx)
		}
		return readinessFrame('F', nil, attempts == 2)(ctx)
	}
	if err := waitAgent(ctx, dial); err != nil || attempts != 4 {
		t.Fatalf("readiness did not retry timeout, unavailable and refusal: %v", err)
	}
	for _, tc := range []struct {
		kind    byte
		payload []byte
		want    string
	}{
		{'F', []byte("version 99"), "protocol mismatch"},
		{'?', nil, "fixed guest operation failed"},
		{'O', make([]byte, 65537), "fixed guest operation failed"},
	} {
		attempts = 0
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err := waitAgent(ctx, func(ctx context.Context) (net.Conn, error) {
			attempts++
			return readinessFrame(tc.kind, tc.payload, false)(ctx)
		})
		cancel()
		if err == nil || !strings.Contains(err.Error(), tc.want) || attempts != 1 || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("readiness retried a protocol failure: %v", err)
		}
	}
}

func TestBootProbeDeadlineBoundsInitialRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	dials := 0
	watchdog := make(chan struct{})
	s := guestSetupSession{record: &record{}, dial: func(context.Context) (net.Conn, error) {
		dials++
		host, guest := net.Pipe()
		// The peer deliberately leaves the initial request unread. Close it
		// eventually even if a regression lets the call outlive its deadline.
		timer := time.AfterFunc(5*time.Second, func() { close(watchdog); _ = guest.Close() })
		t.Cleanup(func() { timer.Stop(); _ = guest.Close() })
		return host, nil
	}}
	if boot, err := s.waitForNewBoot(ctx, fixtureFirstLogonBoot); boot != "" || !errors.Is(err, context.DeadlineExceeded) || dials != 1 {
		t.Fatalf("unexpected boot probe result after deadline: %v", err)
	}
	select {
	case <-watchdog:
		t.Fatal("boot probe outlived the initial request deadline")
	default:
	}
}

func TestBootProbeFailsOnExplicitRefusal(t *testing.T) {
	for _, tc := range []struct {
		code    int
		payload string
		want    string
	}{
		{11, "", "step 11"},
		{fixtureAgentRefusal, "version 99", "protocol mismatch"},
	} {
		dials := 0
		dial := fakeFactoryAgent(func([]string, []byte) ([]byte, int) { return []byte(tc.payload), tc.code })
		s := guestSetupSession{record: &record{}, dial: func(ctx context.Context) (net.Conn, error) {
			dials++
			return dial(ctx)
		}}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := s.waitForNewBoot(ctx, fixtureFirstLogonBoot)
		cancel()
		if err == nil || !strings.Contains(err.Error(), tc.want) || dials != 1 {
			t.Fatalf("boot probe retried an explicit refusal: %v", err)
		}
	}
}

func readinessFrame(kind byte, payload []byte, drop bool) func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) {
		host, guest := net.Pipe()
		go func() {
			defer func() { _ = guest.Close() }()
			if _, _, err := factoryFrame(guest); err != nil || drop {
				return
			}
			if len(payload) > 65536 {
				header := binary.BigEndian.AppendUint32([]byte{kind}, 65537)
				_, _ = guest.Write(header)
				return
			}
			_ = sendFactoryFrame(guest, kind, payload)
		}()
		return host, nil
	}
}
