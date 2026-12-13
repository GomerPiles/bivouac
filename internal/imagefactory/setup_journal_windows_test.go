//go:build windows

package imagefactory

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fixtureSpecializeBoot = "11111111111111111111111111111111"
	fixtureFirstLogonBoot = "22222222222222222222222222222222"
	fixtureSettledBoot    = "33333333333333333333333333333333"
)

func TestSetupRebootTransitions(t *testing.T) {
	for _, tc := range []struct {
		name, want string
	}{
		{"success", ""},
		{"ack then disconnect", ""},
		{"unexpected disconnect", "disconnected"},
		{"mismatched settled boot", "new boot"},
		{"wrong checkpoint", "checkpoint invalid"},
		{"settled receives another reset", "step 45"},
		{"settled disconnect is fatal", "disconnected"},
		{"reboot bound", "reboot bound"},
		{"servicing pending", "mask=2"},
		{"unacknowledged disconnect", "disconnected"},
		{"specialize deadline", "specialize duration"},
		{"OOBE deadline", "oobe duration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := uint32(1), uint32(0)
			first := setupCheckpoint{Phase: "firstlogon", Boot: fixtureFirstLogonBoot, SpecializeBoot: fixtureSpecializeBoot, Steps: map[string]int64{"specialize": 5, "firstlogon": 15}}
			settled := setupCheckpoint{Phase: "settle-reboot", Boot: fixtureSettledBoot, SpecializeBoot: fixtureSpecializeBoot, RebootFrom: fixtureFirstLogonBoot, Reboots: 1, ServicingBefore: &before, ServicingAfter: &after, Steps: first.Steps}
			bootStart := time.Now().Add(-30 * time.Millisecond)
			switch tc.name {
			case "mismatched settled boot":
				settled.Boot = first.Boot
			case "wrong checkpoint":
				settled.Phase = "validate"
			case "reboot bound":
				settled.Reboots++
			case "specialize deadline":
				first.Steps["specialize"] = specializeBudget.Milliseconds() + 1
			case "OOBE deadline":
				bootStart = time.Now().Add(-oobeBudget - time.Second)
			}
			var awaitingReconnect atomic.Bool
			var bootCalls atomic.Int32
			var settledCalls atomic.Int32
			dial := fakeFactoryAgent(func(_ []string, input []byte) ([]byte, int) {
				if len(input) == 0 {
					return nil, 0
				}
				var payload struct {
					Script string
					Data   setupControlRequest
				}
				if json.Unmarshal(input[4:], &payload) != nil || payload.Script != setupEntry {
					return nil, 18
				}
				switch payload.Data.Action {
				case "firstlogon":
					if tc.name == "unexpected disconnect" {
						return nil, fixtureAgentDisconnect
					}
					b, _ := json.Marshal(first)
					return b, 0
				case "reboot":
					if payload.Data.Boot != first.Boot || payload.Data.AutologonSHA256 == "" {
						return nil, 18
					}
					if tc.name == "unacknowledged disconnect" {
						return nil, fixtureAgentDisconnect
					}
					if tc.name != "ack then disconnect" {
						awaitingReconnect.Store(tc.name == "success")
						return []byte("settle-reboot-scheduled"), 0
					}
					return []byte("settle-reboot-scheduled"), fixtureAgentDisconnect
				case "boot":
					probe := bootCalls.Add(1)
					if tc.name == "success" {
						switch probe {
						case 1:
							return []byte(fixtureFirstLogonBoot[:8]), fixtureAgentDisconnect
						case 2:
							return nil, fixtureAgentRefusal
						case 3:
							return nil, -1073741510 // STATUS_CONTROL_C_EXIT
						case 4:
							return nil, 18 // The PowerShell probe encountered a terminating error.
						case 5, 6:
							return []byte(fixtureFirstLogonBoot), 0
						case 7:
							return []byte("invalid nonce"), 0
						}
					}
					return []byte(fixtureSettledBoot), 0
				case "settled":
					settledCalls.Add(1)
					if payload.Data.Boot != fixtureSettledBoot || (tc.name == "success" && bootCalls.Load() != 8) || bootCalls.Load() == 0 {
						return nil, 18
					}
					switch tc.name {
					case "settled receives another reset":
						return nil, 45
					case "settled disconnect is fatal":
						return nil, fixtureAgentDisconnect
					case "servicing pending":
						return []byte(`{"servicing_reboot_pending":2}`), 46
					}
					b, _ := json.Marshal(settled)
					return b, 0
				}
				return nil, 18
			})
			reconnectRefused := false
			r := &record{Manifest: Manifest{AutologonSHA256: "fixture-pin"}}
			var durable []setupTransition
			s := guestSetupSession{record: r, config: testConfig(), bootStart: bootStart, save: func() error {
				durable = slices.Clone(r.SetupTransitions)
				return nil
			}, dial: func(ctx context.Context) (net.Conn, error) {
				if awaitingReconnect.Swap(false) {
					reconnectRefused = true
					return nil, errors.New("fixture not ready")
				}
				return dial(ctx)
			}}
			checkpoint, err := s.firstLogon(t.Context())
			if err == nil {
				checkpoint.Phase = "tools"
				err = s.phase(t.Context(), "settle-reboot", "reboot-requested", settleBudget, func(ctx context.Context) error {
					_, err := s.settle(ctx, checkpoint)
					return err
				})
			}
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("wrong setup failure: %v", err)
				}
				if bootCalls.Load() > 0 && settledCalls.Load() != 1 {
					t.Fatal("failed settlement was sent more than once or omitted")
				}
				return
			}
			if err != nil || r.ServicingBefore == nil || *r.ServicingBefore != 1 || r.ServicingAfter == nil || *r.ServicingAfter != 0 {
				t.Fatalf("settle proof failed: %v", err)
			}
			if settledCalls.Load() != 1 || (tc.name == "success" && (!reconnectRefused || bootCalls.Load() != 8 || r.Manifest.PhaseMS["settle-reboot"] < guestProbePause.Milliseconds())) {
				t.Fatal("missing read-only boot retries, one-time settlement or host-measured settle duration")
			}
			var phases []string
			for _, row := range durable {
				if row.ObservedAt.IsZero() || row.ElapsedMS < 0 {
					t.Fatal("missing transition timing")
				}
				phases = append(phases, row.Phase+"/"+row.State)
			}
			if !slices.Equal(phases, []string{"specialize/complete", "oobe/complete", "firstlogon/complete", "settle-reboot/reboot-requested", "settle-reboot/reboot-acknowledged", "settle-reboot/complete"}) {
				t.Fatal("missing or out-of-order transitions")
			}
		})
	}
}

func TestSetupPhaseDeadlineAndJournalFailure(t *testing.T) {
	r := &record{}
	saveErr := errors.New("fixture record unavailable")
	s := guestSetupSession{record: r, save: func() error { return saveErr }}
	ran := false
	run := func(ctx context.Context) error {
		ran = true
		<-ctx.Done()
		return nil
	}
	if err := s.phase(t.Context(), "validate", "started", time.Millisecond, run); ran || !errors.Is(err, saveErr) {
		t.Fatal("work started without a durable transition")
	}
	s.save = func() error { return nil }
	if err := s.phase(t.Context(), "validate", "started", time.Millisecond, run); !ran || !errors.Is(err, context.DeadlineExceeded) || r.SetupTransitions[len(r.SetupTransitions)-1].State != "failed" {
		t.Fatal("guest phase deadline did not fail the build")
	}
}

func TestGuestJournalAtomicTransitions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup-journal.json")
	input, _ := json.Marshal(map[string]string{"path": path, "specialize": fixtureSpecializeBoot, "firstlogon": fixtureFirstLogonBoot})
	journal := strings.ReplaceAll(setupJournal, `'C:\ProgramData\Bivouac\Image\setup-journal.json'`, "$fixture.path")
	out := runTestPS(t, "$ErrorActionPreference='Stop'\n"+journal+`
$fixture=[Console]::In.ReadToEnd()|ConvertFrom-Json
$j=Open-SetupJournal
$j.specialize_attempted=$true
Save-SetupJournal $j
Complete-SetupPhase $j '' 'specialize' 10 $fixture.specialize
$j=Open-SetupJournal
Complete-SetupPhase $j 'specialize' 'oobe' $null $fixture.firstlogon
try{Complete-SetupPhase $j 'specialize' 'oobe' $null $fixture.firstlogon;exit 1}catch{}
[Console]::Out.Write([IO.File]::ReadAllText($fixture.path))
`, input)
	var checkpoint setupCheckpoint
	if json.Unmarshal([]byte(out), &checkpoint) != nil || checkpoint.Phase != "oobe" || checkpoint.SpecializeBoot != fixtureSpecializeBoot || checkpoint.Boot != fixtureFirstLogonBoot || checkpoint.Steps["specialize"] != 10 || len(checkpoint.Steps) != 1 {
		t.Fatal("guest checkpoint did not persist sequential phases")
	}
	if _, err := os.Stat(path + ".new"); !os.IsNotExist(err) {
		t.Fatal("journal temporary file survived committed transition")
	}
}

func TestFirstLogonSecuresAutologonBeforeReboot(t *testing.T) {
	staged := strings.Index(guestSetup, "Set-PersistentAutologon $user")
	verified := strings.Index(guestSetup, "Assert-PersistentAutologon $user")
	completed := strings.Index(guestSetup, "Complete-SetupPhase $journal 'oobe' 'firstlogon'")
	agent := strings.Index(guestSetup, "Start-ScheduledTask -TaskName 'bivouac-guest-agent'")
	reboot := strings.Index(setupControl, "'reboot' {")
	rebootCase := setupControl[reboot:strings.Index(setupControl, "'settled' {")]
	checked := strings.Index(rebootCase, "Require-FactoryAutologon $data")
	requested := strings.Index(rebootCase, "Invoke-ImageTool")
	if staged < 0 || staged >= verified || verified >= completed || completed >= agent || checked < 0 || checked >= requested || strings.Contains(imageSanitize, "Set-PersistentAutologon") || !strings.Contains(imageSanitize, "Assert-PersistentAutologon") {
		t.Fatal("persistent autologon is not secured before the reboot")
	}
}

func TestSetupAnswerCleanup(t *testing.T) {
	for _, tc := range []struct{ name, path, body, root, relative, marker string }{
		{name: "clean"},
		{"root answer", "autounattend.xml", "<unattend/>", "system drive", "autounattend.xml", "answer-file"},
		{"Panther element", `Windows\Panther\setupact.log`, "fixture-content <p:AutoLogon />", "Panther", "setupact.log", "autologon"},
		{"Sysprep element", `Windows\System32\Sysprep\Panther\other.txt`, "<Password/>", "Sysprep", `Panther\other.txt`, "password"},
		{"answer under arbitrary name", `Windows\Panther\other.xml`, "<unattend/>", "Panther", "other.xml", "unattend"},
		{"UTF16 element", `Windows\Panther\wide.log`, "<\x00P\x00a\x00s\x00s\x00w\x00o\x00r\x00d\x00/\x00>\x00", "Panther", "wide.log", "password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			windows := filepath.Join(root, "Windows")
			answers := []string{
				`Windows\Panther\Unattend\unattend.xml`,
				`Windows\Panther\UnattendGC\autounattend.xml.bak`,
				`Windows\System32\Sysprep\Panther\unattend.xml`,
			}
			answerContent := strings.Repeat("a", 70001) + "<unattend><AutoLogon/></unattend>"
			for _, name := range append(slices.Clone(answers), tc.path) {
				if name == "" {
					continue
				}
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				body := answerContent
				if name == tc.path {
					body = tc.body
				}
				if err := os.WriteFile(path, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			input, _ := json.Marshal(map[string]any{"root": root, "windows": windows, "size": len(answerContent)})
			out := runTestPS(t, "$ErrorActionPreference='Stop'\n"+answerCleanup+`
$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
function Remove-Item([string]$LiteralPath,[switch]$Force){
 $bytes=[IO.File]::ReadAllBytes($LiteralPath)
 if($bytes.Length -ne $d.size){throw 'answer changed length'}
 foreach($byte in $bytes){if($byte -ne 0){throw 'answer byte not overwritten'}}
 Microsoft.PowerShell.Management\Remove-Item -LiteralPath $LiteralPath -Force:$Force
}
try{Clear-SetupAnswers $d.windows $d.root;[Console]::Out.Write('clean')}
catch{}
`, input)
			if (out == "clean") != (tc.name == "clean") {
				t.Fatal("answer file or elements escaped sanitation")
			}
			if tc.name == "clean" {
				for _, name := range answers {
					if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
						t.Fatal("answer copy survived sanitation")
					}
				}
			} else {
				var fact struct{ Root, Path, Marker string }
				diagnostic := answerRefusal([]byte(out))
				if json.Unmarshal([]byte(out), &fact) != nil || fact.Root != tc.root || fact.Path != tc.relative || fact.Marker != tc.marker || strings.Contains(out, "fixture-content") || diagnostic == "" {
					t.Fatal("refusal lost sanitized marker and relative path")
				}
				dial := fakeFactoryAgent(func([]string, []byte) ([]byte, int) { return []byte(out), 48 })
				if _, err := guestRun(t.Context(), dial, sanitizeEntry, nil); err == nil || !strings.Contains(err.Error(), diagnostic) {
					t.Fatal("answer scan refusal lost across agent transport")
				}
			}
		})
	}
}

func TestSetupAnswerRefusesHardLinkBeforeOverwrite(t *testing.T) {
	root := t.TempDir()
	win := filepath.Join(root, "Windows")
	panther := filepath.Join(win, "Panther")
	if err := os.MkdirAll(filepath.Join(win, "System32"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(panther, 0700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "ordinary.txt")
	const contents = "ordinary fixture file"
	if err := os.WriteFile(other, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, filepath.Join(panther, "unattend.xml")); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]string{"root": root, "windows": win})
	out := runTestPS(t, "$ErrorActionPreference='Stop'\n"+answerCleanup+`
$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
try{Clear-SetupAnswers $d.windows $d.root}catch{[Console]::Out.Write('refused')}
`, input)
	body, err := os.ReadFile(other)
	if out != "refused" || err != nil || string(body) != contents {
		t.Fatal("sanitation overwrote a hard-linked file")
	}
}

func TestAnswerRefusalRejectsUnsafeGuestMetadata(t *testing.T) {
	for _, raw := range []string{
		`{"root":"Panther","path":"..\\outside.log","marker":"autologon"}`,
		`{"root":"Panther","path":"C:\\outside.log","marker":"password"}`,
		`{"root":"Sysprep","path":"setup.log","marker":"arbitrary output"}`,
		`{"root":"wrong","path":"setup.log","marker":"unattend"}`,
		`{"root":"Panther","path":"setup\n.log","marker":"unattend"}`,
	} {
		if answerRefusal([]byte(raw)) != "" {
			t.Fatal("unsafe metadata reached the diagnostic")
		}
	}
}

func TestDefaultTimeoutCoversSetupBudgets(t *testing.T) {
	c := testConfig()
	c.TimeoutSeconds = 0
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c, err = DecodeConfig(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	budgets := guestStartBudget + specializeBudget + oobeBudget + firstLogonBudget + policyBudget + settleBudget + quiescenceBudget + validateBudget + sanitizeBudget + shutdownBudget
	if time.Duration(c.TimeoutSeconds)*time.Second-budgets < time.Minute {
		t.Fatal("default timeout does not cover the fixed budgets and margin")
	}
}

func TestRequiredRunnerVersion(t *testing.T) {
	for _, version := range []string{"", "...", "2.0", "2.1.2.3", "2.3.4\n", "2.300.0"} {
		if validRunnerVersion(version) != (version == "2.300.0") {
			t.Fatal("runner version was misclassified")
		}
	}
}
