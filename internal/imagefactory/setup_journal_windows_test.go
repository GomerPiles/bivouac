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

func TestSetupRebootTransitions(t *testing.T) {
	for _, tc := range []struct {
		name, want string
	}{
		{"success", ""},
		{"unexpected disconnect", "disconnected"},
		{"same boot", "new boot"},
		{"wrong checkpoint", "checkpoint invalid"},
		{"reboot bound", "reboot bound"},
		{"servicing pending", "mask=2"},
		{"reboot without disconnect", "without disconnect"},
		{"unacknowledged disconnect", "disconnected"},
		{"specialize deadline", "specialize duration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := uint32(1), uint32(0)
			first := setupCheckpoint{Phase: "firstlogon", Boot: 2, SpecializeBoot: 1, Steps: map[string]int64{"specialize": 5, "oobe": 10, "firstlogon": 15}}
			settled := setupCheckpoint{Phase: "settle-reboot", Boot: 3, SpecializeBoot: 1, RebootFrom: 2, Reboots: 1, ServicingBefore: &before, ServicingAfter: &after, Steps: map[string]int64{"settle-reboot": 20}}
			switch tc.name {
			case "same boot":
				settled.Boot = first.Boot
			case "wrong checkpoint":
				settled.Phase = "validate"
			case "reboot bound":
				settled.Reboots++
			case "specialize deadline":
				first.Steps["specialize"] = specializeBudget.Milliseconds() + 1
			}
			var awaitingReconnect atomic.Bool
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
						return nil, -1
					}
					b, _ := json.Marshal(first)
					return b, 0
				case "reboot":
					if payload.Data.Boot != first.Boot || payload.Data.AutologonSHA256 == "" {
						return nil, 18
					}
					if tc.name == "unacknowledged disconnect" {
						return nil, -1
					}
					if tc.name == "reboot without disconnect" {
						return []byte("settle-reboot-scheduled"), 0
					}
					awaitingReconnect.Store(tc.name == "success")
					return []byte("settle-reboot-scheduled"), -1
				case "settled":
					if tc.name == "servicing pending" {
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
			s := guestSetupSession{record: r, config: testConfig(), save: func() error {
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
				err = s.phase(t.Context(), "settle-reboot", settleBudget, func(ctx context.Context) error {
					_, err := s.settle(ctx, checkpoint)
					return err
				})
			}
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("wrong setup failure: %v", err)
				}
				return
			}
			if err != nil || !reconnectRefused || r.ServicingBefore == nil || *r.ServicingBefore != 1 || r.ServicingAfter == nil || *r.ServicingAfter != 0 {
				t.Fatalf("settle proof failed: %v", err)
			}
			var phases []string
			for _, row := range durable {
				if row.ObservedAt.IsZero() || row.ElapsedMS < 0 {
					t.Fatal("missing transition timing")
				}
				phases = append(phases, row.Phase+"/"+row.State)
			}
			if !slices.Equal(phases, []string{"specialize/complete", "oobe/complete", "firstlogon/complete", "settle-reboot/started", "settle-reboot/reboot-requested", "settle-reboot/agent-disconnected", "settle-reboot/complete"}) {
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
	if err := s.phase(t.Context(), "validate", time.Millisecond, run); ran || !errors.Is(err, saveErr) {
		t.Fatal("work started without a durable transition")
	}
	s.save = func() error { return nil }
	if err := s.phase(t.Context(), "validate", time.Millisecond, run); !ran || !errors.Is(err, context.DeadlineExceeded) || r.SetupTransitions[len(r.SetupTransitions)-1].State != "failed" {
		t.Fatal("guest phase deadline did not fail the build")
	}
}

func TestGuestJournalAtomicTransitions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup-journal.json")
	input, _ := json.Marshal(map[string]string{"path": path})
	journal := strings.ReplaceAll(setupJournal, `'C:\ProgramData\Bivouac\Image\setup-journal.json'`, "$fixture.path")
	out := runTestPS(t, "$ErrorActionPreference='Stop'\n"+journal+`
$fixture=[Console]::In.ReadToEnd()|ConvertFrom-Json
$j=Open-SetupJournal
$j.specialize_attempted=$true
Save-SetupJournal $j
Complete-SetupPhase $j '' 'specialize' 10 1
$j=Open-SetupJournal
Complete-SetupPhase $j 'specialize' 'oobe' 20 2
try{Complete-SetupPhase $j 'specialize' 'oobe' 30 2;exit 1}catch{}
[Console]::Out.Write([IO.File]::ReadAllText($fixture.path))
`, input)
	var checkpoint setupCheckpoint
	if json.Unmarshal([]byte(out), &checkpoint) != nil || checkpoint.Phase != "oobe" || checkpoint.SpecializeBoot != 1 || checkpoint.Boot != 2 || checkpoint.Steps["specialize"] != 10 || checkpoint.Steps["oobe"] != 20 {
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
	for _, tc := range []struct{ name, path, body string }{
		{"clean", "", ""},
		{"root answer", "autounattend.xml", "<unattend/>"},
		{"Panther element", `Windows\Panther\setupact.log`, "<p:AutoLogon />"},
		{"Sysprep element", `Windows\System32\Sysprep\Panther\other.txt`, "<Password/>"},
		{"answer under arbitrary name", `Windows\Panther\other.xml`, "<unattend/>"},
		{"UTF16 element", `Windows\Panther\wide.log`, "<\x00P\x00a\x00s\x00s\x00w\x00o\x00r\x00d\x00/\x00>\x00"},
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
			for _, name := range append(slices.Clone(answers), tc.path) {
				if name == "" {
					continue
				}
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				body := "<unattend><AutoLogon/></unattend>"
				if name == tc.path {
					body = tc.body
				}
				if err := os.WriteFile(path, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			input, _ := json.Marshal(map[string]string{"root": root, "windows": windows})
			out := runTestPS(t, "$ErrorActionPreference='Stop'\n"+answerCleanup+`
$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
try{Clear-SetupAnswers $d.windows $d.root;[Console]::Out.Write('clean')}
catch{[Console]::Out.Write('refused')}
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
			}
		})
	}
}

func TestRequiredRunnerVersion(t *testing.T) {
	for _, version := range []string{"", "...", "2.0", "2.1.2.3", "2.3.4\n", "2.300.0"} {
		if validRunnerVersion(version) != (version == "2.300.0") {
			t.Fatal("runner version was misclassified")
		}
	}
}
