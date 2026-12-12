//go:build windows

package imagefactory

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestFramedHostResults(t *testing.T) {
	for _, test := range []struct {
		name, text string
		valid      bool
	}{
		{"noise", "formatted disk object\nBIVOUAC_IMAGE_RESULT\n{\"failure_step\":0}\nmore noise", true},
		{"crlf", "noise\r\nBIVOUAC_IMAGE_RESULT\r\n{}\r\n", true},
		{"missing", "{}", false}, {"empty", "BIVOUAC_IMAGE_RESULT\n", false}, {"duplicate", "BIVOUAC_IMAGE_RESULT\n{}\nBIVOUAC_IMAGE_RESULT\n{}", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, err := framedResult([]byte(test.text))
			if (err == nil) != test.valid {
				t.Fatal("frame classification")
			}
			if test.valid && !json.Valid(b) {
				t.Fatal("frame includes noise")
			}
		})
	}
	path := filepath.Join(t.TempDir(), "script.ps1")
	script := "Write-Output 'ignored object';[Console]::Out.WriteLine('BIVOUAC_IMAGE_RESULT');[Console]::Out.WriteLine('{\"failure_step\":62}');exit 62"
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := executeHost(context.Background(), path, nil)
	var scriptErr *HostScriptError
	if !errors.As(err, &scriptErr) || scriptErr.Step != 62 || !json.Valid(b) {
		t.Fatal("partial host result/step lost")
	}
	r := &record{}
	r.hostError("inspection", err)
	if r.HostSteps["inspection"] != 62 {
		t.Fatal("step not recorded")
	}
}

// Replace every storage command with a fake. The fake dismount emits an object,
// reproducing the review finding without calling any disk or mount API.
func TestInspectionSinksStorageOutput(t *testing.T) {
	root := t.TempDir()
	id := strings.Repeat("a", 32)
	workspace := filepath.Join(root, id)
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "disk.vhdx"), []byte("ordinary-test-file"), 0600); err != nil {
		t.Fatal(err)
	}
	marker, _ := json.Marshal(map[string]string{"build_id": id, "workspace": workspace})
	if err := os.WriteFile(filepath.Join(workspace, "owner.json"), marker, 0600); err != nil {
		t.Fatal(err)
	}
	mocks := `
function Add-Type {param($TypeDefinition) [pscustomobject]@{noise='type'}}
function Get-DiskImage {param($ImagePath) [pscustomobject]@{Attached=$false}}
function Mount-DiskImage {param($ImagePath,$Access,[switch]$NoDriveLetter,[switch]$PassThru) if($Access -ne 'ReadWrite'){throw 'access'};[pscustomobject]@{Fake=$true}}
function Get-Disk {[pscustomobject]@{Number=123}}
function Get-Partition {param($DiskNumber) [pscustomobject]@{PartitionNumber=2;Size=100;Guid='{11111111-1111-1111-1111-111111111111}'}}
function Add-PartitionAccessPath {param($DiskNumber,$PartitionNumber,$AccessPath)
 $null=New-Item -ItemType Directory -Path (Join-Path $AccessPath 'ProgramData\Bivouac\Image') -Force
 [IO.File]::WriteAllText((Join-Path $AccessPath 'ProgramData\Bivouac\Image\setup-journal.json'),'{"phase":"oobe","failed_step":70}')
 [pscustomobject]@{noise='add'}
}

function Remove-PartitionAccessPath {param($DiskNumber,$PartitionNumber,$AccessPath)
 foreach($part in @('ProgramData\Bivouac\Image\setup-journal.json','ProgramData\Bivouac\Image','ProgramData\Bivouac','ProgramData')){$null=Remove-Item -LiteralPath (Join-Path $AccessPath $part)}
 [pscustomobject]@{noise='remove'}
}
function Dismount-DiskImage {param($ImagePath) [pscustomobject]@{noise='dismount'}}
`
	path := filepath.Join(workspace, "fake-host.ps1")
	if err := os.WriteFile(path, []byte(mocks+runnerCheck+offlineFiles+inspectDisk), 0600); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]string{"root": root, "instance_id": id, "disk": filepath.Join(workspace, "disk.vhdx"), "mode": "setup", "windows_guid": "{11111111-1111-1111-1111-111111111111}"})
	b, err := executeHost(context.Background(), path, data)
	if err != nil {
		t.Fatal(err)
	}
	var facts Inspection
	if json.Unmarshal(b, &facts) != nil || facts.FailureStep != 0 || facts.GuestSetupStep != 70 || !facts.GuestSetupFailed {
		t.Fatal("inspection JSON contaminated or setup step missing")
	}
}

func TestOfflineHiveBindingsCompile(t *testing.T) {
	start := strings.Index(inspectDisk, "@\"\n") + 3
	if start < 3 {
		t.Fatal("offline bindings missing")
	}
	end := strings.Index(inspectDisk[start:], "\n\"@") + start
	if end < start {
		t.Fatal("offline bindings end missing")
	}
	data, _ := json.Marshal(map[string]string{"code": inspectDisk[start:end]})
	// Compile declarations only. No offreg, registry or disk call is dispatched.
	if runTestPS(t, `$ErrorActionPreference='Stop';$d=[Console]::In.ReadToEnd()|ConvertFrom-Json;$null=Add-Type -TypeDefinition $d.code;[Console]::Out.Write('compiled')`, data) != "compiled" {
		t.Fatal("offline binding compile failed")
	}
}

func TestInspectionPreservesPartialFailure(t *testing.T) {
	r := &record{BuildID: strings.Repeat("a", 32), Workspace: `D:\Images\.builds\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`}
	run := func(_ context.Context, script string, data any, output bool) ([]byte, error) {
		if !output || !strings.Contains(script, "Read-FactoryFiles") || data.(map[string]string)["guest_user"] != "imageuser" {
			t.Fatal("wrong inspection path")
		}
		return []byte(`{"failure_step":70,"image_state_kind":"generalized_to_oobe","agent_present":true,"agent_sha256":"public-hash"}`), &HostScriptError{Step: 70}
	}
	facts, err := inspectOwned(context.Background(), testConfig(), r, false, run)
	if facts == nil || facts.FailureStep != 70 || facts.AgentSHA256 != "public-hash" || err == nil {
		t.Fatal("partial inspection facts discarded")
	}
}

func TestGuestSetupFailureStep(t *testing.T) {
	for _, phase := range []string{"specialize", "oobe"} {
		t.Run(phase, func(t *testing.T) {
			testGuestSetupFailureStep(t, phase)
		})
	}
}

func testGuestSetupFailureStep(t *testing.T, phase string) {
	t.Helper()
	var wantFailedStep uint32
	if phase == "specialize" {
		wantFailedStep = 89
	}
	root := t.TempDir()
	journal := filepath.Join(root, "setup-journal.json")
	checkpoint, _ := json.Marshal(setupCheckpoint{Phase: phase, Boot: fixtureSpecializeBoot})
	if err := os.WriteFile(journal, checkpoint, 0600); err != nil {
		t.Fatal(err)
	}
	// Fail before any FirstLogon mutation other than the failure record.
	// The mock shutdown verifies that the checkpoint was saved first.
	helpers := strings.ReplaceAll(setupJournal, `'C:\ProgramData\Bivouac\Image\setup-journal.json'`, "$fixture")
	script := "$fixture=[Console]::In.ReadToEnd()|ConvertFrom-Json\n" + helpers + `
function Get-SetupBoot {return '22222222222222222222222222222222'}
function Complete-SetupPhase {throw 'fixture phase commit failure'}
function Invoke-ImageTool([string]$Path,[string[]]$Arguments) {
 if($Path -notlike '*\shutdown.exe' -or ($Arguments -join ' ') -ne '/s /t 3'){throw 'unexpected fixture native call'}
 $checkpoint=Open-SetupJournal
 [Console]::Out.WriteLine('BIVOUAC_IMAGE_RESULT')
 [Console]::Out.WriteLine(($checkpoint|ConvertTo-Json -Compress))
 return 0
}
` + guestSetup
	path := filepath.Join(root, "fake-setup.ps1")
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(journal)
	b, err := executeHost(t.Context(), path, input)
	var scriptErr *HostScriptError
	var facts setupCheckpoint
	if !errors.As(err, &scriptErr) || scriptErr.Step != 89 || json.Unmarshal(b, &facts) != nil || facts.FailedStep != wantFailedStep || facts.Phase != phase {
		t.Fatal("setup failure lost numeric step")
	}
}

func TestOfflineFilesystemFacts(t *testing.T) {
	for _, state := range []string{"absent", "unconfigured", "configured", "residue", "incomplete", "invalid", "guest state"} {
		t.Run(state, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{"Program Files/Bivouac", "ProgramData/Bivouac/ImagePolicy"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "Program Files/Bivouac/bivouac.exe"), []byte("public-component"), 0600); err != nil {
				t.Fatal(err)
			}
			if state != "absent" {
				if err := os.MkdirAll(filepath.Join(root, "actions-runner/bin"), 0700); err != nil {
					t.Fatal(err)
				}
				for _, file := range []string{"bin/Runner.Listener.exe", "config.cmd", "run.cmd"} {
					if err := os.WriteFile(filepath.Join(root, "actions-runner", file), []byte("public-component"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if state == "configured" {
				if err := os.WriteFile(filepath.Join(root, "actions-runner/.credentials_future"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if state == "residue" {
				if err := os.MkdirAll(filepath.Join(root, "actions-runner/_work/public-job"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if state == "incomplete" {
				if err := os.Remove(filepath.Join(root, "actions-runner/run.cmd")); err != nil {
					t.Fatal(err)
				}
			}
			if state == "invalid" {
				if err := os.RemoveAll(filepath.Join(root, "actions-runner")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "actions-runner"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if state == "guest state" {
				if err := os.Mkdir(filepath.Join(root, "ProgramData/Bivouac/Guest"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			script := runnerCheck + "\n" + offlineFiles + `;try{$d=[Console]::In.ReadToEnd()|ConvertFrom-Json;$f=@{};Read-FactoryFiles $d.root $f;[Console]::Out.Write(($f|ConvertTo-Json -Compress -Depth 5))}catch{[Console]::Out.Write(('{"test_failure_line":'+$_.InvocationInfo.ScriptLineNumber+'}'))}`
			data, _ := json.Marshal(map[string]string{"root": root})
			b := runTestPS(t, script, data)
			var facts Inspection
			var diagnostic struct {
				Line int `json:"test_failure_line"`
			}
			_ = json.Unmarshal([]byte(b), &diagnostic)
			if diagnostic.Line != 0 {
				t.Fatalf("filesystem fixture failed at script line %d", diagnostic.Line)
			}
			if json.Unmarshal([]byte(b), &facts) != nil {
				t.Fatal("filesystem facts JSON")
			}
			want := state
			if state == "guest state" {
				want = "unconfigured"
			}
			if facts.RunnerState != want || facts.GuestStatePresent != (state == "guest state") || !facts.BivouacPresent || facts.AgentSHA256 != hashBytes([]byte("public-component")) {
				t.Fatal("incorrect offline facts")
			}
			if state == "residue" {
				entries := facts.RunnerResidue["_work"].Entries
				if len(entries) != 1 || entries[0].Name != "public-job" || !entries[0].Directory {
					t.Fatal("residue names/types missing")
				}
			}
		})
	}
	if !strings.Contains(imageSanitize, `'C:\ProgramData\Bivouac\Guest'`) || strings.Contains(imageSanitize, `'C:\ProgramData\Bivouac',`) {
		t.Fatal("sanitation rejects image policy state")
	}

}

func TestOfflineEligibility(t *testing.T) {
	userExists := false
	good := Inspection{SystemSetupInProgress: 1, OOBEInProgress: 1, ImageStateKind: "generalized_to_oobe", UnattendPointerKind: "absent", AnswerDirectoryEmpty: true, GuestUserExists: &userExists, RunnerState: "absent"}
	if !good.Eligible() {
		t.Fatal("clean generalized image rejected")
	}
	for _, mutate := range []func(*Inspection){func(i *Inspection) { i.GuestStatePresent = true }, func(i *Inspection) { i.RunnerState = "configured" }, func(i *Inspection) { i.RunnerState = "residue" }, func(i *Inspection) { i.RunnerState = "incomplete" }, func(i *Inspection) { i.RunnerState = "invalid" }, func(i *Inspection) { i.RunnerState = "unknown" }, func(i *Inspection) { i.FailureStep = 70 }} {
		bad := good
		mutate(&bad)
		if bad.Eligible() {
			t.Fatal("unsafe/unknown facts accepted")
		}
	}
	good.SAMHiveError = 5
	good.GuestUserExists = nil

	if !good.Eligible() {
		t.Fatal("informational SAM facts blocked child eligibility")
	}
}

func TestWorkspaceLock(t *testing.T) {
	dir := t.TempDir()
	first, err := lockWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	if second, e := lockWorkspace(dir); e == nil {
		_ = second.Close()
		t.Fatal("concurrent cleanup acquired build lock")
	}
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := lockWorkspace(dir)
	if err != nil {
		t.Fatal("exited build lock not released")
	}
	defer func() { _ = second.Close() }()
	if err = os.Remove(filepath.Join(dir, "build.lock")); err != nil {
		t.Fatal("holder cannot unlink lock for final cleanup")
	}
	if err = os.RemoveAll(dir); err != nil {
		t.Fatal("holder cannot remove empty workspace while retaining lock")
	}
}

func TestSpaceAdmissionAndFinalPaths(t *testing.T) {
	required, err := requiredSpace(100, 200, false)
	if err != nil || required != (10<<30)+850 {
		t.Fatal("copy space formula")
	}
	required, err = requiredSpace(100, 200, true)
	if err != nil || required != (5<<30)+300 {
		t.Fatal("publication space formula")
	}
	if _, err = requiredSpace(0, 0, false); err == nil {
		t.Fatal("unknown size accepted")
	}
	check := SpaceCheck{Available: 1, Required: 2, Source: 3, Child: 4}
	if err = check.check(); err == nil || !strings.Contains(err.Error(), "available=1 required=2 source=3 child=4") {
		t.Fatal("space error lacks public byte counts")
	}
	for _, root := range []string{`D:\Templates\base`, `D:\Templates\base\Images`, `d:\templates`} {
		if disjointFinal(`D:\Templates\base\disk.vhdx`, root) == nil {
			t.Fatal("overlapping final paths accepted")
		}
	}
	if disjointFinal(`D:\Templates\base\disk.vhdx`, `D:\Images`) != nil {
		t.Fatal("separate final paths rejected")
	}
	f, err := os.CreateTemp(t.TempDir(), "source-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	// TEMP can be an 8.3 alias (CI runners use one); the final path is long.
	short, err := windows.UTF16PtrFromString(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	long := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(short, &long[0], windows.MAX_LONG_PATH)
	if err != nil || n == 0 || n >= windows.MAX_LONG_PATH {
		t.Fatal("long temp path unavailable")
	}
	actual, err := finalPath(windows.Handle(f.Fd()))
	if err != nil || !strings.EqualFold(actual, windows.UTF16ToString(long[:n])) {
		t.Fatal("final handle path mismatch")
	}

}
