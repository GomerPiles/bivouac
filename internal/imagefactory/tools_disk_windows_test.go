package imagefactory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/GomerPiles/bivouac/internal/hcs"
)

const fixtureToolsGUID = "{11111111-1111-1111-1111-111111111111}"

func TestToolsDiskAttachment(t *testing.T) {
	r := &record{Workspace: `D:\Images\.builds\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`}
	if _, found := document(testConfig(), r).VirtualMachine.Devices.Scsi["Primary"].Attachments["2"]; found {
		t.Fatal("tools disk added to a tool-free build")
	}
	r.Manifest.Tools = []ToolRecord{{Name: "git"}}
	attached := document(testConfig(), r).VirtualMachine.Devices.Scsi["Primary"].Attachments
	if a := attached["2"]; a.Type != hcs.AttachmentVirtualDisk || !a.ReadOnly || a.Path != filepath.Join(r.Workspace, "setup-private", "tools.vhdx") {
		t.Fatal("wrong tools disk attachment")
	}
	if a := attached["1"]; a.Type != hcs.AttachmentISO || !a.ReadOnly || filepath.Base(a.Path) != "setup.iso" {
		t.Fatal("setup media attachment changed")
	}
}

func TestToolsDiskCapacity(t *testing.T) {
	for _, tc := range []struct{ payload, want uint64 }{
		{0, 0},
		{1, 544 << 20},
		{3 << 30, (3 << 30) + (512 << 20)},
		{(33 << 30) - (512 << 20), 33 << 30},
		{(33 << 30) - (512 << 20) + 1, 0},
	} {
		got, err := toolsDiskCapacity(tc.payload)
		if got != tc.want || (err == nil) != (tc.want != 0) {
			t.Fatalf("capacity for %d: got %d, %v", tc.payload, got, err)
		}
	}
}

func TestToolsDiskStorageIntents(t *testing.T) {
	for _, fail := range []string{"tools_create", "tools_attach", "tools_access", "stage", "invalid GUID", ""} {
		t.Run(fail, func(t *testing.T) {
			r := &record{Workspace: t.TempDir()}
			saved := map[string]bool{}
			var created, staged bool
			err := stageToolsDisk(t.Context(), r, 3<<30, "fixture-layout", []layoutFile{{Path: "VS/a", Size: 1, SHA256: "aa"}}, func() error {
				for k := range r.StorageIntents {
					if k == fail {
						return errors.New("fixture save failure")
					}
					saved[k] = true
				}
				return nil
			}, func(path string, capacity uint64) error {
				if !saved["tools_create"] || path != r.toolsDisk() || capacity != 3<<30 {
					t.Fatal("unrecorded tools disk creation")
				}
				created = true
				return nil
			}, func(_ context.Context, script string, input any, output bool) ([]byte, error) {
				data := input.(map[string]string)
				var intents map[string]bool
				if !created || !saved["tools_attach"] || !saved["tools_access"] || json.Unmarshal([]byte(data["storage_intents"]), &intents) != nil ||
					!intents["tools_create"] || !intents["tools_attach"] || !intents["tools_access"] || data["layout"] != "fixture-layout" || data["expected"] != `[{"path":"VS/a","size":1,"sha256":"aa"}]` ||
					script != nativeTool+stageTools || !output {
					t.Fatal("unrecorded tools staging")
				}
				staged = true
				if fail == "stage" {
					return nil, &HostScriptError{Step: 40}
				}
				if fail == "invalid GUID" {
					return []byte("{\"disk_guid\":\"invalid\"}"), nil
				}
				return json.Marshal(map[string]string{"disk_guid": fixtureToolsGUID})
			})
			stageExpected := fail == "" || fail == "stage" || fail == "invalid GUID"
			if (err == nil) != (fail == "") || created != (fail != "tools_create") || staged != stageExpected || (r.ToolsDiskGUID == fixtureToolsGUID) != (fail == "") {
				t.Fatal("tools staging continued after failure or lost the GPT identity", err)
			}
		})
	}
}

func TestStageAndDetachToolsDisk(t *testing.T) {
	for _, failure := range []string{"", "mount_tools", "access_tools", "copy_layout", "plant"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			f := newStorageFixture(t, "layout")
			f.options["tools"], f.options["layout"] = true, "fixture-layout"
			f.options["fail_after"] = failure
			switch failure {
			case "copy_layout":
				f.options["fail"] = failure
			case "plant":
				f.options["refuse"] = failure
			}
			f.state["tools_attached"], f.state["tools_access"] = false, false
			writeFixtureJSON(t, f.statePath, f.state)
			private := filepath.Join(f.workspace, "setup-private")
			for _, dir := range []string{private, filepath.Join(f.workspace, "tool-assets")} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(private, "tools.vhdx"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			r := &record{BuildID: f.id, Workspace: f.workspace, StorageIntents: map[string]bool{"tools_create": true, "tools_attach": true, "tools_access": true}}
			data := r.scriptData()
			data["layout"] = "fixture-layout"
			data["expected"] = fmt.Sprintf(`[{"path":%q,"size":%d,"sha256":%q}]`, toolsMediaMarker, len(toolsMediaMarkerText), hashBytes([]byte(toolsMediaMarkerText)))
			out, err := f.run(stageTools, data)
			if failure == "" {
				var result map[string]string
				if err != nil || json.Unmarshal(out, &result) != nil || result["disk_guid"] != fixtureToolsGUID || !slices.Contains(f.trace(), "protect_tools") {
					t.Fatal("staging proof missing", err)
				}
			} else if err == nil {
				t.Fatal("lost injected staging error")
			}
			f.options["fail_after"], f.options["fail"], f.options["refuse"] = "", "", ""
			if failure == "access_tools" {
				before := f.trace()
				f.options["refuse"] = "backing"
				if _, err := f.run(detachDisk, r.scriptData()); err == nil || !slices.Equal(before, f.trace()) {
					t.Fatal("cleanup mutated a disk with an unexpected backing path")
				}
				f.options["refuse"] = ""
			}
			if _, err := f.run(detachDisk, r.scriptData()); err != nil {
				t.Fatal("tools cleanup failed", err)
			}
			state := f.readState()
			trace := f.trace()
			if state["tools_attached"] != false || state["tools_access"] != false || !slices.Contains(trace, "detach_tools") ||
				slices.Contains(trace, "remove_letter") || slices.Contains(trace, "remove_staging") ||
				slices.Contains(trace, "remove_tools") != (failure != "mount_tools") {
				t.Fatal("cleanup leaked an owned object or removed an unrelated access path", trace)
			}
		})
	}
}

func TestGuestToolsMedia(t *testing.T) {
	const mocks = `
$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
$script:offline=$d.case -eq 'offline'
$script:letter=if(!$script:offline){'Q'}
$script:actions=@()
function Get-Disk($Number) {
 [pscustomobject]@{Number=17;Guid=$d.guid;IsOffline=$script:offline;IsReadOnly=$d.case -ne 'writable';PartitionStyle='GPT'}
}

function Set-Disk($InputObject,$IsOffline) {
 if($IsOffline -or $InputObject.Guid -ine $d.guid -or !$InputObject.IsReadOnly){throw 'wrong disk mutation'}
 $script:offline=$false;$script:actions+='online'
}
function Get-Partition($DiskNumber) {
 if($DiskNumber -ne 17 -or $script:offline){throw 'wrong disk partition'}
 [pscustomobject]@{PartitionNumber=1;GptType='{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'}
}
function Get-Volume($Partition) {
 $path='fixture-volume'
 if($Partition -and $d.case -eq 'foreign'){$path='foreign-volume'}
 $type=if($d.case -eq 'optical'){5}else{3}
 $v=[pscustomobject]@{DriveLetter=$script:letter;FileSystemLabel='HCSTOOLS';FileSystem='NTFS';Path=$path;CimInstanceProperties=@{DriveType=@{Value=$type}}}
 $v
 if(!$Partition -and $d.case -eq 'duplicate'){$v}
}
function Add-PartitionAccessPath($DiskNumber,$PartitionNumber,[switch]$AssignDriveLetter) {
 if($DiskNumber -ne 17 -or $PartitionNumber -ne 1 -or !$AssignDriveLetter){throw 'wrong letter assignment'}
 $script:letter='Q';$script:actions+='letter'
}
try{$root=Get-FactoryToolsRoot $d.guid}catch{$root='refused'}
[Console]::Out.Write(($root+':'+($script:actions -join ',')))
`
	for _, tc := range []struct{ name, want string }{
		{"online", `Q:\:`},
		{"offline", `Q:\:online,letter`},
		{"writable", "refused:"},
		{"duplicate", "refused:"},
		{"foreign", "refused:"},
		{"optical", "refused:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			input, _ := json.Marshal(map[string]string{"case": tc.name, "guid": fixtureToolsGUID})
			if got := runTestPS(t, "$ErrorActionPreference='Stop'\n"+guestToolsMedia+mocks, input); got != tc.want {
				t.Fatalf("tools media result %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGuestToolsReadOnlyDefenderProbe(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bivouac-tools-media.txt")
	if err := os.WriteFile(file, []byte("HCSTOOLS"), 0600); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(file)
	const mocks = `
$fixture=[Console]::In.ReadToEnd()|ConvertFrom-Json
$root=[IO.Path]::GetDirectoryName($fixture)+'\'
function New-ExclusionProbe {throw 'attempted write to tools media'}
function Remove-Item {throw 'attempted delete from tools media'}
function Invoke-ExclusionCheck($Tool,$Path) {
 if($Path -cne $fixture -or !(Test-Path -LiteralPath $Path -PathType Leaf)){throw 'wrong tools probe'}
 return @{exit=0;lines=@('file is excluded')}
}
$check=Test-DefenderExclusion 'fixture' $root $root
if(!$check.excluded){throw 'tools exclusion was not proved'}
[Console]::Out.Write('verified')
`
	if got := runTestPS(t, "$ErrorActionPreference='Stop'\n"+guestDefender+mocks, data); got != "verified" {
		t.Fatal("read-only exclusion proof failed")
	}
}
