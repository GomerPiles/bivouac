//go:build windows

package imagefactory

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDefenderPolicyObservations(t *testing.T) {
	for _, tc := range []struct {
		name, mode                               string
		tamper, apply, uncovered, failB, written bool
		live                                     uint32
	}{
		{name: "A", mode: defenderExclusions, apply: true},
		{name: "failed offline write with tamper on", mode: defenderTamper, apply: true, tamper: true, live: 5},
		{name: "failed offline write with tamper off", mode: defenderTamper, apply: true, live: 4},
		{name: "successful offline write with tamper on", mode: defenderTamper, apply: true, written: true, tamper: true, live: 4},
		{name: "successful offline write with tamper off", mode: defenderTamper, apply: true, written: true, live: 4},
		{name: "B attempted with a failed script preference write", mode: defenderTamper, apply: true, written: true, failB: true, live: 4},
		{name: "post-reboot scan runtime off", mode: defenderTamper, written: true, live: 4},
		{name: "post-reboot Tamper Protection returned", mode: defenderTamper, written: true, tamper: true, live: 5},
		{name: "post-reboot A coverage regression", mode: defenderTamper, uncovered: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			input, _ := json.Marshal(map[string]any{"mode": tc.mode, "tamper": tc.tamper, "apply": tc.apply, "missing": tc.uncovered, "fail": tc.failB, "written": tc.written, "live": tc.live})
			script := guestDefender + `
$d=[Console]::In.ReadToEnd() | ConvertFrom-Json
$script:roots=@('C:\','D:\')
$script:added=0
$script:scanWrites=0
$script:scheduledDisabled=(!$d.apply -and $d.written -and !$d.tamper)
function Get-CimInstance($Class,$Filter){
 if($Class -ne 'Win32_Volume' -or $Filter -ne 'DriveType = 3'){throw 'volume selector'}
 [pscustomobject]@{DriveLetter='C:'}
 [pscustomobject]@{DriveLetter='D:'}
 [pscustomobject]@{DriveLetter=$null;DeviceID='\\?\Volume{00112233-4455-6677-8899-aabbccddeeff}\'}
}
function Add-MpPreference($ExclusionPath,$ErrorAction){
 if($ExclusionPath -notin $script:roots){throw 'wrong root'}
 $script:added++
}
function Get-MpPreference {
 [pscustomobject]@{ExclusionPath=$script:roots;DisableRealtimeMonitoring=$true;DisableScriptScanning=$false;SignatureScheduleDay=0}
}
function Get-MpComputerStatus {
 $scan=($script:scanWrites -eq 0 -and !$script:scheduledDisabled)
 [pscustomobject]@{IsTamperProtected=$d.tamper;TamperProtectionSource='UI';RealTimeProtectionEnabled=$scan;BehaviorMonitorEnabled=$scan;IoavProtectionEnabled=$scan;AMProductVersion='4.18.2411.5';AntivirusSignatureVersion='1.2.3.4'}
}
function Get-Item($LiteralPath,$ErrorAction){
 if($LiteralPath -cne 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' -or !$d.live){throw 'fixture absent'}
 $key=[pscustomobject]@{Live=$d.live}
 $key | Add-Member -MemberType ScriptMethod -Name GetValueKind -Value {param($name) if($name -eq 'TamperProtection'){return 'DWord'}}
 $key | Add-Member -MemberType ScriptMethod -Name GetValue -Value {param($name) if($name -eq 'TamperProtection'){return $this.Live}}
 $key | Add-Member -MemberType ScriptMethod -Name Close -Value {}
 return $key
}
function Set-SetupDword($Path,$Name,$Value) {}
function Read-PolicyDword($Path,$Name,$Value){return $Name -ne 'DisableBehaviorMonitoring'}
function Set-MpPreference {
 param($DisableRealtimeMonitoring,$DisableBehaviorMonitoring,$DisableIOAVProtection,$DisableScriptScanning,$SignatureUpdateInterval,$SignatureScheduleDay,$SignatureScheduleTime,$SignatureUpdateCatchupInterval,$PlatformUpdatesChannel,$ErrorAction)
 if($DisableRealtimeMonitoring -or $DisableBehaviorMonitoring -or $DisableIOAVProtection -or $DisableScriptScanning){$script:scanWrites++}
 if($d.fail -and $DisableScriptScanning){throw 'script preference refused'}
}
function Get-ScheduledTask {
 [pscustomobject]@{TaskPath='\Microsoft\Windows\Windows Defender\';TaskName='Windows Defender Scheduled Scan';Settings=@{Enabled=(!$script:scheduledDisabled)}}
}
function Disable-ScheduledTask {param([Parameter(ValueFromPipeline)]$Task) process{$script:scheduledDisabled=$true}}
function Get-DefenderTool($Version){'fixture'}
function Get-WinEvent($FilterHashtable){if($FilterHashtable.Id -eq 5013){1;2}}
function New-ExclusionProbe($Root){$Root+'bivouac-exclusion-check.tmp'}
function Start-Sleep {}
function Remove-Item {}
function Invoke-ExclusionCheck($Tool,$Path){
 if($Tool -cne 'fixture' -or $Path -notlike '?:\bivouac-exclusion-check.tmp'){throw 'wrong exclusion check'}
 if($d.missing -and !$Path.StartsWith('C:')){return @{exit=0;lines=@("$Path is not excluded from scanning")}}
 return @{exit=0;lines=@("$Path is excluded from scanning")}
}
$facts=Read-DefenderPolicy $d.mode $d.apply $d.written
[Console]::Out.Write((@{facts=$facts;adds=$script:added;scanWrites=$script:scanWrites}|ConvertTo-Json -Compress -Depth 6))
`
			var report struct {
				Facts            defenderObservation
				Adds, ScanWrites int
			}
			if err := json.Unmarshal([]byte(runTestPS(t, script, input)), &report); err != nil {
				t.Fatal("Defender fixture did not return typed facts", err)
			}
			f := report.Facts
			if f.TamperProtected == nil || *f.TamperProtected != tc.tamper || f.TamperSource == nil || *f.TamperSource != 1 ||
				f.Requested == nil || f.Requested.RealtimeDisabled == nil || !*f.Requested.RealtimeDisabled ||
				f.Effective == nil || f.Effective.RealtimeEnabled == nil ||
				f.BlockedChanges == nil || *f.BlockedChanges != 2 || f.Platform != [4]uint32{4, 18, 2411, 5} || f.Signature != [4]uint32{1, 2, 3, 4} {
				t.Fatal("requested and effective Defender facts were not independently recorded")
			}
			if (f.TamperDWORD == nil) != (tc.live == 0) || (f.TamperDWORD != nil && *f.TamperDWORD != tc.live) {
				t.Fatal("live Defender DWORD readback differs")
			}
			wantScan := tc.written && !tc.tamper && tc.apply
			wantRuntimeOff := tc.written && !tc.tamper
			if f.TemplateScanRuntimeOff == nil || *f.TemplateScanRuntimeOff != wantRuntimeOff || *f.Effective.RealtimeEnabled == wantRuntimeOff ||
				f.ScanAttempted != wantScan || (report.ScanWrites == 4) != wantScan {
				t.Fatal("scan attempt or runtime verification differs")
			}
			if f.FixedVolumes != 2 || len(f.Exclusions) != 2 || (f.uncovered() != 0) != tc.uncovered || (f.ScanErrors != 0) != tc.failB ||
				(report.Adds == 2) != tc.apply {
				t.Fatal("exclusion coverage or best-effort scan controls differed")
			}
			if tc.uncovered {
				o := policyObservation{Defender: &f}
				if err := o.verify(false); err == nil || !strings.Contains(err.Error(), "uncovered=1") {
					t.Fatal("effective coverage failure was not reported")
				}
			}
		})
	}
}

func TestBackgroundPolicyReadbacks(t *testing.T) {
	script := guestDefender + guestBackground + `
$script:registry=@{}
$script:disabled=0
function Set-SetupDword($Path,$Name,$Value){$script:registry[$Name]=$Value}
function Read-PolicyDword($Path,$Name,$Expected){return ($script:registry.ContainsKey($Name) -and $script:registry[$Name] -eq $Expected)}
function Set-Service($Name,$StartupType){}
function Stop-Service($Name){}
function Get-Service {
 param($Name,$ErrorAction)
 if($Name -eq 'WSearch'){
  $search=[pscustomobject]@{Status='Stopped';StartType='Disabled'}
  $search | Add-Member -MemberType ScriptMethod -Name WaitForStatus -Value {param($status,$time)}
  return $search
 }
 [pscustomobject]@{Name='edgeupdate';Status='Stopped';StartType='Disabled'}
}
function Set-TimeZone($Id){if($Id -ne 'UTC'){throw 'unexpected time zone'}}
function Get-TimeZone {return @{Id='UTC'}}
function Invoke-ImageTool($Path,$Arguments){if($Arguments[0] -ne '/setactive'){throw 'power plan'};return 0}
function Test-HighPerformance {return $true}
function New-Object($ComObject){return @{Settings=@{NotificationLevel=1}}}
function Get-CimInstance($Class){return @{PartOfDomain=$false}}
function Get-Process($Name,$ErrorAction){}
function Get-EdgeUpdateTasks {
 [pscustomobject]@{Settings=@{Enabled=($script:disabled -eq 0)};State='Ready'}
}
function Disable-ScheduledTask {param([Parameter(ValueFromPipeline)]$Task) process{$script:disabled++}}
function Read-DefenderPolicy($Mode,$Apply){
 return @{requested=@{signature_day=0;signature_minute_utc=180;signature_interval_hours=0;signature_catchup_days=0;platform_channel=6}}
}
$applied=Read-FactoryPolicy 'exclusions' $true
$script:registry.Remove('AutoDownload')
$checked=Read-FactoryPolicy 'exclusions' $false
[Console]::Out.Write((@{applied=$applied.background;checked=$checked.background;disabled=$script:disabled}|ConvertTo-Json -Compress -Depth 6))
`
	var report struct {
		Applied, Checked backgroundObservation
		Disabled         int
	}
	if json.Unmarshal([]byte(runTestPS(t, script, nil)), &report) != nil {
		t.Fatal("background fixture did not return typed facts")
	}
	applied := report.Applied
	for _, rb := range []policyReadback{applied.WindowsUpdate, applied.StoreUpdate, applied.EdgeStartup, applied.EdgeBackground, applied.EdgeUpdate, applied.OneDrive, applied.Maintenance} {
		if !rb.RegistryMatches {
			t.Fatal("background policy readback absent")
		}
	}
	if !applied.SearchStopped || !applied.SearchDisabled || !applied.HighPerformance || !applied.UTC || !applied.SignatureTiming || !applied.PlatformTiming ||
		applied.WindowsUpdate.EffectiveOff == nil || !*applied.WindowsUpdate.EffectiveOff || applied.EdgeUpdate.EffectiveOff == nil || !*applied.EdgeUpdate.EffectiveOff ||
		report.Disabled != 1 || report.Checked.StoreUpdate.RegistryMatches || report.Checked.StoreUpdate.EffectiveOff != nil {
		t.Fatalf("runtime evidence, Edge fallback, or drift readback differs: %+v %+v %d", applied, report.Checked.StoreUpdate, report.Disabled)
	}
}

func TestQuiescenceFacts(t *testing.T) {
	for _, tc := range []struct{ field, failure string }{
		{"", ""}, {"reboot", "reboot_mask=4"}, {"pnp", "pnp_wait=258"}, {"device", "device_problems=1"},
		{"runonce", "run_once=2"}, {"ngen", "ngen_mask=8"}, {"timeout", "ngen_mask=2 ngen_timeout_mask=2 ngen_x86_drain_ms=100 ngen_x64_drain_ms=200"}, {"cache", "cache_bytes=0"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			t.Parallel()
			input, _ := json.Marshal(tc.field)
			script := guestQuiescence + `
$case=[Console]::In.ReadToEnd()|ConvertFrom-Json
$script:saved=$false
$script:ngenRuns=0
$env:PSModuleAnalysisCachePath='fixture-original'
function Get-FactoryRebootMask {if($case -eq 'reboot'){return 4};return 0}
function Get-FactoryPnPWait {if($case -eq 'pnp'){return 258};return 0}
function Get-FactoryDeviceProblems {if($case -eq 'device'){return 1};return 0}
function Get-FactoryRunOnce {if($case -eq 'runonce'){return 2};return 0}
function Get-FactoryCacheSize {if($script:saved){return 2048};return 0}
function Invoke-QuiescenceProcess($Tool,$Arguments,$TimeoutMS){
 if($Arguments.Count -ne 1 -or $Arguments[0] -cne 'executeQueuedItems'){throw 'wrong native arguments'}
 $script:ngenRuns++
 if($TimeoutMS -ne @(55000,165000,12000,12000)[$script:ngenRuns-1]){throw 'wrong native timeout'}
 $run=@{Code=0;TimedOut=$false;OutputComplete=$true;HasStderr=$false;Output='Microsoft (R) CLR Native Image Generator - Version 4.8.10002.0';Milliseconds=($script:ngenRuns*100)}
 if($script:ngenRuns -eq 2 -and $case -eq 'timeout'){$run.TimedOut=$true;$run.Code=-1}
 if($script:ngenRuns -eq 4 -and $case -eq 'ngen'){$run.Output+=[string][char]10+'Compiling assembly Example'}
 return $run
}

function Invoke-FactoryPowerShell($Timeout,$Hold){
 if($Timeout -eq 25000){
  if($env:PSModuleAnalysisCachePath -cne 'nul' -or $Hold){throw 'expected cold child'}
  return 8700
 }
 if($env:PSModuleAnalysisCachePath -cne 'fixture-original'){throw 'measurement cache override leaked'}
 if($Hold -and $case -ne 'cache'){$script:saved=$true}
 if($script:saved){return 400}
 return 8700
}
[Console]::Out.Write(((Read-FactoryQuiescence)|ConvertTo-Json -Compress))
`
			var q quiescenceObservation
			if json.Unmarshal([]byte(runTestPS(t, script, input)), &q) != nil {
				t.Fatal("quiescence fixture did not return typed facts")
			}
			o := policyObservation{Defender: &defenderObservation{}, Background: &backgroundObservation{SearchStopped: true, SearchDisabled: true, HighPerformance: true, UTC: true}, Quiet: &q}
			err := o.verify(true)
			if tc.failure == "" {
				if err != nil || q.CacheBytes != 2048 || q.FirstMS != 8700 || q.WarmMS != 400 || q.NGenX86DrainMS != 100 || q.NGenX64DrainMS != 200 {
					t.Fatal("cache warming facts differ")
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.failure) {
				t.Fatal("numeric quiescence refusal missing")
			}
		})
	}
}

func TestNGenEmptyResult(t *testing.T) {
	script := guestQuiescence + `
$ErrorActionPreference='Stop'
$banner=@('Microsoft (R) CLR Native Image Generator - Version 4.8.10002.0','Copyright (c) Microsoft Corporation. All rights reserved.','','') -join [char]10
$run=@{Code=0;OutputComplete=$true;HasStderr=$false;TimedOut=$false;Output=$banner}
foreach($suffix in @('','All compilation targets are up to date.','Compilation targets are already up-to-date','No queued items.')){
 $run.Output=$banner+$suffix
 if(!(Test-NGenEmpty $run)){throw 'idle output refused'}
}
$run.Output=$banner+'Compiling assembly Example'+[char]10+'All compilation targets are up to date.'
if(Test-NGenEmpty $run){throw 'compilation output accepted'}
$run.Output=$banner
$run.Code=1
if(Test-NGenEmpty $run){throw 'native failure accepted'}
$run.Code=0;$run.HasStderr=$true
if(Test-NGenEmpty $run){throw 'stderr accepted'}
$run.HasStderr=$false;$run.OutputComplete=$false
if(Test-NGenEmpty $run){throw 'truncated output accepted'}
[Console]::Out.Write('ngen outputs checked')
`
	if runTestPS(t, script, nil) != "ngen outputs checked" {
		t.Fatal("NGen output verification failed")
	}
}

func TestQuiescenceProcessTimeout(t *testing.T) {
	script := guestQuiescence + `
$ErrorActionPreference='Stop'
$tool=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$command='[Console]::Write("fixture");exit 7'
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$run=Invoke-QuiescenceProcess $tool @('-NoProfile','-EncodedCommand',$encoded) 12000
if($run.Code -ne 7 -or $run.TimedOut -or !$run.OutputComplete -or $run.Output -cne 'fixture'){throw 'native exit facts differ'}
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('[Threading.Thread]::Sleep(30000)'))
$run=Invoke-QuiescenceProcess $tool @('-NoProfile','-EncodedCommand',$encoded) 1500
if(!$run.TimedOut -or $run.Code -ne -1 -or $run.Milliseconds -lt 1500 -or $run.Milliseconds -ge 10000){throw 'timeout facts differ'}
[Console]::Out.Write('bounded child')
`
	if runTestPS(t, script, nil) != "bounded child" {
		t.Fatal("bounded child execution failed")
	}
}

func TestExclusionProbeOwnership(t *testing.T) {
	root := t.TempDir() + `\`
	input, _ := json.Marshal(map[string]any{"root": root})
	script := guestDefender + `
$d=[Console]::In.ReadToEnd() | ConvertFrom-Json
$path=New-ExclusionProbe $d.root
$created=(Test-Path -LiteralPath $path -PathType Leaf)
[IO.File]::WriteAllText($path,'preexisting')
$refused=$false
try{New-ExclusionProbe $d.root | Out-Null}catch{$refused=$true}
[Console]::Out.Write((@{created=$created;refused=$refused;kept=([IO.File]::ReadAllText($path) -ceq 'preexisting')}|ConvertTo-Json -Compress))
`
	var got struct{ Created, Refused, Kept bool }
	if err := json.Unmarshal([]byte(runTestPS(t, script, input)), &got); err != nil || !got.Created || !got.Refused || !got.Kept {
		t.Fatalf("exclusion probe must create a new file and refuse an existing one: %+v %v", got, err)
	}
}
