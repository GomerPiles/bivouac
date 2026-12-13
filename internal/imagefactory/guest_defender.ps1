# Only the verified factory agent invokes these functions.
function Read-Optional($Object,[string]$Name) {
 if($null -ne $Object -and $Object.PSObject.Properties[$Name]){return $Object.$Name}
 return $null
}

function Read-PolicyDword([string]$Path,[string]$Name,[int]$Expected) {
 $key=Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
 if(!$key){return $false}
 try{
  return ($Name -in $key.GetValueNames() -and $key.GetValueKind($Name) -eq 'DWord' -and $key.GetValue($Name) -eq $Expected)
 }finally{$key.Close()}
}

function Get-FixedRoots {
 # Lettered fixed volumes are the drives jobs use. Unlettered ones (the EFI
 # system partition) have no path a job can reach and are not excluded.
 foreach($volume in @(Get-CimInstance Win32_Volume -Filter 'DriveType = 3')){
  if($volume.DriveLetter -match '^[A-Z]:$'){ $volume.DriveLetter+'\' }
 }
}

function New-ExclusionProbe([string]$Root) {
 # MpCmdRun checks only an existing path. CreateNew keeps the file factory-owned:
 # a preexisting file of that name fails the check rather than being deleted.
 $path=$Root+'bivouac-exclusion-check.tmp'
 [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None).Dispose()
 return $path
}

function Invoke-ExclusionCheck([string]$Tool,[string]$Path) {
 $ErrorActionPreference='Continue'
 $global:LASTEXITCODE=$null
 $lines=@(& $Tool @('-CheckExclusion','-Path',$Path) 2>&1 | ForEach-Object {[string]$_})
 $code=if($null -eq $LASTEXITCODE){-1}else{[int]$LASTEXITCODE}
 return @{exit=$code;lines=$lines}
}

function Test-DefenderExclusion([string]$Tool,[string]$Root,[string]$ReadOnlyRoot) {
 # Only the exit code and a fixed-pattern verdict leave this function.
 # Use the pre-staged descendant on read-only tools media.
 $readOnly=$ReadOnlyRoot -and $ReadOnlyRoot -ieq $Root
 $path=if($readOnly){Join-Path $Root 'bivouac-tools-media.txt'}else{New-ExclusionProbe $Root}
 try{$result=Invoke-ExclusionCheck $Tool $path}
 finally{if(!$readOnly){Remove-Item -Force -LiteralPath $path -ErrorAction SilentlyContinue}}
 $excluded=$result.exit -eq 0 -and @($result.lines | Where-Object {$_ -match '\bis excluded\b'}).Count -gt 0 -and
  @($result.lines | Where-Object {$_ -match '\bis not excluded\b'}).Count -eq 0
 return @{exit=$result.exit;excluded=$excluded}
}

function Get-DefenderTool([string]$Version) {
 if($Version -match '^\d{1,9}\.\d{1,9}\.\d{1,9}\.\d{1,9}$'){
  $base=Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
  $platform=@(Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue |
   Where-Object {$_.Name -match ('^'+[regex]::Escape($Version)+'(?:-[0-9]+)?$')} | Sort-Object Name -Descending)
  foreach($dir in $platform){
   $tool=Join-Path $dir.FullName 'MpCmdRun.exe'
   if(Test-Path -LiteralPath $tool -PathType Leaf){return $tool}
  }
 }
 return (Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe')
}

function Get-DefenderVersion([string]$Value) {
 $parts=[uint32[]]@(0,0,0,0)
 if($Value -match '^\d{1,9}\.\d{1,9}\.\d{1,9}\.\d{1,9}$'){$parts=[uint32[]]($Value.Split('.'))}
 return ,$parts
}

function Get-TamperSource($Value) {
 if($null -eq $Value){return $null}
 switch -Regex ([string]$Value){
  '^(UI|Local|User)$' {return 1}
  '^(MDM|Intune)$' {return 2}
  '^(ATP|MDE|Defender for Endpoint)$' {return 3}
  '^(ConfigMgr|Configuration Manager)$' {return 4}
  '^Default$' {return 5}
  '^ECS$' {return 6}
  default {return 0} # Exposed with an unrecognized source.
 }
}

function Read-TamperProtectionDword {
 try{
  $key=Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' -ErrorAction Stop
  try{
   if($key.GetValueKind('TamperProtection') -eq 'DWord'){
    return [uint32]([long]$key.GetValue('TamperProtection') -band 4294967295L)
   }
  }finally{$key.Close()}
 }catch{}
 return $null
}

function Get-BlockedDefenderChanges {
 try{
  # Count records without reading or returning their free-text messages.
  return [uint32]@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=5013}).Count
 }catch{
  if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*'){return [uint32]0}
  return $null
 }
}

function Get-DefenderScanTask {
 Get-ScheduledTask | Where-Object {$_.TaskPath -eq '\Microsoft\Windows\Windows Defender\' -and $_.TaskName -eq 'Windows Defender Scheduled Scan'}
}

function Set-DefenderTiming {
 # A scheduled check at 03:00 UTC, with no age-based catch-up. The
 # platform channel delays rollout; Windows Update supplies no clone-relative
 # platform schedule. Keep update sources available for normal servicing.
 $settings=@{SignatureUpdateInterval=0;SignatureScheduleDay=0;SignatureScheduleTime=[DateTime]::Today.AddHours(3);SignatureUpdateCatchupInterval=0;PlatformUpdatesChannel=6}
 foreach($name in $settings.Keys){
  $argument=@{};$argument[$name]=$settings[$name]
  try{Set-MpPreference @argument -ErrorAction Stop | Out-Null}catch{}
 }
}

function Read-DefenderPolicy([string]$Mode,[bool]$Apply,[bool]$OfflineTamperWritten,[string]$ToolsRoot) {
 $status=Get-MpComputerStatus
 $roots=@(Get-FixedRoots | Sort-Object -Unique)
 if($roots.Count -lt 1 -or $roots.Count -gt 64){throw 'fixed volume count out of bounds'}
 if($Apply){
  foreach($root in $roots){
   # The checks below are authoritative even if the write reports success.
   try{Add-MpPreference -ExclusionPath $root -ErrorAction Stop | Out-Null}catch{}
  }
  Set-DefenderTiming
 }
 $registry='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
 $preferences=@('DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning')
 $attempted=$Apply -and $Mode -ceq 'exclusions-tamper' -and $OfflineTamperWritten -and (Read-Optional $status 'IsTamperProtected') -eq $false
 $errors=0
 if($attempted){
  for($i=0;$i -lt $preferences.Count;$i++){
   $name=$preferences[$i]
   if($i -lt 3){try{Set-SetupDword $registry $name 1}catch{$errors++}}
   $argument=@{};$argument[$name]=$true
   try{Set-MpPreference @argument -ErrorAction Stop | Out-Null}catch{$errors++}
  }
  try{
   Get-DefenderScanTask | Disable-ScheduledTask -ErrorAction Stop | Out-Null
  }catch{$errors++}
 }
 $prefs=Get-MpPreference
 $status=Get-MpComputerStatus
 $scanEnabled=$null
 try{$scanEnabled=[bool]@(Get-DefenderScanTask | Where-Object {$_.Settings.Enabled}).Count}catch{}
 $policyMask=0
 for($i=0;$i -lt 3;$i++){
  try{if(Read-PolicyDword $registry $preferences[$i] 1){$policyMask=$policyMask -bor (1 -shl $i)}}catch{}
 }
 $tool=Get-DefenderTool $status.AMProductVersion
 $checks=@(foreach($root in $roots){
  # A descendant file avoids accepting an exclusion for only the root itself.
  # The engine applies a new exclusion asynchronously; allow it to settle.
  for($try=0;$try -lt 10;$try++){
   $check=Test-DefenderExclusion $tool $root $ToolsRoot
   if($check.excluded -or !$Apply){break}
   Start-Sleep -Seconds 3
  }
  $listed=@($prefs.ExclusionPath | Where-Object {$_ -and $_.TrimEnd('\') -ieq $root.TrimEnd('\')}).Count -gt 0
  @{root_listed=$listed;check_exit=$check.exit;excluded=$check.excluded}
 })
 $minute=$null
 $schedule=Read-Optional $prefs 'SignatureScheduleTime'
 if($schedule -is [DateTime]){$minute=$schedule.Hour*60+$schedule.Minute}
 if($schedule -is [TimeSpan]){$minute=[int]$schedule.TotalMinutes}
 $effective=@{
  antivirus_enabled=(Read-Optional $status 'AntivirusEnabled')
  realtime_enabled=(Read-Optional $status 'RealTimeProtectionEnabled')
  behavior_enabled=(Read-Optional $status 'BehaviorMonitorEnabled')
  ioav_enabled=(Read-Optional $status 'IoavProtectionEnabled')
  on_access_enabled=(Read-Optional $status 'OnAccessProtectionEnabled')
  scheduled_scan_enabled=$scanEnabled
 }
 $flags=@($effective.realtime_enabled,$effective.behavior_enabled,$effective.ioav_enabled,$effective.scheduled_scan_enabled)
 $runtimeOff=$null
 if($flags -contains $true){$runtimeOff=$false}
 elseif($flags -notcontains $null){$runtimeOff=$true}
 return @{
  tamper_protected=(Read-Optional $status 'IsTamperProtected')
  tamper_source=(Get-TamperSource (Read-Optional $status 'TamperProtectionSource'))
  tamper_protection_dword=(Read-TamperProtectionDword)
  scan_changes_attempted=$attempted;scan_change_errors=$errors
  template_scan_runtime_off=$runtimeOff
  requested=@{
   realtime_disabled=(Read-Optional $prefs $preferences[0])
   behavior_disabled=(Read-Optional $prefs $preferences[1])
   ioav_disabled=(Read-Optional $prefs $preferences[2])
   script_disabled=(Read-Optional $prefs $preferences[3])
   scan_registry_mask=$policyMask
   signature_day=(Read-Optional $prefs 'SignatureScheduleDay')
   signature_minute_utc=$minute
   signature_catchup_days=(Read-Optional $prefs 'SignatureUpdateCatchupInterval')
   signature_interval_hours=(Read-Optional $prefs 'SignatureUpdateInterval')
   platform_channel=(Read-Optional $prefs 'PlatformUpdatesChannel')
  }
  effective=$effective
  platform_version=(Get-DefenderVersion $status.AMProductVersion)
  signature_version=(Get-DefenderVersion $status.AntivirusSignatureVersion)
  blocked_changes_5013=(Get-BlockedDefenderChanges)
  fixed_volumes=$roots.Count;exclusions=$checks
 }
}
