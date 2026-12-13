function Read-BackgroundDword([bool]$Apply,[string]$Path,[string]$Name,[int]$Value) {
 if($Apply){try{Set-SetupDword $Path $Name $Value}catch{}}
 try{$matches=Read-PolicyDword $Path $Name $Value}catch{$matches=$false}
 return @{registry_matches=$matches;effective_off=$null}
}

function Get-EdgeUpdateTasks {
 Get-ScheduledTask | Where-Object {
  $_.TaskPath -eq '\' -and $_.TaskName -match '^MicrosoftEdgeUpdateTaskMachine(?:Core|UA)(?:\{[0-9a-f-]{36}\})?$'
 }
}

function Get-EdgeUpdateServices {
 Get-Service | Where-Object {$_.Name -in @('edgeupdate','edgeupdatem')}
}

function Read-EdgeUpdate([bool]$Apply) {
 $policy=Read-BackgroundDword $Apply 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' 'UpdateDefault' 0
 $joined=$null;$tasks=$null;$active=$null;$services=$null
 try{$joined=(Get-CimInstance Win32_ComputerSystem).PartOfDomain}catch{}
 try{
  # Microsoft documents this policy as AD-domain-only. Only the explicit
  # workgroup result permits the fallback to these Edge updater entry points.
  if($Apply -and $joined -eq $false){
   foreach($task in @(Get-EdgeUpdateTasks | Where-Object {$_.Settings.Enabled})){
    try{$task | Disable-ScheduledTask -ErrorAction Stop | Out-Null}catch{}
   }
   foreach($service in @(Get-EdgeUpdateServices)){
    try{
     Set-Service -Name $service.Name -StartupType Disabled
     if($service.Status -ne 'Stopped'){Stop-Service -Name $service.Name}
    }catch{}
   }
  }
  $allTasks=@(Get-EdgeUpdateTasks)
  $allServices=@(Get-EdgeUpdateServices)
  $tasks=$allTasks.Count
  $active=@($allTasks | Where-Object {$_.Settings.Enabled -or $_.State -in @('Running','Queued')}).Count
  $services=@($allServices | Where-Object {$_.StartType -ne 'Disabled' -or $_.Status -ne 'Stopped'}).Count
  if($joined -eq $false -and ($tasks+$allServices.Count -gt 0)){
   $policy.effective_off=($active -eq 0 -and $services -eq 0 -and @(Get-Process -Name MicrosoftEdgeUpdate -ErrorAction SilentlyContinue).Count -eq 0)
  }
 }catch{}
 return @{policy=$policy;domain=$joined;tasks=$tasks;active=$active;services=$services}
}

function Test-HighPerformance {
 $arguments=@('/getactivescheme')
 $ErrorActionPreference='Continue'
 $global:LASTEXITCODE=$null
 $output=& (Join-Path $env:SystemRoot 'System32\powercfg.exe') @arguments 2>&1
 return ($LASTEXITCODE -eq 0 -and ($output -join ' ') -match '\b8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c\b')
}

function Read-BackgroundPolicy([bool]$Apply) {
 if($Apply){
  try{
   Set-Service -Name WSearch -StartupType Disabled
   Stop-Service -Name WSearch
   (Get-Service -Name WSearch).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))
  }catch{}
  # Change the time zone before setting Defender's local-time schedule.
  try{Set-TimeZone -Id UTC}catch{}
  $null=Invoke-ImageTool (Join-Path $env:SystemRoot 'System32\powercfg.exe') @('/setactive','8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c')
 }
 $search=Get-Service -Name WSearch -ErrorAction SilentlyContinue
 $wu=Read-BackgroundDword $Apply 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 1
 $wuLevel=$null
 try{
  $wuLevel=[int](New-Object -ComObject Microsoft.Update.AutoUpdate).Settings.NotificationLevel
  if($wuLevel -in @(1,2,3,4)){$wu.effective_off=($wuLevel -eq 1)}
 }catch{}
 $store=Read-BackgroundDword $Apply 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' 'AutoDownload' 2
 $edge='HKLM:\SOFTWARE\Policies\Microsoft\Edge'
 $startup=Read-BackgroundDword $Apply $edge 'StartupBoostEnabled' 0
 $background=Read-BackgroundDword $Apply $edge 'BackgroundModeEnabled' 0
 $edgeUpdate=Read-EdgeUpdate $Apply
 $oneDrive='HKLM:\SOFTWARE\Policies\Microsoft\OneDrive'
 $one=Read-BackgroundDword $Apply $oneDrive 'PreventNetworkTrafficPreUserSignIn' 1
 $autoConfig=Read-BackgroundDword $Apply $oneDrive 'DisableAutoConfig' 3
 $one.registry_matches=$one.registry_matches -and $autoConfig.registry_matches
 $maintenance=Read-BackgroundDword $Apply 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance' 'MaintenanceDisabled' 1
 return @{
  search_stopped=($search.Status -eq 'Stopped');search_disabled=($search.StartType -eq 'Disabled')
  windows_update=$wu;windows_update_notification_level=$wuLevel;store_update=$store
  edge_startup=$startup;edge_background=$background;edge_update=$edgeUpdate.policy
  edge_domain_joined=$edgeUpdate.domain;edge_update_tasks=$edgeUpdate.tasks;edge_update_active=$edgeUpdate.active;edge_update_services=$edgeUpdate.services
  edge_process_count=@(Get-Process -Name msedge -ErrorAction SilentlyContinue).Count
  onedrive=$one;onedrive_process_count=@(Get-Process -Name OneDrive,OneDriveSetup -ErrorAction SilentlyContinue).Count
  maintenance=$maintenance;high_performance=(Test-HighPerformance);utc=((Get-TimeZone).Id -eq 'UTC')
 }
}

function Read-FactoryPolicy([string]$Mode,[bool]$Apply,[bool]$OfflineTamperWritten,[string]$ToolsDiskGuid) {
 $toolsRoot=if($ToolsDiskGuid){Get-FactoryToolsRoot $ToolsDiskGuid}
 $background=Read-BackgroundPolicy $Apply
 $defender=Read-DefenderPolicy $Mode $Apply $OfflineTamperWritten $toolsRoot
 $prefs=$defender.requested
 $background.signature_timing_readback=($prefs.signature_day -eq 0 -and $prefs.signature_interval_hours -eq 0 -and $prefs.signature_minute_utc -eq 180 -and $prefs.signature_catchup_days -eq 0)
 $background.platform_timing_readback=($prefs.platform_channel -eq 6)
 return @{background=$background;defender=$defender}
}
