function Get-FactoryRebootMask {
 $pending=Get-ServicingReboot
 $session=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
 try{
  foreach($name in @('PendingFileRenameOperations','PendingFileRenameOperations2')){
   if(@($session.GetValue($name) | Where-Object {$_}).Count){$pending=$pending -bor 4}
  }
 }finally{$session.Close()}
 return $pending
}

function Get-FactoryPnPWait {
 if(!('Bivouac.FactoryPnP' -as [type])){
  Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
namespace Bivouac {
 public static class FactoryPnP {
  [DllImport("cfgmgr32.dll", EntryPoint="CMP_WaitNoPendingInstallEvents")]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  public static extern uint Wait(uint milliseconds);
 }
}
"@
 }
 return [Bivouac.FactoryPnP]::Wait(15000)
}

function Get-FactoryDeviceProblems {
 return @(Get-CimInstance Win32_PnPEntity -Filter 'Present = TRUE AND ConfigManagerErrorCode <> 0').Count
}

function Get-FactoryRunOnce {
 $count=0
 foreach($path in @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
 )){
  if(Test-Path -LiteralPath $path){
   $key=Get-Item -LiteralPath $path
   try{$count+=$key.ValueCount}finally{$key.Close()}
  }
 }
 return $count
}

function Invoke-NGenQueue([string]$Tool,[bool]$VerifyEmpty) {
 $ErrorActionPreference='Continue'
 $arguments=@('executeQueuedItems')
 $global:LASTEXITCODE=$null
 $output=& $Tool @arguments 2>&1
 if($LASTEXITCODE -ne 0){return $false}
 if(!$VerifyEmpty){return $true}
 # queue status reports the service state, not queue contents. Check for
 # the exact en-US no-work result of a second executeQueuedItems operation.
 $empty=$false
 foreach($line in $output){
  $text=([string]$line).Trim()
  if(!$text -or $text -cmatch '^Microsoft \(R\) CLR Native Image Generator\s+-\s+Version [0-9.]+$' -or $text -cmatch '^Copyright \(c\) Microsoft Corporation\.\s+All rights reserved\.$'){continue}
  if($text -cne 'All compilation targets are up to date.'){return $false}
  $empty=$true
 }
 return $empty
}

function Get-FactoryNGenMask {
 $tools=@('Framework','Framework64' | ForEach-Object {Join-Path $env:SystemRoot ('Microsoft.NET\'+$_+'\v4.0.30319\ngen.exe')})
 $mask=0
 for($i=0;$i -lt $tools.Count;$i++){
  if(!(Invoke-NGenQueue $tools[$i] $false)){$mask=$mask -bor (1 -shl $i)}
 }
 for($i=0;$i -lt $tools.Count;$i++){
  if(!(Invoke-NGenQueue $tools[$i] $true)){$mask=$mask -bor (4 -shl $i)}
 }
 return $mask
}

function Invoke-FactoryPowerShell([bool]$HoldForSave) {
 $tool=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $command='Get-FileHash -InputStream ([IO.MemoryStream]::new()) -ErrorAction Stop | Out-Null'
 if($HoldForSave){
  # Module discovery saves asynchronously. Keep one autoloading child
  # alive long enough to write the account's cache on a cold profile.
  $command+=';$path=[IO.Path]::Combine($env:LOCALAPPDATA,''Microsoft\Windows\PowerShell\ModuleAnalysisCache'');$wait=[Diagnostics.Stopwatch]::StartNew();while(![IO.File]::Exists($path) -and $wait.Elapsed.TotalSeconds -lt 45){[Threading.Thread]::Sleep(250)}'
 }
 $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
 $timer=[Diagnostics.Stopwatch]::StartNew()
 $exit=Invoke-ImageTool $tool @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded)
 if($exit -ne 0){return [long]0}
 return [Math]::Max(1,$timer.ElapsedMilliseconds)
}

function Read-FactoryQuiescence {
 $facts=@{reboot_mask=0;pnp_wait=0;device_problems=0;run_once=0;ngen_mask=0;cache_bytes=0;powershell_first_ms=0;powershell_warm_ms=0}
 $facts.reboot_mask=Get-FactoryRebootMask
 if($facts.reboot_mask){return $facts}
 $facts.pnp_wait=Get-FactoryPnPWait
 $facts.device_problems=Get-FactoryDeviceProblems
 $facts.run_once=Get-FactoryRunOnce
 if($facts.pnp_wait -or $facts.device_problems -or $facts.run_once){return $facts}
 $facts.ngen_mask=Get-FactoryNGenMask
 if($facts.ngen_mask){return $facts}
 $facts.powershell_first_ms=Invoke-FactoryPowerShell $false
 if(!$facts.powershell_first_ms){return $facts}
 if(!(Get-FactoryCacheSize)){$null=Invoke-FactoryPowerShell $true}
 for($i=0;$i -lt 3;$i++){
  $facts.cache_bytes=Get-FactoryCacheSize
  $facts.powershell_warm_ms=Invoke-FactoryPowerShell $false
  if($facts.cache_bytes -gt 0 -and $facts.powershell_warm_ms -gt 0 -and $facts.powershell_warm_ms -le 5000){break}
 }
 # Recheck the cheap pending-work signals after warming and drain.
 $facts.reboot_mask=Get-FactoryRebootMask
 $facts.pnp_wait=Get-FactoryPnPWait
 $facts.device_problems=Get-FactoryDeviceProblems
 $facts.run_once=Get-FactoryRunOnce
 return $facts
}
