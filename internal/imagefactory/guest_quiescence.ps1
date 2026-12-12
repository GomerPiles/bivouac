# Quiescence leaves no pending reboot, device install, RunOnce or NGen work
# for every clone to repeat at boot.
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

function Initialize-QuiescenceNative {
 if(!('Bivouac.FactoryPnP' -as [type])){
  Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
namespace Bivouac {
 public static class FactoryPnP {
  [DllImport("cfgmgr32.dll", EntryPoint="CMP_WaitNoPendingInstallEvents")]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  public static extern uint Wait(uint milliseconds);
 }
 public sealed class QuiescenceRun {
  public int Code = -1;
  public long Milliseconds;
  public bool TimedOut;
  public bool OutputComplete;
  public string Output = "";
  public bool HasStderr;

  static async Task<string> Drain(StreamReader reader,int limit) {
   var result=new StringBuilder();
   var buffer=new char[1024];
   int count;
   while((count=await reader.ReadAsync(buffer,0,buffer.Length).ConfigureAwait(false))!=0) {
    result.Append(buffer,0,Math.Min(count,limit-result.Length));
   }
   return result.ToString();
  }
  public static QuiescenceRun Run(string path,string[] arguments,int timeout) {
   var result=new QuiescenceRun();
   // These factory commands have fixed switches and optional base64 payloads.
   // Start the executable directly with arguments that need no quoting.
   foreach(string argument in arguments) {
    if(!System.Text.RegularExpressions.Regex.IsMatch(argument,@"\A[-+/=_a-zA-Z0-9]+\z"))return result;
   }
   var clock=Stopwatch.StartNew();
   try {
    using(var process=new Process()) {
     process.StartInfo=new ProcessStartInfo(path,string.Join(" ",arguments)) {
      UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true
     };
     if(!process.Start())return result;
     try {
      var stdout=process.StandardOutput;
      var stderr=process.StandardError;
      var output=Task.Run(()=>Drain(stdout,4097));
      var errors=Task.Run(()=>Drain(stderr,1));
      int remaining=timeout-(int)Math.Min(timeout,clock.ElapsedMilliseconds);
      if(!process.WaitForExit(remaining)) {
       result.TimedOut=true;
       return result;
      }
      result.Code=process.ExitCode;
      if(Task.WaitAll(new Task[]{output,errors},2000)) {
       result.Output=output.Result;
       result.HasStderr=errors.Result.Length!=0;
       result.OutputComplete=result.Output.Length<=4096;
      }
     } finally {
      if(!process.HasExited) {
       process.Kill();
       process.WaitForExit(2000);
      }
     }
    }
   } catch {result.Code=-1;}
   finally {result.Milliseconds=Math.Max(1,clock.ElapsedMilliseconds);}
   return result;
  }
 }
}
"@
 }
}

function Get-FactoryPnPWait {
 Initialize-QuiescenceNative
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

function Invoke-QuiescenceProcess([string]$Tool,[string[]]$Arguments,[int]$TimeoutMS) {
 Initialize-QuiescenceNative
 return [Bivouac.QuiescenceRun]::Run($Tool,$Arguments,$TimeoutMS)
}

function Test-NGenEmpty($Run) {
 if($Run.Code -ne 0 -or $Run.TimedOut -or !$Run.OutputComplete -or $Run.HasStderr){return $false}
 # A second successful executeQueuedItems may print only the banner or an
 # idle summary. Any work record or unrecognized output leaves it unverified.
 # The banner pattern assumes English reference media.
 $banner=$false
 foreach($line in ($Run.Output -split '\r?\n')){
  $text=$line.Trim()
  if(!$text){continue}
  if($text -match '^Microsoft\s+\(R\)\s+CLR Native Image Generator\s*-\s*Version\s+\d+(?:\.\d+)+$'){$banner=$true;continue}
  if($text -match '^Copyright\s+\(c\)\s+Microsoft Corporation\.?\s+All rights reserved\.?$'){continue}
  if($text -match '^(?:All\s+)?compilation\s+targets\s+are\s+(?:already\s+)?up[\s-]+to[\s-]+date[.!]?$'){continue}
  if($text -match '^(?:There (?:are|were) )?no (?:pending compilation jobs|queued items|work to do)[.!]?$'){continue}
  return $false
 }
 return $banner
}

function Read-FactoryNGen($Facts) {
 $tools=@('Framework','Framework64' | ForEach-Object {Join-Path $env:SystemRoot ('Microsoft.NET\'+$_+'\v4.0.30319\ngen.exe')})
 $limits=@(55000,165000,12000,12000)
 $durations=@('ngen_x86_drain_ms','ngen_x64_drain_ms')
 for($i=0;$i -lt $limits.Count;$i++){
  $run=Invoke-QuiescenceProcess $tools[$i%2] @('executeQueuedItems') $limits[$i]
  if($i -lt 2){$Facts[$durations[$i]]=$run.Milliseconds}
  if($run.Code -ne 0 -or $run.TimedOut -or ($i -ge 2 -and !(Test-NGenEmpty $run))){
   $Facts.ngen_mask=1 -shl $i
   if($run.TimedOut){$Facts.ngen_timeout_mask=$Facts.ngen_mask}
   return
  }
 }
}

function Invoke-FactoryPowerShell([int]$TimeoutMS,[bool]$HoldForSave) {
 $tool=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $command='Get-FileHash -InputStream ([IO.MemoryStream]::new()) -ErrorAction Stop | Out-Null'
 if($HoldForSave){
  # Module discovery saves asynchronously. Keep one autoloading child
  # alive long enough to write the account's cache on a cold profile.
  $command+=';$path=[IO.Path]::Combine($env:LOCALAPPDATA,''Microsoft\Windows\PowerShell\ModuleAnalysisCache'');$wait=[Diagnostics.Stopwatch]::StartNew();while(![IO.File]::Exists($path) -and $wait.Elapsed.TotalSeconds -lt 45){[Threading.Thread]::Sleep(250)}'
 }
 $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
 $run=Invoke-QuiescenceProcess $tool @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded) $TimeoutMS
 if($run.Code -ne 0 -or $run.TimedOut){return [long]0}
 return $run.Milliseconds
}

function Read-FactoryQuiescence {
 $facts=@{reboot_mask=0;pnp_wait=0;device_problems=0;run_once=0;ngen_mask=0;ngen_timeout_mask=0;ngen_x86_drain_ms=0;ngen_x64_drain_ms=0;cache_bytes=0;powershell_first_ms=0;powershell_warm_ms=0}
 $facts.reboot_mask=Get-FactoryRebootMask
 if($facts.reboot_mask){return $facts}
 $facts.pnp_wait=Get-FactoryPnPWait
 $facts.device_problems=Get-FactoryDeviceProblems
 $facts.run_once=Get-FactoryRunOnce
 if($facts.pnp_wait -or $facts.device_problems -or $facts.run_once){return $facts}
 Read-FactoryNGen $facts
 if($facts.ngen_mask){return $facts}
 # Measure cold module discovery even if policy populated the profile cache.
 # The documented NUL override is inherited only by this measured child.
 $cacheOverride=$env:PSModuleAnalysisCachePath
 try{
  $env:PSModuleAnalysisCachePath='nul'
  $facts.powershell_first_ms=Invoke-FactoryPowerShell 25000 $false
 }finally{$env:PSModuleAnalysisCachePath=$cacheOverride}
 if(!$facts.powershell_first_ms){return $facts}
 if(!(Get-FactoryCacheSize)){$null=Invoke-FactoryPowerShell 55000 $true}
 for($i=0;$i -lt 3;$i++){
  $facts.cache_bytes=Get-FactoryCacheSize
  $facts.powershell_warm_ms=Invoke-FactoryPowerShell 8000 $false
  if($facts.cache_bytes -gt 0 -and $facts.powershell_warm_ms -gt 0 -and $facts.powershell_warm_ms -le 5000){break}
 }
 # Recheck the cheap pending-work signals after warming and drain.
 $facts.reboot_mask=Get-FactoryRebootMask
 $facts.pnp_wait=Get-FactoryPnPWait
 $facts.device_problems=Get-FactoryDeviceProblems
 $facts.run_once=Get-FactoryRunOnce
 return $facts
}
