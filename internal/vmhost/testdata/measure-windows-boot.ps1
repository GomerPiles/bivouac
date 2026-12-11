param([switch]$DefenderWorkload,[switch]$NoDesktopWait)

$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)

function Get-DesktopTime {
 $wait=[Diagnostics.Stopwatch]::StartNew()
 do {
  $session=[BivouacBootMeasure]::WTSGetActiveConsoleSessionId()
  foreach($shell in @(Get-Process -Name explorer -ErrorAction SilentlyContinue)){
   try {
    if($session -ne 0 -and $shell.SessionId -eq $session -and $shell.WaitForInputIdle(0)){
     $observed=[long][BivouacBootMeasure]::GetTickCount64()
     $started=$null
     try {
      $age=([DateTime]::UtcNow-$shell.StartTime.ToUniversalTime()).TotalMilliseconds
      if($age -ge 0 -and $age -le $observed){$started=$observed-[long]$age}
     }catch{}
     return @{observed=$observed;started=$started}
    }
   }catch{}
  }
  if(!$NoDesktopWait){Start-Sleep -Milliseconds 250}
 }while(!$NoDesktopWait -and $wait.Elapsed.TotalSeconds -lt 60)
}

function Get-Activity($Timer) {
 $disk=(Get-Counter -Counter @('\PhysicalDisk(_Total)\Disk Read Bytes/sec','\PhysicalDisk(_Total)\Disk Write Bytes/sec')).CounterSamples
 if($disk.Count -ne 2 -or @($disk | Where-Object {$_.Status -notin @(0,1)}).Count){throw 'disk counter unavailable'}
 $cpu=[BivouacBootMeasure]::CpuTimes()
 $processes=@{}
 foreach($process in [Diagnostics.Process]::GetProcesses()){
  try {
   if($process.Id -in @(0,$PID)){continue}
   $name=switch($process.ProcessName){
    'System' {'System'}
    'MsMpEng' {'MsMpEng'}
    'MpDefenderCoreService' {'MpDefenderCoreService'}
    'NisSrv' {'NisSrv'}
    'TiWorker' {'TiWorker'}
    'TrustedInstaller' {'TrustedInstaller'}
    'MoUsoCoreWorker' {'MoUsoCoreWorker'}
    'SearchIndexer' {'SearchIndexer'}
    'MicrosoftEdgeUpdate' {'MicrosoftEdgeUpdate'}
    'msedge' {'msedge'}
    'OneDrive' {'OneDrive'}
    'ngen' {'ngen'}
    'mscorsvw' {'mscorsvw'}
    'svchost' {'svchost'}
    'explorer' {'explorer'}
    'powershell' {'powershell'}
    default {'other'}
   }
   $key=([string]$process.Id)+':'+$process.StartTime.Ticks
   $processes[$key]=@{name=$name;ticks=$process.TotalProcessorTime.Ticks}
  }catch{}finally{$process.Dispose()}
 }
 return @{
  elapsed=$Timer.Elapsed.TotalSeconds;idle=$cpu[0];total=$cpu[1];processes=$processes
  read=[double]$disk[0].RawValue;written=[double]$disk[1].RawValue
 }
}

function Measure-DefenderWorkload {
 $root=Join-Path ([IO.Path]::GetTempPath()) ('bivouac-boot-measure-'+[Guid]::NewGuid().ToString('N'))
 $null=New-Item -ItemType Directory -Path $root
 try {
  $inputDir=Join-Path $root 'input'
  $null=New-Item -ItemType Directory -Path $inputDir
  $bytes=[byte[]]::new(4096)
  $timer=[Diagnostics.Stopwatch]::StartNew()
  for($i=0;$i -lt 512;$i++){[IO.File]::WriteAllBytes((Join-Path $inputDir ($i.ToString()+'.txt')),$bytes)}
  $write=$timer.ElapsedMilliseconds
  $timer.Restart()
  for($i=0;$i -lt 512;$i++){$null=[IO.File]::ReadAllBytes((Join-Path $inputDir ($i.ToString()+'.txt')))}
  $read=$timer.ElapsedMilliseconds
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip=Join-Path $root 'input.zip'
  [IO.Compression.ZipFile]::CreateFromDirectory($inputDir,$zip)
  $timer.Restart()
  for($i=0;$i -lt 512;$i++){[IO.File]::Delete((Join-Path $inputDir ($i.ToString()+'.txt')))}
  $delete=$timer.ElapsedMilliseconds
  $timer.Restart()
  [IO.Compression.ZipFile]::ExtractToDirectory($zip,(Join-Path $root 'extracted'))
  $extract=$timer.ElapsedMilliseconds
  $source=Join-Path $root 'Fixed.cs'
  [IO.File]::WriteAllText($source,'public static class Fixed { public static int Value() { return 42; } }')
  $compiler=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
  $library=Join-Path $root 'Fixed.dll'
  $arguments=@('/nologo','/target:library',('/out:'+$library),$source)
  $timer.Restart()
  $global:LASTEXITCODE=$null
  $ErrorActionPreference='Continue'
  $null=& $compiler @arguments 2>&1
  $compile=$timer.ElapsedMilliseconds
  if($LASTEXITCODE -ne 0 -or ![IO.File]::Exists($library)){throw 'compiler'}
  return @{create_ms=$write;read_ms=$read;delete_ms=$delete;extract_ms=$extract;compile_ms=$compile}
 }finally{[IO.Directory]::Delete($root,$true)}
}

try {
 Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class BivouacBootMeasure {
 [DllImport("kernel32.dll")]
 [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
 public static extern uint WTSGetActiveConsoleSessionId();
 [DllImport("kernel32.dll")]
 [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
 public static extern ulong GetTickCount64();
 [DllImport("kernel32.dll")]
 [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
 static extern bool GetSystemTimes(out ulong idle, out ulong kernel, out ulong user);
 public static ulong[] CpuTimes() {
  ulong idle,kernel,user;
  if (!GetSystemTimes(out idle,out kernel,out user)) throw new InvalidOperationException();
  return new ulong[]{idle,kernel+user};
 }
}
"@
 $desktop=Get-DesktopTime
 if($null -eq $desktop -and !$NoDesktopWait){exit 20}
 $window=15
 $samples=[Collections.Generic.List[object]]::new()
 $totals=@{}
 $clock=[Diagnostics.Stopwatch]::StartNew()
 $previous=Get-Activity $clock
 for($i=1;$i -le $window;$i++){
  $delay=[int][Math]::Max(0,($i*1000)-$clock.ElapsedMilliseconds)
  if($delay){Start-Sleep -Milliseconds $delay}
  $current=Get-Activity $clock
  $seconds=$current.elapsed-$previous.elapsed
  $total=[double]($current.total-$previous.total)
  $busy=$total-[double]($current.idle-$previous.idle)
  if($seconds -le 0 -or $total -le 0 -or $busy -lt 0 -or $current.read -lt $previous.read -or $current.written -lt $previous.written){exit 21}
  $samples.Add(@{
   second=$i;interval_ms=[long][Math]::Round(1000*$seconds)
   cpu_percent=[Math]::Round(100*$busy/$total,2)
   disk_read_bytes_per_second=[long][Math]::Round(($current.read-$previous.read)/$seconds)
   disk_write_bytes_per_second=[long][Math]::Round(($current.written-$previous.written)/$seconds)
  })
  foreach($key in $current.processes.Keys){
   if(!$previous.processes.ContainsKey($key)){continue}
   $value=$current.processes[$key]
   $totals[$value.name]+=[Math]::Max(0,($value.ticks-$previous.processes[$key].ticks))
  }
  $previous=$current
 }
 $top=@($totals.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 6 | ForEach-Object {
  @{name=$_.Key;cpu_ms=[long][Math]::Round($_.Value/10000)}
 })
 $tool=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $command='Get-FileHash -InputStream ([IO.MemoryStream]::new()) -ErrorAction Stop | Out-Null'
 $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
 $argsArray=@('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded)
 $timer=[Diagnostics.Stopwatch]::StartNew()
 $global:LASTEXITCODE=$null
 $ErrorActionPreference='Continue'
 $null=& $tool @argsArray 2>&1
 $powershell=$timer.ElapsedMilliseconds
 $ErrorActionPreference='Stop'
 if($LASTEXITCODE -ne 0){exit 22}
 $workload=$null
 if($DefenderWorkload){$workload=Measure-DefenderWorkload}
 [Console]::Out.Write((@{
  desktop_ready_since_boot_ms=$desktop.observed;console_explorer_start_since_boot_ms=$desktop.started
  window_seconds=$window;samples=$samples;top_processes=$top
  powershell_autoload_ms=$powershell;defender_workload=$workload
 } | ConvertTo-Json -Compress -Depth 5))
 exit 0
}catch{exit 23}
