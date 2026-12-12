param($data)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
try {
 $budget=[Diagnostics.Stopwatch]::StartNew()
 $journal=Open-SetupJournal
 Require-SetupPhase $journal 'validate'
 $boot=Get-SetupBoot
 if($journal.boot -ne $boot -or $data.boot -ne $boot){exit 40}
 if($env:COMPUTERNAME -ine $data.name -or $env:USERNAME -ine $data.user){exit 1}
 $setup=Get-ItemProperty 'HKLM:\SYSTEM\Setup'
 if($setup.SystemSetupInProgress -ne 0 -or $setup.OOBEInProgress -ne 0){exit 1}
 function Assert-Ordinary([string]$Path){
  if(Test-Path -LiteralPath $Path){if((Get-Item -Force -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'link'}}
 }
 $base='C:\ProgramData\Bivouac\Image'
 # Numeric Task Scheduler state: Ready=3. Refuse Running, Queued or unknown.
 $runnerTask=Get-ScheduledTask -TaskName 'bivouac-guest-runner' -ErrorAction Stop
 if([int]$runnerTask.State -ne 3){exit 33}
 foreach($path in @('C:\Windows',$base,'C:\ProgramData','C:\actions-runner')){Assert-Ordinary $path}
 if(Test-Path -LiteralPath 'C:\ProgramData\BivouacHcsSpike'){exit 32}
 if(!(Test-Path -LiteralPath 'C:\actions-runner\bin\Runner.Listener.exe' -PathType Leaf)){exit 1}
 foreach($path in @('C:\actions-runner\.runner','C:\actions-runner\.credentials','C:\actions-runner\.credentials_rsaparams','C:\actions-runner\_work','C:\actions-runner\_diag')){if(Test-Path -LiteralPath $path){exit 1}}
 $probeBase='C:\ProgramData\Bivouac\Image\Probe'
 Assert-Ordinary $probeBase
 $entries=@(Get-ChildItem -Force -LiteralPath $probeBase)
 if($entries.Count -ne 2){exit 1}
 foreach($entry in $entries){if($entry.PSIsContainer -or $entry.Name -notin @('render.exe','render.json')){exit 1};Assert-Ordinary $entry.FullName}
 if((Get-FileHash -LiteralPath (Join-Path $probeBase 'render.exe') -Algorithm SHA256).Hash -ine $data.probe_sha256){exit 1}
 $reportPath=Join-Path $probeBase 'render.json'
 if((Get-Item -LiteralPath $reportPath).Length -gt 4096){exit 1}
 $observed=Get-Content -LiteralPath $reportPath -Raw|ConvertFrom-Json
 if(!$observed.hardware_d3d11 -or !$observed.presented -or !$observed.pixel_readback -or $observed.stage -ne 7 -or $observed.hresult -ne 0){exit 1}
 foreach($name in @('render.exe','render.json')){Remove-Item -Force -LiteralPath (Join-Path $probeBase $name)}
 Remove-Item -LiteralPath $probeBase
 $secretHelper=Join-Path $base 'hcs-spike-autologon.ps1'
 if((Get-FileHash -LiteralPath $secretHelper -Algorithm SHA256).Hash -ine $data.autologon_sha256){throw 'Autologon helper integrity differs'}
 . $secretHelper
 Assert-PersistentAutologon $data.user
 try{Clear-SetupAnswers $env:SystemRoot ($env:SystemDrive+'\')}catch{exit 48}
 # No adapter delivery belongs in an image. The build agent logs separately;
 # delete its open, delete-shared log before scheduling shutdown.
 foreach($directory in @('C:\ProgramData\Bivouac\Guest','C:\ProgramData\Bivouac\Agent')){
  Assert-Ordinary $directory
  if(Test-Path -LiteralPath $directory){
   $entries=@(Get-ChildItem -Force -LiteralPath $directory)
   if($entries.Count -gt 32){exit 1}
   foreach($entry in $entries){
    if($entry.PSIsContainer -or $entry.Name -notin @('agent.log','agent.log.1','.receive.lock','jit','launched','launch-mode','launch-mode.new','detached.claim','cancelled','launch-once','listener.json','runner.exit','lab-probe.json','lab-grandchild.json','lab-grandchild.json.new','lab-agent.json','lab-agent.json.new','lab-task-request.json','lab-agent-request.json','lab-task-complete.json','lab-agent-complete.json','lab-task-request.json.new','lab-agent-request.json.new','lab-task-complete.json.new','lab-agent-complete.json.new','lab-probe.json.new')){exit 1}
    Assert-Ordinary $entry.FullName;Remove-Item -Force -LiteralPath $entry.FullName
   }
   if($directory -like '*\Guest'){Remove-Item -LiteralPath $directory}
  }
 }
 if(!(Get-ScheduledTask -TaskName 'bivouac-guest-agent' -ErrorAction SilentlyContinue)){exit 1}
 if(!(Get-ScheduledTask -TaskName 'bivouac-guest-runner' -ErrorAction SilentlyContinue)){exit 1}
 # Sanitation only removes owned residue above. Prove that the account's
 # saved module-analysis cache will still be present at publication.
 if(!(Get-FactoryCacheSize)){exit 63}
 $marker=Join-Path $base 'hcs-spike-prepared.json';Assert-Ordinary $marker
 if(Test-Path -LiteralPath $marker){exit 1}
 $metadata=[ordered]@{name=$data.name;user=$data.user;probe_sha256=$data.probe_sha256;validation_sha256=$data.validation_sha256;autologon_sha256=$data.autologon_sha256}
 [IO.File]::WriteAllText($marker,($metadata|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
 Complete-SetupPhase $journal 'validate' 'sanitize' $budget.ElapsedMilliseconds $boot
 [Console]::Out.Write('sanitized');[Console]::Out.Flush()
 exit 0
}catch{exit 1}
