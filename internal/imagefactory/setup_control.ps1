function Get-ServicingReboot {
 $pending=0
 if(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'){$pending=$pending -bor 1}
 if(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'){$pending=$pending -bor 2}
 return $pending
}
function Write-SetupResult($Result){
 [Console]::Out.Write(($Result | ConvertTo-Json -Compress -Depth 6))
 [Console]::Out.Flush()
}
function Require-FactoryAutologon($Data){
 $helper='C:\ProgramData\Bivouac\Image\hcs-spike-autologon.ps1'
 if((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash -ine $Data.autologon_sha256){throw 'autologon helper integrity'}
 . $helper
 Assert-PersistentAutologon $Data.user
}
try{
 $ErrorActionPreference='Stop'
 $budget=[Diagnostics.Stopwatch]::StartNew()
 if($env:COMPUTERNAME -ine $data.name -or $env:USERNAME -ine $data.user){exit 11}
 $boot=Get-SetupBoot
 if(!$boot){exit 11}
 if($data.action -ceq 'boot'){
  [Console]::Out.Write($boot);[Console]::Out.Flush()
  exit 0
 }
 $journal=Open-SetupJournal
 switch($data.action){
  'firstlogon' {
   Require-SetupPhase $journal 'firstlogon'
   if($journal.boot -ne $boot -or $journal.reboots -ne 0){exit 40}
   do{
    $setup=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\Setup'
    if($setup.SystemSetupInProgress -eq 0 -and $setup.OOBEInProgress -eq 0){break}
    if($budget.Elapsed.TotalSeconds -ge 30){exit 41}
    Start-Sleep -Milliseconds 500
   }while($true)
   Require-FactoryAutologon $data
   Write-SetupResult $journal
  }
  'policy' {
   Require-SetupPhase $journal 'firstlogon'
   if($journal.boot -ne $boot -or $data.boot -ne $boot -or $journal.reboots -ne 0){exit 40}
   Require-FactoryAutologon $data
   $facts=Read-FactoryPolicy $data.defender $true ($data.offline_tamper_written -eq $true) $data.tools_disk_guid
   if(@($facts.defender.exclusions | Where-Object {!$_.root_listed -or $_.check_exit -ne 0 -or !$_.excluded}).Count){
    Save-SetupFailure $journal 60
    Write-SetupResult @{facts=$facts}
    exit 60
   }
   if(!$facts.background.search_stopped -or !$facts.background.search_disabled -or !$facts.background.high_performance -or !$facts.background.utc){
    Save-SetupFailure $journal 61
    Write-SetupResult @{facts=$facts}
    exit 61
   }
   Complete-SetupPhase $journal 'firstlogon' 'policy' $budget.ElapsedMilliseconds $boot
   Write-SetupResult @{checkpoint=$journal;facts=$facts}
  }
  'install-tool' {
   Require-SetupPhase $journal 'policy'
   if($journal.reboots -ne 0 -or $journal.boot -ne $boot -or $data.boot -ne $boot){exit 40}
   Require-FactoryAutologon $data
   if($data.tool.name -in $journal.tool_results.name){exit 67}
   $code=-1
   try{$code=Install-FactoryTool $data.tool $data.tools_disk_guid}catch{}
   $outcome=@{name=$data.tool.name;exit_code=$code;reboot_requested=($code -in @(3010,1641))}
   $results=@()
   if($journal.tool_results){$results+=@($journal.tool_results)}
   $results+=$outcome
   $journal | Add-Member -NotePropertyName tool_results -NotePropertyValue $results -Force
   if($code -notin $data.tool.exit_codes){
    Save-SetupFailure $journal 67
    Write-SetupResult $outcome
    exit 67
   }
   Save-SetupJournal $journal
   Write-SetupResult $journal
  }
  'tools' {
   Require-SetupPhase $journal 'policy'
   if($journal.boot -ne $boot -or $data.boot -ne $boot -or $journal.reboots -ne 0){exit 40}
   $installed=@()
   if($journal.tool_results){$installed=@($journal.tool_results | ForEach-Object {$_.name})}
   if(($installed -join ',') -cne ($data.tools.name -join ',')){exit 67}
   Complete-SetupPhase $journal 'policy' 'tools' $data.elapsed_ms $boot
   Write-SetupResult $journal
  }
  'reboot' {
   Require-SetupPhase $journal 'tools'
   if($journal.reboots -ge 1){exit 42}
   if($journal.boot -ne $boot -or $data.boot -ne $boot){exit 40}
   Require-FactoryAutologon $data
   $pending=Get-ServicingReboot
   $journal | Add-Member -NotePropertyName servicing_before -NotePropertyValue $pending
   $journal.reboot_from=$boot
   $journal.reboots++
   Save-SetupJournal $journal
   if((Invoke-ImageTool (Join-Path $env:SystemRoot 'System32\shutdown.exe') @('/r','/t','5','/d','p:0:0')) -ne 0){
    Save-SetupFailure $journal 43
    Write-SetupResult $script:nativeFailure
    exit 43
   }
   [Console]::Out.Write('settle-reboot-scheduled');[Console]::Out.Flush()
   exit 0
  }
  'settled' {
   Require-SetupPhase $journal 'tools'
   if($journal.reboots -ne 1 -or $journal.reboot_from -cne $journal.boot -or $boot -ceq $journal.boot -or $boot -ceq $journal.specialize_boot -or $boot -cne $data.boot){exit 45}
   Require-FactoryAutologon $data
   $pending=Get-ServicingReboot
   $journal | Add-Member -NotePropertyName servicing_after -NotePropertyValue $pending
   if($pending){
    Save-SetupFailure $journal 46
    Write-SetupResult @{servicing_reboot_pending=$pending}
    exit 46
   }
   Complete-SetupPhase $journal 'tools' 'settle-reboot' $null $boot
   Write-SetupResult $journal
  }
  'quiescence' {
   Require-SetupPhase $journal 'settle-reboot'
   if($journal.boot -ne $boot -or $data.boot -ne $boot){exit 40}
   Require-FactoryAutologon $data
   $facts=Read-FactoryPolicy $data.defender $false ($data.offline_tamper_written -eq $true) $data.tools_disk_guid
   if(@($facts.defender.exclusions | Where-Object {!$_.root_listed -or $_.check_exit -ne 0 -or !$_.excluded}).Count){
    Save-SetupFailure $journal 60
    Write-SetupResult @{facts=$facts}
    exit 60
   }
   if(!$facts.background.search_stopped -or !$facts.background.search_disabled -or !$facts.background.high_performance -or !$facts.background.utc){
    Save-SetupFailure $journal 61
    Write-SetupResult @{facts=$facts}
    exit 61
   }
   $quiet=Read-FactoryQuiescence
   $facts.quiet=$quiet
   if($quiet.reboot_mask -or $quiet.pnp_wait -or $quiet.device_problems -or $quiet.run_once -or $quiet.ngen_mask -or !$quiet.cache_bytes -or !$quiet.powershell_first_ms -or !$quiet.powershell_warm_ms -or $quiet.powershell_warm_ms -gt 5000){
    Save-SetupFailure $journal 62
    Write-SetupResult @{facts=$facts}
    exit 62
   }
   Complete-SetupPhase $journal 'settle-reboot' 'quiescence' $budget.ElapsedMilliseconds $boot
   Write-SetupResult @{checkpoint=$journal;facts=$facts}
  }
  'validated' {
   Require-SetupPhase $journal 'quiescence'
   if($journal.boot -ne $boot -or $data.boot -ne $boot){exit 40}
   $elapsed=$data.elapsed_ms
   if($data.tools){
    try{Confirm-FactoryTools $data.tools}catch{
     if($script:toolCheck){$script:nativeFailure=@{exit_code=10000*$script:toolCheck.tool+1000*$script:toolCheck.check+$script:toolCheck.exit;excerpt=''}}
     Save-SetupFailure $journal 68
     exit 68
    }
    $elapsed+=$budget.ElapsedMilliseconds
   }
   Complete-SetupPhase $journal 'quiescence' 'validate' $elapsed $boot
   Write-SetupResult $journal
  }
  'shutdown' {
   Require-SetupPhase $journal 'sanitize'
   if($journal.boot -ne $boot -or $data.boot -ne $boot){exit 40}
   if((Invoke-ImageTool (Join-Path $env:SystemRoot 'System32\shutdown.exe') @('/s','/t','5','/d','p:0:0')) -ne 0){
    Save-SetupFailure $journal 47
    Write-SetupResult $script:nativeFailure
    exit 47
   }
   Complete-SetupPhase $journal 'sanitize' 'shutdown' $budget.ElapsedMilliseconds $boot
   [Console]::Out.Write('shutdown-scheduled');[Console]::Out.Flush()
  }
  default {exit 18}
 }
 exit 0
}catch{exit 18}
