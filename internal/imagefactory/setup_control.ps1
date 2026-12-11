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
 $journal=Open-SetupJournal
 $boot=Get-SetupBoot
 if($env:COMPUTERNAME -ine $data.name -or $env:USERNAME -ine $data.user -or !$boot){exit 11}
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
  'reboot' {
   Require-SetupPhase $journal 'firstlogon'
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
   # Keep this connection open until Windows tears down the interactive session.
   Start-Sleep -Seconds 40
   exit 44
  }
  'settled' {
   Require-SetupPhase $journal 'firstlogon'
   if($journal.reboots -ne 1 -or $journal.reboot_from -ne $data.boot -or $journal.boot -ne $data.boot -or $boot -eq $journal.specialize_boot){exit 45}
   if($boot -eq $data.boot){exit 51}
   Require-FactoryAutologon $data
   $pending=Get-ServicingReboot
   $journal | Add-Member -NotePropertyName servicing_after -NotePropertyValue $pending
   if($pending){
    Save-SetupFailure $journal 46
    Write-SetupResult @{servicing_reboot_pending=$pending}
    exit 46
   }
   Complete-SetupPhase $journal 'firstlogon' 'settle-reboot' ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()-$journal.completed_ms) $boot
   Write-SetupResult $journal
  }
  'validated' {
   Require-SetupPhase $journal 'settle-reboot'
   if($journal.boot -ne $boot -or $data.boot -ne $boot){exit 40}
   Complete-SetupPhase $journal 'settle-reboot' 'validate' $data.elapsed_ms $boot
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
