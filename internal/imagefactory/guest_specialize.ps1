$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$step=80
$begun=[Diagnostics.Stopwatch]::StartNew()
$accepted=$false
try {
 $journal=Open-SetupJournal
 if($journal.phase -ne '' -or $journal.specialize_attempted){throw 'specialize already attempted'}
 $journal.specialize_attempted=$true
 Save-SetupJournal $journal
 $accepted=$true
 New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE' -Name BypassNRO -Value 1 -PropertyType DWord -Force | Out-Null
 Set-SetupDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableFirstLogonAnimation' 0
 Set-SetupDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' 'DisablePrivacyExperience' 1
 $boot=Get-SetupBoot
 if(!$boot -or $begun.ElapsedMilliseconds -gt 120000){throw 'specialize deadline'}
 $step=88
 Complete-SetupPhase $journal '' 'specialize' $begun.ElapsedMilliseconds $boot
} catch {
 if($accepted){Save-SetupFailure $journal $step}
 exit $step
}
