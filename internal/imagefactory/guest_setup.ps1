$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$step=89
$accepted=$false
# TASK_CREATE|TASK_DONT_ADD_PRINCIPAL_ACE (0x12) with an interactive-token
# logon (3). The registration cmdlet would add read access for the principal,
# and Task Scheduler lets a task's own user, even unelevated, run a task it
# can read.
function Register-RunnerTask([string]$Xml){
 $s=New-Object -ComObject Schedule.Service
 try{$s.Connect();$f=$s.GetFolder('\')
  try{$null=$f.RegisterTask('bivouac-guest-runner',$Xml,0x12,$null,$null,3,$null)}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($f)}
 }finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($s)}
}
try{
 $journal=Open-SetupJournal
 Require-SetupPhase $journal 'specialize'
 $boot=Get-SetupBoot
 if(!$boot -or $journal.boot -eq $boot){throw 'Windows Setup did not reboot'}
 $accepted=$true
 $oobeMs=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()-$journal.completed_ms
 if($oobeMs -lt 0 -or $oobeMs -gt 180000){throw 'OOBE deadline'}
 Complete-SetupPhase $journal 'specialize' 'oobe' $oobeMs $boot
 $budget=[Diagnostics.Stopwatch]::StartNew()
 $step=10
 $base='C:\ProgramData\Bivouac\Image'
 foreach($entry in @(@('HCSRENDER.EXE','hcs-render-probe.exe'),@('HCSVALIDATE.PS1','hcs-spike-validate.ps1'),@('HCSSANITIZE.PS1','hcs-spike-sanitize.ps1'),@('HCSLOGON.PS1','hcs-spike-autologon.ps1'),@('HCSCHECK.PS1','hcs-runner-check.ps1'))) {
  [IO.File]::Copy((Join-Path $PSScriptRoot $entry[0]),(Join-Path $base $entry[1]),$false)
 }
 $step=35
 Wait-SyntheticVideo
 # Per-user settings target only the two desktop prompts.
 $step=41
 Set-SetupDword 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\UserProfileEngagement' 'ScoobeSystemSettingEnabled' 0
 Set-SetupDword 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' 'SubscribedContent-310093Enabled' 0
 Set-SetupDword 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableWindowsSpotlightWindowsWelcomeExperience' 1
# Offline driver placement normally makes the first PnP start sufficient.
# Match the reference's recovery only for the GPU-PV driver with error 43.
$step=45
$drivers=@(Get-CimInstance -ClassName Win32_PnPSignedDriver -Filter "DeviceClass='DISPLAY'" -OperationTimeoutSec 10)
if($drivers.Count -gt 32){throw 'GPU driver bound'}
foreach($driver in $drivers){
 if($driver.InfName -ine 'vrd.inf'){continue}
 $nodes=@(Get-PnpDevice -InstanceId $driver.DeviceID)
 if($nodes.Count -ne 1){throw 'GPU device identity'}
 $problem=(Get-PnpDeviceProperty -InstanceId $driver.DeviceID -KeyName 'DEVPKEY_Device_ProblemCode').Data
 if($problem -eq 43){
  # ERROR_SUCCESS_REBOOT_REQUIRED is settled by the planned reboot.
  $code=Invoke-ImageTool (Join-Path $env:SystemRoot 'System32\pnputil.exe') @('/restart-device',$driver.DeviceID) @(0,3010)
  if($code -notin @(0,3010)){throw 'GPU device restart'}
 }
}
# Disposable guests never resume: no hibernation file and no hybrid shutdown.
$step=46
if((Invoke-ImageTool (Join-Path $env:SystemRoot 'System32\powercfg.exe') @('/hibernate','off')) -ne 0){throw 'hibernation off'}
# Without an explicit value Windows uses HibernateEnabledDefault.
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name HibernateEnabled -Value 0 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -Value 0 -PropertyType DWord -Force | Out-Null
$power=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
$fastStartup=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
if($power.HibernateEnabled -ne 0 -or $fastStartup.HiberbootEnabled -ne 0 -or (Test-Path -LiteralPath (Join-Path $env:SystemDrive 'hiberfil.sys'))){throw 'hibernation remains'}
$step=50
$agent='C:\Program Files\Bivouac\bivouac.exe'
if(!(Test-Path -LiteralPath $agent -PathType Leaf) -or ((Get-Item -LiteralPath $agent).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'agent installation'}
$user=$env:USERNAME
if($user -notmatch '^[A-Za-z0-9_-]{1,20}$'){throw 'agent account'}
# Check both tasks before registering either; an existing runner must not
# leave a newly registered agent task behind after refusal.
foreach($taskName in @('bivouac-guest-agent','bivouac-guest-runner')){
 if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw 'guest task already exists'}
}
$principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
# Task Scheduler stores arguments as one string; the account above is a validated identifier.
$action=New-ScheduledTaskAction -Execute $agent -Argument ('guest-agent --user '+$user)
$trigger=New-ScheduledTaskTrigger -AtLogOn -User $user
$settings=New-ScheduledTaskSettingsSet -Priority 4 -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'bivouac-guest-agent' -Principal $principal -Action $action -Trigger $trigger -Settings $settings | Out-Null
# Fixed XML applies the DACL at registration, before the task can run.
$runnerUser=[Security.SecurityElement]::Escape(([Security.Principal.WindowsIdentity]::GetCurrent().User.Value))
$runnerXml=@'
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><SecurityDescriptor>O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)</SecurityDescriptor></RegistrationInfo>
<Triggers/>
<Principals><Principal id="Runner"><UserId>RUNNER_USER_SID</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><RunOnlyIfIdle>false</RunOnlyIfIdle><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>4</Priority></Settings>
<Actions Context="Runner"><Exec><Command>C:\Program Files\Bivouac\bivouac.exe</Command><Arguments>guest windows detached</Arguments><WorkingDirectory>C:\ProgramData\Bivouac\Guest</WorkingDirectory></Exec></Actions>
</Task>
'@
$runnerXml=$runnerXml.Replace('RUNNER_USER_SID',$runnerUser)
Register-RunnerTask $runnerXml

$step=70
. (Join-Path $base 'hcs-runner-check.ps1')
if(Test-Path -LiteralPath 'C:\actions-runner'){throw 'runner already exists'}
$runnerZip=Join-Path $PSScriptRoot 'RUNNER.ZIP'
if(!(Test-Path -LiteralPath $runnerZip -PathType Leaf)){throw 'runner absent'}
& (Join-Path $PSScriptRoot 'HCSRUNNER.PS1') $runnerZip 'C:\actions-runner'
if($LASTEXITCODE -or !(Assert-CleanRunner 'C:\actions-runner')){throw 'runner extraction'}

$step=75
if($budget.ElapsedMilliseconds -gt 120000){throw 'FirstLogon deadline'}
. (Join-Path $base 'hcs-spike-autologon.ps1')
Set-PersistentAutologon $user
Assert-PersistentAutologon $user
if($budget.ElapsedMilliseconds -gt 120000){throw 'FirstLogon deadline'}
$step=100
Complete-SetupPhase $journal 'oobe' 'firstlogon' $budget.ElapsedMilliseconds $boot
Start-ScheduledTask -TaskName 'bivouac-guest-agent'
exit 0
}catch{
 if($accepted){
  Save-SetupFailure $journal $step
  try{
   if((Invoke-ImageTool (Join-Path $env:SystemRoot 'System32\shutdown.exe') @('/s','/t','3')) -ne 0){
    $journal | Add-Member -NotePropertyName failure_shutdown -NotePropertyValue $script:nativeFailure -Force
    Save-SetupJournal $journal
   }
  }catch{}
 }
 exit $step
}
