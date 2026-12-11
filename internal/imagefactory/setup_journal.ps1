# The Image directory is staged offline with a protected DACL.
function Get-SetupBoot {
 $os=Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 10
 return $os.LastBootUpTime.ToUniversalTime().Ticks
}
function Open-SetupJournal {
 $path='C:\ProgramData\Bivouac\Image\setup-journal.json'
 if(!(Test-Path -LiteralPath $path)){
  return @{phase='';specialize_attempted=$false;specialize_boot=0;boot=0;reboot_from=0;reboots=0;completed_ms=0;steps=[ordered]@{};failed_step=0}
 }
 $item=Get-Item -Force -LiteralPath $path
 if($item.PSIsContainer -or $item.Length -gt 8192 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'setup journal file'}
 return (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json)
}
function Save-SetupJournal($Journal){
 $path='C:\ProgramData\Bivouac\Image\setup-journal.json'
 $buffer=[Text.Encoding]::UTF8.GetBytes(($Journal|ConvertTo-Json -Compress -Depth 6))
 $temp=$path+'.new'
 $file=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$file.Write($buffer,0,$buffer.Length);$file.Flush($true)}finally{$file.Dispose()}
 if([IO.File]::Exists($path)){[IO.File]::Replace($temp,$path,[System.Management.Automation.Language.NullString]::Value)}
 else{[IO.File]::Move($temp,$path)}
}
function Require-SetupPhase($Journal,[string]$Expected){
 if($Journal.phase -cne $Expected -or $Journal.failed_step){throw 'setup checkpoint mismatch'}
}
function Complete-SetupPhase($Journal,[string]$Expected,[string]$Phase,[long]$Elapsed,[long]$Boot){
 Require-SetupPhase $Journal $Expected
 if($Expected -eq ''){
  $Journal.specialize_boot=$Boot
  $Journal.steps[$Phase]=$Elapsed
 }else{
  if($Journal.steps.PSObject.Properties[$Phase]){throw 'setup phase already complete'}
  $Journal.steps | Add-Member -NotePropertyName $Phase -NotePropertyValue $Elapsed
 }
 $Journal.boot=$Boot
 $Journal.phase=$Phase
 $Journal.completed_ms=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
 Save-SetupJournal $Journal
}
function Save-SetupFailure($Journal,[int]$Step){
 try{
  $Journal.failed_step=$Step
  if($script:videoFacts){$Journal | Add-Member -NotePropertyName video -NotePropertyValue $script:videoFacts -Force}
  if($script:nativeFailure){$Journal | Add-Member -NotePropertyName native -NotePropertyValue $script:nativeFailure -Force}
  Save-SetupJournal $Journal
 }catch{}
}
function Set-SetupDword([string]$Path,[string]$Name,[int]$Value){
 if(!(Test-Path -LiteralPath $Path)){New-Item -Path $Path -Force | Out-Null}
 New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
 $key=Get-Item -LiteralPath $Path
 try{if($key.GetValueKind($Name) -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $key.GetValue($Name) -ne $Value){throw 'setup DWORD readback'}}
 finally{$key.Close()}
}
