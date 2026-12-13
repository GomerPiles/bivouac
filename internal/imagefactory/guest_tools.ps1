function Install-FactoryTool($Tool){
 $volumes=@(Get-Volume | Where-Object FileSystemLabel -CEQ 'HCSTOOLS')
 if($volumes.Count -ne 1 -or !$volumes[0].DriveLetter -or [int]$volumes[0].CimInstanceProperties["DriveType"].Value -ne 5){throw 'tools media'}
 $media=$volumes[0].DriveLetter+':\'
 $payload=Join-Path $media $Tool.file
 if((Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash -ine $Tool.sha256){throw 'tools payload hash'}
 $arguments=@($Tool.install_args | ForEach-Object {$_.Replace('{payload}',$payload).Replace('{media}',$media)})
 switch($Tool.kind){
  'zip' {
   $destination=$arguments[1]
   # Stage beside the destination: a same-volume move keeps the source ACL,
   # and the factory's own directory admits only SYSTEM and Administrators.
   $parent=[IO.Path]::GetDirectoryName($destination)
   $staging=Join-Path $parent '.zstd-extract'
   if((Test-Path -LiteralPath $staging) -or (Test-Path -LiteralPath $destination)){throw 'zstd destination already exists'}
   try{
    [IO.Directory]::CreateDirectory($parent) | Out-Null
    Expand-Archive -LiteralPath $payload -DestinationPath $staging
    [IO.Directory]::Move((Join-Path $staging $arguments[0]),$destination)
    Add-FactoryMachinePath $Tool.machine_path[0]
   }finally{
    if(Test-Path -LiteralPath $staging){Remove-Item -LiteralPath $staging -Recurse -Force}
   }
   return 0
  }
  'exe' {
   if((Get-FileHash -LiteralPath (Join-Path $media 'git.inf') -Algorithm SHA256).Hash -ine $Tool.inf_sha256){throw 'git INF hash'}
   return (Invoke-ImageTool $payload $arguments $Tool.exit_codes)
  }
  'msi' {return (Invoke-ImageTool (Join-Path $env:SystemRoot 'System32\msiexec.exe') $arguments $Tool.exit_codes)}
  'vs-layout' {
   $certs=Join-Path $media 'VS\Certificates'
   foreach($name in @('manifestRootCertificate.cer','manifestCounterSignRootCertificate.cer','vs_installer_opc.RootCertificate.cer')){
    Import-Certificate -FilePath (Join-Path $certs $name) -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
   }
   Set-SetupDword 'HKLM:\SOFTWARE\Policies\Microsoft\VisualStudio\Setup' 'BackgroundDownloadDisabled' 1
   Set-SetupDword 'HKLM:\SOFTWARE\Policies\Microsoft\VisualStudio\SQM' 'OptIn' 0
   $code=Invoke-ImageTool $payload $arguments $Tool.exit_codes
   if($code -in $Tool.exit_codes){
    Get-ScheduledTask -TaskPath '\Microsoft\VisualStudio\Updates\' -TaskName 'BackgroundDownload' -ErrorAction SilentlyContinue |
     Disable-ScheduledTask | Out-Null
    # Build Tools queues NGen work; drain it here, under the install budget,
    # so quiescence's shorter NGen bound is not spent on it.
    foreach($framework in @('Framework64','Framework')){
     $ngen=Join-Path $env:SystemRoot "Microsoft.NET\$framework\v4.0.30319\ngen.exe"
     if(Test-Path -LiteralPath $ngen -PathType Leaf){& $ngen executeQueuedItems /nologo /silent | Out-Null}
    }
   }
   return $code
  }
  default {throw 'unknown tool kind'}
 }
}

function Add-FactoryMachinePath([string]$Path){
 $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment',$true)
 try{
  $value=[string]$key.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
  if($Path -notin $value.Split(';')){
   $key.SetValue('Path',($value.TrimEnd(';')+';'+$Path),$key.GetValueKind('Path'))
  }
 }finally{$key.Dispose()}
}

function Read-FactoryMachinePath {
 $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
 try{return [string]$key.GetValue('Path')}finally{$key.Dispose()}
}

function Invoke-FactoryToolCheck([string]$Path,[string[]]$Arguments){
 $ErrorActionPreference='Continue'
 $global:LASTEXITCODE=$null
 $output=& $Path @Arguments 2>$null
 if($null -eq $LASTEXITCODE -or $LASTEXITCODE -ne 0){throw 'tool verification exit'}
 return ($output -join "`n").Trim()
}

function Confirm-FactoryTools($Tools){
 $env:Path=Read-FactoryMachinePath
 $gitTar='C:\Program Files\Git\usr\bin\tar.exe'
 $work='C:\ProgramData\Bivouac\Image\tool-check'
 New-Item -Path $work -ItemType Directory | Out-Null
 try{
  foreach($tool in $Tools){
   $exe=$tool.verify_file
   if($tool.machine_path){
    $dir=$tool.machine_path[0]
    $exe=(Get-Command -Name $exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    # MSI directory properties end in '\', so compare entries without it.
    if($dir.TrimEnd('\') -notin @($env:Path.Split(';') | ForEach-Object {$_.TrimEnd('\')}) -or $exe -ine (Join-Path $dir $tool.verify_file)){throw 'tool machine PATH'}
   }
   $version=Invoke-FactoryToolCheck $exe $tool.verify_args
   switch($tool.kind){
    'zip' {
     if($version -cnotmatch ('\bv'+[regex]::Escape($tool.verify_version.TrimStart('v'))+'\b')){throw 'zstd version'}
    }
    'vs-layout' {
     Confirm-FactoryCompiler ($version | ConvertFrom-Json) $tool.verify_version $work
    }
    default {
     if($version -cne $tool.verify_version){throw 'tool version'}
    }
   }
  }
  if('git' -in $Tools.name){
   if((Invoke-FactoryToolCheck $gitTar @('--version')) -notmatch '^tar \(GNU tar\)'){throw 'Git GNU tar'}
   if('zstd' -in $Tools.name){
    [IO.File]::WriteAllText((Join-Path $work 'input.txt'),'archive check')
    New-Item -Path (Join-Path $work 'out') -ItemType Directory | Out-Null
    $archive=Join-Path $work 'probe.tar.zst'
    $null=Invoke-FactoryToolCheck $gitTar @('--force-local','--zstd','-cf',$archive,'-C',$work,'input.txt')
    $null=Invoke-FactoryToolCheck $gitTar @('--force-local','--zstd','-xf',$archive,'-C',(Join-Path $work 'out'))
    if([IO.File]::ReadAllText((Join-Path $work 'out\input.txt')) -cne 'archive check'){throw 'Git GNU tar zstd round trip'}
   }
  }
 }finally{Remove-Item -LiteralPath $work -Recurse -Force}
}

function Confirm-FactoryCompiler($Instances,[string]$Version,[string]$Work){
 $install='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
 $match=@($Instances | Where-Object {$_.installationPath -ieq $install -and $_.catalog.productDisplayVersion -ceq $Version -and $_.isComplete -eq $true})
 if($match.Count -ne 1){throw 'Build Tools instance'}
 $roots=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue
 if(!$roots.KitsRoot10){
  $roots=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots'
 }
 foreach($lib in @('Lib\10.0.26100.0\um\x64\kernel32.lib','Lib\10.0.26100.0\ucrt\x64\ucrt.lib')){
  if(!(Test-Path -LiteralPath (Join-Path $roots.KitsRoot10 $lib) -PathType Leaf)){throw 'Windows SDK x64 library'}
 }
 [IO.File]::WriteAllText((Join-Path $Work 'probe.c'),@'
#include <windows.h>
#include <stdio.h>
#ifndef _M_X64
#error Expected x64 MSVC
#endif
int main(void) { return GetCurrentProcessId() && puts("x64 probe") >= 0 ? 0 : 1; }
'@)
 [IO.File]::WriteAllText((Join-Path $Work 'probe.cmd'),@'
@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" || exit /b 1
cl.exe /nologo /W4 probe.c kernel32.lib /link /machine:x64 || exit /b 1
probe.exe
'@)
 Push-Location -LiteralPath $Work
 try{
  $null=Invoke-FactoryToolCheck (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d','/c','probe.cmd')
 }finally{Pop-Location}
}
