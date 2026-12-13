function Install-FactoryTool($Tool,[string]$DiskGuid){
 $media=Get-FactoryToolsRoot $DiskGuid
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
   # Only Microsoft Root Certificate Authority 2010 or 2011 may enter the root store.
   $roots=@('3B1EFD3A66EA28B16697394703A72CA340A05BD5','8F43288AD272F3103B6FB1428485EA3014C0BCFE')
   $store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
   try{
    $store.Open('ReadWrite')
    foreach($name in @('manifestRootCertificate.cer','manifestCounterSignRootCertificate.cer','vs_installer_opc.RootCertificate.cer')){
     $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $certs $name))
     if($cert.Thumbprint -notin $roots){throw 'VS layout root certificate'}
     $store.Add($cert)
    }
   }finally{$store.Dispose()}
   Add-FactoryIntermediate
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

# vs_installer.opc's signature embeds only its leaf, issued by Microsoft Windows
# Code Signing PCA 2024. An offline guest cannot fetch that intermediate, so the
# bootstrapper fails chain building (exit 5003); the layout ships only roots.
function Add-FactoryIntermediate {
 $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String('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'))
 if($cert.Thumbprint -cne 'D30F05F637E605239C0070D1EA9860D434AC2A94'){throw 'VS intermediate certificate'}
 $store=[Security.Cryptography.X509Certificates.X509Store]::new('CA','LocalMachine')
 try{$store.Open('ReadWrite');$store.Add($cert)}finally{$store.Dispose()}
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

# Validation reports only numbers: tool position, check and native exit.
function Set-FactoryToolCheck([int]$Tool,[int]$Check){$script:toolCheck=@{tool=$Tool;check=$Check;exit=0}}

function Invoke-FactoryToolCheck([string]$Path,[string[]]$Arguments){
 $ErrorActionPreference='Continue'
 $global:LASTEXITCODE=$null
 $output=& $Path @Arguments 2>$null
 if($script:toolCheck -and $null -ne $LASTEXITCODE){$code=[int]$LASTEXITCODE;$script:toolCheck.exit=if($code -lt 0 -or $code -gt 999){999}else{$code}}
 if($null -eq $LASTEXITCODE -or $LASTEXITCODE -ne 0){throw 'tool verification exit'}
 return ($output -join "`n").Trim()
}

function Confirm-FactoryTools($Tools){
 $env:Path=Read-FactoryMachinePath
 $gitTar='C:\Program Files\Git\usr\bin\tar.exe'
 $work='C:\ProgramData\Bivouac\Image\tool-check'
 New-Item -Path $work -ItemType Directory | Out-Null
 try{
  $position=0
  foreach($tool in $Tools){
   $position++
   Set-FactoryToolCheck $position 1
   $exe=$tool.verify_file
   if($tool.machine_path){
    $dir=$tool.machine_path[0]
    $exe=(Get-Command -Name $exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    # MSI directory properties end in '\', so compare entries without it.
    if($dir.TrimEnd('\') -notin @($env:Path.Split(';') | ForEach-Object {$_.TrimEnd('\')}) -or $exe -ine (Join-Path $dir $tool.verify_file)){throw 'tool machine PATH'}
   }
   Set-FactoryToolCheck $position 2
   $version=Invoke-FactoryToolCheck $exe $tool.verify_args
   Set-FactoryToolCheck $position 3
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
   Set-FactoryToolCheck 9 7
   if((Invoke-FactoryToolCheck $gitTar @('--version')) -notmatch '^tar \(GNU tar\)'){throw 'Git GNU tar'}
   if('zstd' -in $Tools.name){
    Set-FactoryToolCheck 9 8
    [IO.File]::WriteAllText((Join-Path $work 'input.txt'),'archive check')
    New-Item -Path (Join-Path $work 'out') -ItemType Directory | Out-Null
    # GNU tar cannot open a backslashed Windows -C directory when extracting.
    $posix=$work.Replace('\','/')
    $archive=$posix+'/probe.tar.zst'
    $null=Invoke-FactoryToolCheck $gitTar @('--force-local','--zstd','-cf',$archive,'-C',$posix,'input.txt')
    $null=Invoke-FactoryToolCheck $gitTar @('--force-local','--zstd','-xf',$archive,'-C',($posix+'/out'))
    if([IO.File]::ReadAllText((Join-Path $work 'out\input.txt')) -cne 'archive check'){throw 'Git GNU tar zstd round trip'}
   }
  }
 }finally{Remove-Item -LiteralPath $work -Recurse -Force}
}

function Confirm-FactoryCompiler($Instances,[string]$Version,[string]$Work){
 $install='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
 Set-FactoryToolCheck $script:toolCheck.tool 4
 $match=@($Instances | Where-Object {$_.installationPath -ieq $install -and $_.catalog.productDisplayVersion -ceq $Version -and $_.isComplete -eq $true})
 if($match.Count -ne 1){throw 'Build Tools instance'}
 Set-FactoryToolCheck $script:toolCheck.tool 5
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
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" || exit /b 2
cl.exe /nologo /W4 probe.c kernel32.lib /link /machine:x64 || exit /b 3
probe.exe || exit /b 4
'@)
 Set-FactoryToolCheck $script:toolCheck.tool 6
 Push-Location -LiteralPath $Work
 try{
  $null=Invoke-FactoryToolCheck (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d','/c','probe.cmd')
 }finally{Pop-Location}
}
