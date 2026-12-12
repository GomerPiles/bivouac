function Assert-SetupPath([string]$Path){
 $item=Get-Item -Force -LiteralPath $Path
 if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'setup path link'}
 return $item
}
function Write-AnswerRefusal([string]$Root,[string]$Relative,[string]$Marker){
 # Output only bounded path metadata and a fixed marker. The host validates
 # the same shape before the diagnostic leaves the agent channel.
 if($Relative.Length -gt 240 -or $Relative -cnotmatch '\A[A-Za-z0-9_. -]+(?:\\[A-Za-z0-9_. -]+)*\z'){return}
 [Console]::Out.Write((@{root=$Root;path=$Relative;marker=$Marker}|ConvertTo-Json -Compress))
 [Console]::Out.Flush()
}
function Clear-AnswerFile([IO.FileInfo]$File){
 # A hard link could point at an unrelated file in the guest. Refuse it
 # before overwriting the unnamed data stream of the staged copy.
 if($File.LinkType){throw 'answer file link'}
 $stream=[IO.File]::Open($File.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{
  $remaining=$stream.Length
  if($remaining -gt 64MB){throw 'answer file bound'}
  $zeros=New-Object byte[] 65536
  while($remaining -gt 0){
   $n=[int][Math]::Min($zeros.Length,$remaining)
   $stream.Write($zeros,0,$n)
   $remaining-=$n
  }
  $stream.Flush($true)
 }finally{$stream.Dispose()}
}
function Clear-SetupAnswers([string]$Windows,[string]$SystemDrive){
 $answerName='^(?:auto)?unattend\.xml(?:\..*)?$'
 $roots=@((Join-Path $Windows 'Panther'),(Join-Path $Windows 'System32\Sysprep'))
 foreach($parent in @($SystemDrive,$Windows,(Join-Path $Windows 'System32'))){
  if(!(Assert-SetupPath $parent).PSIsContainer){throw 'setup parent'}
 }
 # Each entry carries its scan root and relative path: enumeration may expand
 # 8.3 names, so FullName prefixes need not match the root spelling.
 $queue=[Collections.Generic.Queue[object]]::new()
 $files=[Collections.Generic.List[System.IO.FileInfo]]::new()
 $origin=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($root in $roots){if(Test-Path -LiteralPath $root){$queue.Enqueue(@{path=$root;root=[IO.Path]::GetFileName($root);rel=''})}}
 $entries=0
 while($queue.Count){
  $dir=$queue.Dequeue()
  if(!(Assert-SetupPath $dir.path).PSIsContainer){throw 'setup directory'}
  Get-ChildItem -Force -LiteralPath $dir.path | ForEach-Object {
   $entries++
   if($entries -gt 4096 -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'setup tree bound or link'}
   $rel=if($dir.rel){$dir.rel+'\'+$_.Name}else{$_.Name}
   if($_.PSIsContainer){
    if($_.Name -match $answerName){throw 'answer path is a directory'}
    $queue.Enqueue(@{path=$_.FullName;root=$dir.root;rel=$rel})
   }else{
    $files.Add($_)
    $origin[$_.FullName]=@{root=$dir.root;rel=$rel}
   }
  }
 }
 $owned=[Collections.Generic.List[string]]::new()
 foreach($file in $files){
  if($file.Name -match $answerName){$owned.Add($file.FullName)}
 }
 $specialize=Join-Path $Windows 'Panther\Unattend\specialize.ps1'
 if(Test-Path -LiteralPath $specialize){$owned.Add($specialize)}
 # Setup's answer search also includes the Windows directory and the drive root.
 # A root copy was never staged, so refuse it without deleting it.
 foreach($parent in @(
  @{path=$SystemDrive;root='system drive'},
  @{path=$Windows;root='Windows'},
  @{path=(Join-Path $Windows 'System32');root='System32'},
  @{path=(Join-Path $Windows 'Setup\Scripts');root='Setup Scripts'}
 )){
  foreach($name in @('unattend.xml','autounattend.xml')){
   if(Test-Path -LiteralPath (Join-Path $parent.path $name)){
    Write-AnswerRefusal $parent.root $name 'answer-file'
    throw 'unexpected answer file'
   }
  }
 }
 foreach($path in $owned){
  $file=Assert-SetupPath $path
  if($file -isnot [IO.FileInfo]){throw 'answer path is not a file'}
  if($file.Name -match $answerName){Clear-AnswerFile $file}
  Remove-Item -Force -LiteralPath $path
  if(Test-Path -LiteralPath $path){throw 'answer file remains'}
 }
 [long]$total=0
 foreach($file in $files){
  if($owned.Contains($file.FullName)){continue}
  $current=Assert-SetupPath $file.FullName
  $total+=$current.Length
  if($current.PSIsContainer -or $current.Length -gt 64MB -or $total -gt 256MB){throw 'answer scan bound'}
  # Removing NUL bytes also recognizes ASCII XML identifiers in UTF-16/32,
  # with either byte order. Never send file content to any output stream.
  $text=[Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($file.FullName)).Replace([string][char]0,'')
  if($text -match '<(?:[^<>\s:/]+:)?(AutoLogon|Password|unattend)(?=[\s/>])'){
   $marker=$Matches[1].ToLowerInvariant()
   $where=$origin[$file.FullName]
   Write-AnswerRefusal $where.root $where.rel $marker
   throw 'answer element remains'
  }
 }
}
