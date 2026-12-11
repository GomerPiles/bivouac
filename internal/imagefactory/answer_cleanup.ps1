function Assert-SetupPath([string]$Path){
 $item=Get-Item -Force -LiteralPath $Path
 if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'setup path link'}
 return $item
}
function Clear-SetupAnswers([string]$Windows,[string]$SystemDrive){
 $answerName='^(?:auto)?unattend\.xml(?:\..*)?$'
 $roots=@((Join-Path $Windows 'Panther'),(Join-Path $Windows 'System32\Sysprep'))
 foreach($parent in @($SystemDrive,$Windows,(Join-Path $Windows 'System32'))){
  if(!(Assert-SetupPath $parent).PSIsContainer){throw 'setup parent'}
 }
 $queue=[Collections.Generic.Queue[string]]::new()
 $files=[Collections.Generic.List[System.IO.FileInfo]]::new()
 foreach($root in $roots){if(Test-Path -LiteralPath $root){$queue.Enqueue($root)}}
 $entries=0
 while($queue.Count){
  $dir=$queue.Dequeue()
  if(!(Assert-SetupPath $dir).PSIsContainer){throw 'setup directory'}
  Get-ChildItem -Force -LiteralPath $dir | ForEach-Object {
   $entries++
   if($entries -gt 4096 -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'setup tree bound or link'}
   if($_.PSIsContainer){
    if($_.Name -match $answerName){throw 'answer path is a directory'}
    $queue.Enqueue($_.FullName)
   }else{$files.Add($_)}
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
 foreach($parent in @($SystemDrive,$Windows,(Join-Path $Windows 'System32'),(Join-Path $Windows 'Setup\Scripts'))){
  foreach($name in @('unattend.xml','autounattend.xml')){
   if(Test-Path -LiteralPath (Join-Path $parent $name)){throw 'unexpected answer file'}
  }
 }
 foreach($path in $owned){
  if((Assert-SetupPath $path).PSIsContainer){throw 'answer path is a directory'}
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
  if($text -match '<(?:[^<>\s:/]+:)?(?:AutoLogon|Password|unattend)(?=[\s/>])'){throw 'answer element remains'}
 }
}
