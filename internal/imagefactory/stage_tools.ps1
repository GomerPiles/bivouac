$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$step=10
try{
 $data=[Console]::In.ReadToEnd()|ConvertFrom-Json
 if($data.instance_id -cnotmatch '^[0-9a-f]{32}$'){throw 'identity'}
 $child=Join-Path $data.root $data.instance_id
 $private=Join-Path $child 'setup-private'
 $path=Join-Path $private 'tools.vhdx'
 $mount=Join-Path $private 'tools-mount'
 $assets=Join-Path $child 'tool-assets'
 foreach($p in @($child,$private,$path,$assets)){
  if((Get-Item -Force -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'tools path link'}
 }
 $marker=Get-Content -LiteralPath (Join-Path $child 'owner.json') -Raw | ConvertFrom-Json
 $intents=$data.storage_intents | ConvertFrom-Json
 if($marker.build_id -cne $data.instance_id -or $marker.workspace -cne $child -or !$intents.tools_create -or !$intents.tools_attach -or !$intents.tools_access){throw 'tools ownership'}
 if((Test-Path -LiteralPath $mount) -or (Get-DiskImage -ImagePath $path).Attached){throw 'tools media already in use'}
 $step=20
 $null=Mount-DiskImage -ImagePath $path -Access ReadWrite -NoDriveLetter -PassThru
 $image=Get-DiskImage -ImagePath $path
 $disks=@($image | Get-Disk)
 if(!$image.Attached -or $disks.Count -ne 1 -or $image.DevicePath -ine ('\\.\PhysicalDrive'+$disks[0].Number)){throw 'tools attachment identity'}
 $disk=$disks[0]
 $located=@(Get-Disk -Number $disk.Number)
 if((Get-DiskImage -DevicePath $image.DevicePath).ImagePath -ine $path -or $located.Count -ne 1 -or $located[0].Path -ine $disk.Path){throw 'tools backing identity'}
 if($disk.IsReadOnly -or $disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW' -or $disk.NumberOfPartitions -ne 0 -or $disk.LogicalSectorSize -ne 512){throw 'unexpected tools disk'}
 if($disk.IsOffline){$null=Set-Disk -Number $disk.Number -IsOffline $false}
 $step=30
 $null=Initialize-Disk -Number $disk.Number -PartitionStyle GPT
 $initial=@(Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue)
 if($initial.Count -gt 1 -or ($initial.Count -eq 1 -and $initial[0].GptType -ine '{e3c9e316-0b5c-4db8-817d-f92df00215ae}')){throw 'unexpected tools partition'}
 if($initial.Count -eq 1){$null=Remove-Partition -DiskNumber $disk.Number -PartitionNumber $initial[0].PartitionNumber -Confirm:$false}
 $basic='{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
 $partition=New-Partition -DiskNumber $disk.Number -UseMaximumSize -GptType $basic
 $parts=@(Get-Partition -DiskNumber $disk.Number)
 if($parts.Count -ne 1 -or $parts[0].GptType -ine $basic -or $parts[0].PartitionNumber -ne $partition.PartitionNumber){throw 'tools partition identity'}
 $null=Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel 'HCSTOOLS' -Confirm:$false
 $volumes=@(Get-Volume -Partition $partition)
 if($volumes.Count -ne 1 -or $volumes[0].DriveLetter -or $volumes[0].FileSystemLabel -cne 'HCSTOOLS' -or $volumes[0].FileSystem -ne 'NTFS'){throw 'tools volume identity'}
 $guid=(Get-Disk -Number $disk.Number).Guid
 if($guid -notmatch '^\{[0-9a-f-]{36}\}$'){throw 'tools GPT GUID'}
 $step=40
 $null=New-Item -ItemType Directory -Path $mount
 $access=$mount+'\'
 $null=Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath $access
 $mounted=Get-Partition -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber
 if($access -notin $mounted.AccessPaths){throw 'tools access path'}
 # A new volume's root ACL lets Authenticated Users write. Protect it before
 # copying; every copied file inherits it. Refuse anything planted meanwhile.
 $security=New-Object System.Security.AccessControl.DirectorySecurity
 $security.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
 Set-Acl -LiteralPath $access -AclObject $security
 if(@([IO.Directory]::EnumerateFileSystemEntries($access) | Where-Object {[IO.Path]::GetFileName($_) -cne 'System Volume Information'}).Count){throw 'tools volume not empty'}
 $step=50
 # Robocopy preserves long paths and copies data and attributes without source ACLs.
 $robocopy=Join-Path $env:SystemRoot 'System32\robocopy.exe'
 $options=@('/E','/COPY:DAT','/DCOPY:DAT','/XJ','/R:0','/W:0','/NP','/NFL','/NDL','/NJH','/NJS')
 $ok=@(0,1)
 if((Invoke-ImageTool $robocopy (@($assets,$mount)+$options) $ok) -notin $ok){throw 'tools asset copy'}
 if($data.layout -and (Invoke-ImageTool $robocopy (@($data.layout,(Join-Path $mount 'VS'))+$options) $ok) -notin $ok){throw 'tools layout copy'}
 [IO.File]::WriteAllText((Join-Path $mount 'bivouac-tools-media.txt'),'HCSTOOLS')
 $step=55
 # Re-verify the staged tree against the host's verified inventory. The \\?\
 # prefix keeps paths past MAX_PATH visible; plain paths skip them silently.
 $expected=@{}
 # Windows PowerShell emits a JSON array as one object; foreach enumerates it.
 $list=$data.expected | ConvertFrom-Json
 foreach($e in $list){$expected[$e.path.Replace('/','\').ToLowerInvariant()]=$e}
 $prefix='\\?\'+$mount+'\'
 $sha=[Security.Cryptography.SHA256]::Create()
 $seen=0
 $pending=[Collections.Generic.Stack[string]]::new();$pending.Push('')
 while($pending.Count){
  $relative=$pending.Pop()
  foreach($item in [IO.DirectoryInfo]::new($prefix+$relative).EnumerateFileSystemInfos()){
   if(!$relative -and $item.Name -ceq 'System Volume Information'){continue}
   if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'tools media link'}
   $name=$relative+$item.Name
   if($item.Attributes -band [IO.FileAttributes]::Directory){$pending.Push($name+'\');continue}
   $want=$expected[$name.ToLowerInvariant()]
   if(!$want -or $item.Length -ne $want.size){throw 'tools media inventory'}
   $stream=[IO.File]::OpenRead($item.FullName)
   try{$hash=-join ($sha.ComputeHash($stream) | ForEach-Object {$_.ToString('x2')})}finally{$stream.Dispose()}
   if($hash -cne $want.sha256){throw 'tools media hash'}
   $seen++
  }
 }
 if($seen -ne $expected.Count){throw 'tools media incomplete'}
 $step=60
 $null=Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath $access
 $partition=Get-Partition -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber
 if($access -in $partition.AccessPaths){throw 'tools access path remains'}
 $null=Dismount-DiskImage -ImagePath $path
 if((Get-DiskImage -ImagePath $path).Attached){throw 'tools detach incomplete'}
 [Console]::Out.WriteLine('BIVOUAC_IMAGE_RESULT')
 [Console]::Out.WriteLine((@{disk_guid=$guid}|ConvertTo-Json -Compress))
 exit 0
}catch{exit $step}
