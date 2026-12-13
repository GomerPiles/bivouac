function Get-FactoryToolsRoot([string]$DiskGuid){
 if($DiskGuid -notmatch '^\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$' -or $DiskGuid -eq '{00000000-0000-0000-0000-000000000000}'){throw 'tools GPT GUID'}
 $disks=@(Get-Disk | Where-Object Guid -IEQ $DiskGuid)
 if($disks.Count -ne 1 -or !$disks[0].IsReadOnly -or $disks[0].IsBoot -or $disks[0].IsSystem -or $disks[0].PartitionStyle -ne 'GPT'){throw 'read-only tools disk'}
 $disk=$disks[0]
 # A SAN policy can leave SCSI disks offline. Scope the online operation to
 # the host-recorded GPT disk and keep its read-only setting.
 if($disk.IsOffline){
  $null=Set-Disk -InputObject $disk -IsOffline $false
  $disk=Get-Disk -Number $disk.Number
  if($disk.Guid -ine $DiskGuid -or $disk.IsOffline -or !$disk.IsReadOnly){throw 'tools disk online'}
 }
 $parts=@(Get-Partition -DiskNumber $disk.Number)
 if($parts.Count -ne 1 -or $parts[0].GptType -ine '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'){throw 'tools partition'}
 $part=$parts[0]
 $volumes=@(Get-Volume | Where-Object FileSystemLabel -CEQ 'HCSTOOLS')
 $owned=@(Get-Volume -Partition $part)
 if($volumes.Count -ne 1 -or $owned.Count -ne 1 -or !$owned[0].Path -or $owned[0].Path -ine $volumes[0].Path -or
    [int]$owned[0].CimInstanceProperties['DriveType'].Value -ne 3 -or $owned[0].FileSystem -ne 'NTFS'){throw 'fixed tools volume'}
 if(!$owned[0].DriveLetter){
  $null=Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AssignDriveLetter
  $letter=(Get-Volume -Partition $part).DriveLetter
 }else{$letter=$owned[0].DriveLetter}
 if([string]$letter -notmatch '^[A-Z]$'){throw 'tools drive letter'}
 return ([string]$letter+':\')
}
