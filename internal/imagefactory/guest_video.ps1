function Wait-SyntheticVideo {
 $budget=[Diagnostics.Stopwatch]::StartNew()
 do{
  $nodes=@(Get-PnpDevice -Class Display -PresentOnly | Where-Object {
   $ids=@((Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_HardwareIds').Data)
   @($ids | Where-Object {$_ -like '*DA0A7802*'}).Count -gt 0
  })
  if($nodes.Count -gt 32){throw 'video device bound'}
  $script:videoFacts=@{node_count=$nodes.Count;problem_code=0;started=$false}
  $started=$nodes.Count -gt 0
  foreach($node in $nodes){
   $problem=(Get-PnpDeviceProperty -InstanceId $node.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode').Data
   $status=(Get-PnpDeviceProperty -InstanceId $node.InstanceId -KeyName 'DEVPKEY_Device_DevNodeStatus').Data
   if($null -eq $problem -or $null -eq $status){throw 'video properties unavailable'}
   $script:videoFacts.problem_code=[Math]::Max($script:videoFacts.problem_code,[int]$problem)
   if($problem -ne 0 -or !($status -band 8)){$started=$false}
  }
  $script:videoFacts.started=$started
  if($started){return}
  if($script:videoFacts.problem_code -eq 22){break}
  Start-Sleep -Milliseconds 200
 }while($budget.Elapsed.TotalSeconds -lt 30)
 throw 'synthetic video not started'
}
