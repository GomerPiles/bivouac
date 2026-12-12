# Retain only fixed public output lines. Native output can include operational
# paths or arbitrary guest text, so even a truncated raw prefix is unsafe.
function Invoke-ImageTool([string]$Path,[string[]]$Arguments,[int[]]$Allowed=@(0)){
 $ErrorActionPreference='Continue'
 $script:nativeFailure=$null
 $public=@('Access is denied.','The operation completed successfully.','The parameter is incorrect.','The system cannot find the file specified.','The boot configuration data store could not be opened.')
 $excerpt=[Collections.Generic.List[string]]::new()
 $global:LASTEXITCODE=$null
 & $Path @Arguments 2>&1 | ForEach-Object {
  if($excerpt.Count -lt 2){
   $line=if($_ -is [Management.Automation.ErrorRecord]){$_.Exception.Message}else{[string]$_}
   foreach($safe in $public){if($line.Trim() -ceq $safe){$excerpt.Add($safe);break}}
  }
 }
 $code=if($null -eq $LASTEXITCODE){-1}else{[int]$LASTEXITCODE}
 if($code -notin $Allowed){
  $script:nativeFailure=@{exit_code=$code;excerpt=($excerpt -join ' ')}
 }
 return $code
}
