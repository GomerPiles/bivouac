//go:build windows

package imagefactory

import (
	"encoding/json"
	"strings"
	"testing"
)

const offlineHiveFixture = `
$ErrorActionPreference='Stop';$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
$null=Add-Type -TypeDefinition @"
using System;using System.Runtime.InteropServices;
public static class OfflineHiveFixture {
 [DllImport("offreg.dll")] static extern uint ORCreateHive(out IntPtr h);
 [DllImport("offreg.dll")] static extern uint ORCloseHive(IntPtr h);
 [DllImport("offreg.dll")] static extern uint ORCloseKey(IntPtr h);
 [DllImport("offreg.dll",CharSet=CharSet.Unicode)] static extern uint OROpenHive(string path,out IntPtr h);
 [DllImport("offreg.dll",CharSet=CharSet.Unicode)] static extern uint OROpenKey(IntPtr h,string key,out IntPtr opened);
 [DllImport("offreg.dll",CharSet=CharSet.Unicode)] static extern uint ORCreateKey(IntPtr h,string key,string cls,uint options,IntPtr security,out IntPtr next,out uint disposition);
 [DllImport("offreg.dll",CharSet=CharSet.Unicode)] static extern uint ORSetValue(IntPtr h,string name,uint type,byte[] data,uint size);
 [DllImport("offreg.dll",CharSet=CharSet.Unicode)] static extern uint ORGetValue(IntPtr h,string key,string name,out uint type,byte[] data,ref uint size);
 [DllImport("offreg.dll",CharSet=CharSet.Unicode)] static extern uint ORSaveHive(IntPtr h,string path,uint major,uint minor);
 [DllImport("offreg.dll")] static extern uint ORQueryInfoKey(IntPtr h,IntPtr cls,IntPtr clsLength,out uint keys,IntPtr maxKey,IntPtr maxClass,out uint values,IntPtr maxName,IntPtr maxValue,IntPtr security,IntPtr time);
 static void Check(uint code){if(code!=0)throw new InvalidOperationException();}
 static void Put(IntPtr h,string path,string name,uint type,uint value){
  IntPtr k=h;
  try{foreach(string part in path.Split('\\')){
   IntPtr next;uint disposition;Check(ORCreateKey(k,part,null,0,IntPtr.Zero,out next,out disposition));if(k!=h)ORCloseKey(k);k=next;
  }if(name!=null)Check(ORSetValue(k,name,type,BitConverter.GetBytes(value),4));}
  finally{if(k!=h)ORCloseKey(k);}
 }
 public static void Seed(string path,int mode){
  IntPtr h;Check(ORCreateHive(out h));
  try{
   Put(h,"Select","Current",4,mode==4?(uint)0:(uint)2);
   Put(h,"ControlSet002\\Control",null,4,0);
   Put(h,"ControlSet001\\Control\\BitLocker","PreventDeviceEncryption",4,0);
   if(mode>=1 && mode<=3)Put(h,"ControlSet002\\Control\\BitLocker","PreventDeviceEncryption",mode==3?(uint)1:(uint)4,mode==1?(uint)1:(uint)0);
   Check(ORSaveHive(h,path,6,1));
  }finally{ORCloseHive(h);}
 }
 public static uint Read(string path,string key,string name){
  IntPtr h;Check(OROpenHive(path,out h));
  try{return Dword(h,key,name);}finally{ORCloseHive(h);}
 }
 static uint Dword(IntPtr h,string key,string name){
  uint type,size=4;byte[] data=new byte[4];Check(ORGetValue(h,key,name,out type,data,ref size));
  if(type!=4 || size!=4)throw new InvalidOperationException();
  return BitConverter.ToUInt32(data,0);
 }
 public static void SeedSoftware(string path,bool hasFeatures){
  IntPtr h;Check(ORCreateHive(out h));
  try{
   Put(h,@"Microsoft\Windows Defender","Unrelated",4,42);
   if(hasFeatures){
    Put(h,@"Microsoft\Windows Defender\Features","TamperProtection",4,5);
    Put(h,@"Microsoft\Windows Defender\Features","Unrelated",4,43);
   }
   Check(ORSaveHive(h,path,6,1));
  }finally{ORCloseHive(h);}
 }
 static void Count(IntPtr h,string path,uint expectedKeys,uint expectedValues){
  IntPtr k=h;
  if(path!=null)Check(OROpenKey(h,path,out k));
  try{
   uint keys,values;IntPtr z=IntPtr.Zero;
   Check(ORQueryInfoKey(k,z,z,out keys,z,z,out values,z,z,z,z));
   if(keys!=expectedKeys || values!=expectedValues)throw new InvalidOperationException();
  }finally{if(k!=h)ORCloseKey(k);}
 }
 public static void VerifySoftware(string path,bool hadFeatures){
  IntPtr h;Check(OROpenHive(path,out h));
  try{
   const string defender=@"Microsoft\Windows Defender";
   const string features=defender+@"\Features";
   Count(h,null,1,0);
   Count(h,"Microsoft",1,0);
   Count(h,defender,1,1);
   Count(h,features,0,hadFeatures?2u:1u);
   if(Dword(h,features,"TamperProtection")!=4 || Dword(h,defender,"Unrelated")!=42 ||
      (hadFeatures && Dword(h,features,"Unrelated")!=43))throw new InvalidOperationException();
  }finally{ORCloseHive(h);}
 }
}

"@
`

func TestOfflineDeviceEncryption(t *testing.T) {
	input, _ := json.Marshal(map[string]string{"root": t.TempDir()})
	script := offlineEncryption + offlinePayload + offlineHiveFixture + `
# The DACL's protection and ACEs, without its auto-inherited control bit:
# SetNamedSecurityInfo sets that bit whenever it recomputes inheritance, and
# it does not change access.
function Get-AccessRules($acl){$s=$acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access);$i=$s.IndexOf('(');if($i -lt 0){$i=$s.Length};return ('protected={0} {1}' -f $acl.AreAccessRulesProtected,$s.Substring($i))}
function Read-PreventEncryption($Path,$Control){return [OfflineHiveFixture]::Read($Path,('ControlSet'+$Control+'\Control\BitLocker'),'PreventDeviceEncryption')}
foreach($mode in 0..7){
 $mount=Join-Path $d.root ([string]$mode);$parent=Join-Path $mount 'Windows\System32\config';$null=New-Item -ItemType Directory -Path $parent
 $path=Join-Path $parent 'SYSTEM';[OfflineHiveFixture]::Seed($path,[math]::Min($mode,4))
 if($mode -ge 5){[OfflineHiveFixture]::Seed((Join-Path $parent 'other'),0);Remove-Item -LiteralPath $path;Move-Item -LiteralPath (Join-Path $parent 'other') -Destination $path}
 if($mode -eq 5){[IO.File]::WriteAllText(($path+'.prevent-encryption'),'preserve')}
 if($mode -eq 6){$null=New-Item -ItemType Directory -Path ($path+'.prevent-encryption')}
 foreach($suffix in @('.LOG1','.LOG2','.LOG3','.other.LOG1')){[IO.File]::WriteAllText(($path+$suffix),'preserve')}
 if($mode -eq 7){Remove-Item -LiteralPath ($path+'.LOG2');$null=New-Item -ItemType Directory -Path ($path+'.LOG2')}
 $before=(Get-FileHash -LiteralPath $path).Hash;$acl=Get-Acl -LiteralPath $path;$sddl=Get-AccessRules $acl;$owner=$acl.GetOwner([Security.Principal.SecurityIdentifier])
 $code=Set-OfflineEncryptionPolicy $mount
 $expected=0;if($mode -in @(2,3)){$expected=3};if($mode -eq 4){$expected=2};if($mode -in @(5,6)){$expected=9};if($mode -eq 7){$expected=13}
 if($code -ne $expected){throw ('case={0} code={1}' -f $mode,$code)}
 if($mode -in @(0,1)){
  if((Read-PreventEncryption $path '002') -ne 1 -or (Read-PreventEncryption $path '001') -ne 0){throw 'wrong control set policy'}
  $a=Get-Acl -LiteralPath $path
  if((Get-AccessRules $a) -cne $sddl -or !$a.GetOwner([Security.Principal.SecurityIdentifier]).Equals($owner)){throw ('hive security changed case={0} before={1} {2} after={3} {4}' -f $mode,$owner,$sddl,$a.GetOwner([Security.Principal.SecurityIdentifier]),(Get-AccessRules $a))}
  if(Test-Path -LiteralPath ($path+'.prevent-encryption')){throw 'saved sibling remains'}
  foreach($suffix in @('.LOG1','.LOG2')){
   if($mode -eq 0 -and (Test-Path -LiteralPath ($path+$suffix))){throw 'replaced SYSTEM log remains'}
   if($mode -eq 1 -and [IO.File]::ReadAllText(($path+$suffix)) -cne 'preserve'){throw 'already-one hive log removed'}
  }
  if($mode -eq 0){[IO.File]::WriteAllText(($path+'.LOG1'),'preserve')}
  $before=(Get-FileHash -LiteralPath $path).Hash
  if((Set-OfflineEncryptionPolicy $mount) -ne 0){throw 'already one refused'}
  if((Get-FileHash -LiteralPath $path).Hash -ne $before){throw 'already one rewrote hive'}
 }
 if(($mode -notin @(0,7)) -and (Get-FileHash -LiteralPath $path).Hash -ne $before){throw 'refusal or already-one changed source'}
 foreach($suffix in @('.LOG1','.LOG3','.other.LOG1')){if([IO.File]::ReadAllText(($path+$suffix)) -cne 'preserve'){throw 'unreplaced or foreign log changed'}}
 if($mode -eq 7 -and (Read-PreventEncryption $path '002') -ne 1){throw 'log refusal lost replacement'}
}
[Console]::Out.Write('encryption')`
	if got := runTestPS(t, script, input); got != "encryption" {
		t.Fatal("offline device encryption", got)
	}
}

func TestOfflineTamperProtectionStaging(t *testing.T) {
	const stage = "$tamper=Set-OfflineTamperProtection $mount $data.defender"
	if !strings.Contains(stageSetup, stage) {
		t.Fatal("offline tamper write absent from staging")
	}
	input, _ := json.Marshal(map[string]string{"root": t.TempDir()})
	script := offlineEncryption + offlinePayload + offlineHiveFixture + `
foreach($case in @('absent','present','pure-a','occupied','log-directory','log-locked','invalid-hive')){
 $mount=Join-Path $d.root $case
 $parent=Join-Path $mount 'Windows\System32\config'
 $null=New-Item -ItemType Directory -Path $parent
 $path=Join-Path $parent 'SOFTWARE'
 $next=$path+'.tamper-protection'
 $data=@{defender='exclusions-tamper'}
 if($case -eq 'pure-a'){$data.defender='exclusions'}
 if($case -eq 'invalid-hive'){[IO.File]::WriteAllText($path,'invalid')}
 else{[OfflineHiveFixture]::SeedSoftware($path,($case -eq 'present'))}
 [IO.File]::WriteAllText(($path+'.LOG1'),'test log')
 [IO.File]::WriteAllText(($path+'.LOG3'),'unrelated log')
 if($case -eq 'occupied'){[IO.File]::WriteAllText($next,'reserved sibling')}
 if($case -eq 'log-directory'){$null=New-Item -ItemType Directory -Path ($path+'.LOG2')}
 $before=(Get-FileHash -LiteralPath $path).Hash
 $acl=Get-Acl -LiteralPath $path
 $locked=$null
 if($case -eq 'log-locked'){$locked=[IO.File]::Open(($path+'.LOG1'),'Open','Read','None')}
 try{
  ` + stage + `
 }finally{if($locked){$locked.Dispose()}}
 $expectedFailure=if($locked){13}else{0}
 if($tamper.offline_tamper_written -ne ($case -in @('absent','present','log-locked')) -or
    $tamper.offline_tamper_features_created -ne ($case -in @('absent','log-locked')) -or $tamper.failure -ne $expectedFailure){
  throw 'staging receipt differs'
 }
 if($tamper.offline_tamper_written){
  [OfflineHiveFixture]::VerifySoftware($path,($case -eq 'present'))
  $after=Get-Acl -LiteralPath $path
  if($acl.Owner -ne $after.Owner -or $acl.AreAccessRulesProtected -ne $after.AreAccessRulesProtected -or
     (Compare-Object @($acl.Access) @($after.Access) -Property IdentityReference,FileSystemRights,AccessControlType,InheritanceFlags,PropagationFlags,IsInherited)){
    throw 'hive ACL changed'
  }
  if((Test-Path -LiteralPath ($path+'.LOG1')) -ne [bool]$locked){throw 'replaced hive log outcome differs'}
 }else{
  if((Get-FileHash -LiteralPath $path).Hash -ne $before -or [IO.File]::ReadAllText(($path+'.LOG1')) -cne 'test log'){
   throw 'failed or skipped write changed the hive or logs'
  }
 }
 if($case -eq 'occupied'){
  if([IO.File]::ReadAllText($next) -cne 'reserved sibling'){throw 'unowned sibling changed'}
 }elseif(Test-Path -LiteralPath $next){throw 'staging sibling remains'}
 if([IO.File]::ReadAllText(($path+'.LOG3')) -cne 'unrelated log'){throw 'unrelated log changed'}
}
[Console]::Out.Write('tamper staging')
`
	if got := runTestPS(t, script, input); got != "tamper staging" {
		t.Fatal("offline Tamper Protection staging failed")
	}
}

func TestOfflineTamperProtectionPartialSave(t *testing.T) {
	input, _ := json.Marshal(map[string]string{"root": t.TempDir()})
	script := offlineEncryption + offlinePayload + offlineHiveFixture + `
Add-Type -TypeDefinition @"
public static class FactoryOfflineHive {
 public static bool PrepareTamperProtection(string source,string next,out bool created) {
  System.IO.File.WriteAllText(next,"partial hive");
  created=false;
  return false;
 }
}
"@
$mount=$d.root
$parent=Join-Path $mount 'Windows\System32\config'
$null=New-Item -ItemType Directory -Path $parent
$path=Join-Path $parent 'SOFTWARE'
[OfflineHiveFixture]::SeedSoftware($path,$false)
$before=(Get-FileHash -LiteralPath $path).Hash
$result=Set-OfflineTamperProtection $mount 'exclusions-tamper'
if($result.offline_tamper_written -or $result.offline_tamper_features_created -or $result.failure -or
   (Test-Path -LiteralPath ($path+'.tamper-protection')) -or (Get-FileHash -LiteralPath $path).Hash -ne $before){
 throw 'partial save cleanup or outcome differs'
}
[Console]::Out.Write('partial save cleaned')
`
	if got := runTestPS(t, script, input); got != "partial save cleaned" {
		t.Fatal("offline partial save cleanup failed")
	}
}

func TestBitLockerGuestDiagnostics(t *testing.T) {
	start := strings.Index(guestValidate, "function Read-BitLockerDiagnostics")
	if start < 0 {
		t.Fatal("diagnostic function absent")
	}
	end := strings.Index(guestValidate[start:], "\n}\n")
	if end < 0 {
		t.Fatal("diagnostic function boundary")
	}
	for _, mode := range []string{"encrypted", "unavailable", "failure"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			input, _ := json.Marshal(map[string]string{"mode": mode})
			script := guestValidate[start:start+end+3] + `
$ErrorActionPreference='Stop';$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
function Get-CimInstance {param($Namespace,$ClassName,$Filter,$OperationTimeoutSec)
 if($d.mode -eq 'unavailable'){throw 'fixture unavailable'}
 if($Namespace -cne 'root\CIMV2\Security\MicrosoftVolumeEncryption' -or $ClassName -cne 'Win32_EncryptableVolume' -or $Filter -cne "DriveLetter='C:'"){throw 'scope'}
 return [pscustomobject]@{Fixed=1}
}
function Invoke-CimMethod {param($InputObject,$MethodName,$OperationTimeoutSec)
 $code=0;if($d.mode -eq 'failure'){$code=5}
 return [pscustomobject]@{ReturnValue=$code;ConversionStatus=1;ProtectionStatus=1}
}
[Console]::Out.Write((Read-BitLockerDiagnostics|ConvertTo-Json -Compress))`
			var result struct{ Conversion, Protection uint32 }
			if json.Unmarshal([]byte(runTestPS(t, script, input)), &result) != nil {
				t.Fatal("diagnostic report")
			}
			want := uint32(1)
			if mode != "encrypted" {
				want = ^uint32(0)
			}
			if result.Conversion != want || result.Protection != want {
				t.Fatal("BitLocker diagnostic values")
			}
		})
	}
}
