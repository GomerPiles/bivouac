$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @"
using System;using System.Runtime.InteropServices;
public static class SpikeAutoLogonSecret {
 [StructLayout(LayoutKind.Sequential)] struct Unicode {public ushort Length,MaximumLength;public IntPtr Buffer;}
 [StructLayout(LayoutKind.Sequential)] struct Attributes {public uint Length;public IntPtr Root,ObjectName;public uint Flags;public IntPtr Descriptor,Quality;}
 [DllImport("advapi32.dll"),DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint LsaOpenPolicy(IntPtr system,ref Attributes attributes,uint access,out IntPtr policy);
 [DllImport("advapi32.dll"),DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint LsaStorePrivateData(IntPtr policy,ref Unicode name,ref Unicode value);
 [DllImport("advapi32.dll"),DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint LsaRetrievePrivateData(IntPtr policy,ref Unicode name,out IntPtr value);
 [DllImport("advapi32.dll"),DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint LsaFreeMemory(IntPtr value);
 [DllImport("advapi32.dll"),DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint LsaClose(IntPtr policy);
 public static bool Exists() {
  var a=new Attributes();a.Length=(uint)Marshal.SizeOf(typeof(Attributes));IntPtr policy;
  if(LsaOpenPolicy(IntPtr.Zero,ref a,0x4,out policy)!=0)return false;
  var name=new Unicode();IntPtr value=IntPtr.Zero;
  try {
   string label="DefaultPassword";name.Length=(ushort)(label.Length*2);name.MaximumLength=(ushort)(name.Length+2);name.Buffer=Marshal.StringToHGlobalUni(label);
   if(LsaRetrievePrivateData(policy,ref name,out value)!=0 || value==IntPtr.Zero)return false;
   var secret=(Unicode)Marshal.PtrToStructure(value,typeof(Unicode));
   try{return secret.Buffer!=IntPtr.Zero && secret.Length>0 && secret.Length<=1024;}
   finally{if(secret.Buffer!=IntPtr.Zero && secret.Length<=1024)for(int i=0;i<secret.Length;i++)Marshal.WriteByte(secret.Buffer,i,0);}
  } finally {if(value!=IntPtr.Zero)LsaFreeMemory(value);if(name.Buffer!=IntPtr.Zero)Marshal.FreeHGlobal(name.Buffer);LsaClose(policy);}
 }
 public static uint Store(string password) {
  if(password==null || password.Length==0 || password.Length>512)return 87;
  var a=new Attributes();a.Length=(uint)Marshal.SizeOf(typeof(Attributes));IntPtr policy;
  uint error=LsaOpenPolicy(IntPtr.Zero,ref a,0x20,out policy);if(error!=0)return error;
  var name=new Unicode();var secret=new Unicode();
  try {
   string label="DefaultPassword";name.Length=(ushort)(label.Length*2);name.MaximumLength=(ushort)(name.Length+2);name.Buffer=Marshal.StringToHGlobalUni(label);
   secret.Length=(ushort)(password.Length*2);secret.MaximumLength=(ushort)(secret.Length+2);secret.Buffer=Marshal.StringToHGlobalUni(password);
   return LsaStorePrivateData(policy,ref name,ref secret);
  } finally {if(secret.Buffer!=IntPtr.Zero)Marshal.ZeroFreeGlobalAllocUnicode(secret.Buffer);if(name.Buffer!=IntPtr.Zero)Marshal.FreeHGlobal(name.Buffer);LsaClose(policy);}
 }
}
"@

function Set-PersistentAutologon([string]$User){
 $random=New-Object byte[] 32
 $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
 try{$rng.GetBytes($random)}finally{$rng.Dispose()}
 $password='Bv!'+[Convert]::ToBase64String($random)
 $secure=[Security.SecureString]::new()
 $characters=$password.ToCharArray()
 try{foreach($character in $characters){$secure.AppendChar($character)};$secure.MakeReadOnly()}finally{[Array]::Clear($characters,0,$characters.Length)}
 try{Set-LocalUser -Name $User -Password $secure}finally{$secure.Dispose()}
 $logon=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',$true)
 try{
  $logon.SetValue('DefaultUserName',$User)
  $logon.SetValue('DefaultDomainName',$env:COMPUTERNAME)
  if([SpikeAutoLogonSecret]::Store($password) -ne 0){throw 'Cannot protect clone autologon credential'}
  $logon.DeleteValue('DefaultPassword',$false)
  $logon.DeleteValue('AutoLogonCount',$false)
  $logon.SetValue('AutoAdminLogon','1')
 }finally{$logon.Dispose();$password=$null;[Array]::Clear($random,0,$random.Length)}
}
function Assert-PersistentAutologon([string]$User){
 $logon=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon')
 if(!$logon){throw 'Winlogon absent'}
 try{
  $names=$logon.GetValueNames()
  if('DefaultPassword' -in $names -or 'AutoLogonCount' -in $names -or $logon.GetValue('AutoAdminLogon') -cne '1' -or $logon.GetValue('DefaultUserName') -ine $User -or $logon.GetValue('DefaultDomainName') -ine $env:COMPUTERNAME -or ![SpikeAutoLogonSecret]::Exists()){
   throw 'persistent autologon verification failed'
  }
 }finally{$logon.Dispose()}
}
