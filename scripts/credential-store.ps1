param(
    [Parameter(Mandatory=$true)][ValidateSet('get','set','delete','exists')][string]$Operation,
    [Parameter(Mandatory=$true)][string]$Target
)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class LocalMcpWinCred {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct CREDENTIAL {
    public UInt32 Flags; public UInt32 Type; public string TargetName; public string Comment;
    public long LastWritten; public UInt32 CredentialBlobSize; public IntPtr CredentialBlob;
    public UInt32 Persist; public UInt32 AttributeCount; public IntPtr Attributes;
    public string TargetAlias; public string UserName;
  }
  [DllImport("advapi32.dll", EntryPoint="CredWriteW", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool CredWrite(ref CREDENTIAL credential, UInt32 flags);
  [DllImport("advapi32.dll", EntryPoint="CredReadW", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool CredRead(string target, UInt32 type, UInt32 flags, out IntPtr credentialPtr);
  [DllImport("advapi32.dll", EntryPoint="CredDeleteW", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool CredDelete(string target, UInt32 type, UInt32 flags);
  [DllImport("advapi32.dll", EntryPoint="CredFree", SetLastError=false)] static extern void CredFree(IntPtr buffer);
  public static void Write(string target, byte[] blob) {
    if (blob.Length > 5120) throw new ArgumentException("Credential exceeds Windows Credential Manager 5120-byte limit");
    IntPtr p = Marshal.AllocHGlobal(Math.Max(blob.Length, 1));
    try {
      if (blob.Length > 0) Marshal.Copy(blob, 0, p, blob.Length);
      CREDENTIAL c = new CREDENTIAL(); c.Type=1; c.TargetName=target; c.UserName="local-mcp-gateway";
      c.CredentialBlobSize=(UInt32)blob.Length; c.CredentialBlob=p; c.Persist=2;
      if (!CredWrite(ref c,0)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    } finally { Marshal.FreeHGlobal(p); }
  }
  public static byte[] Read(string target) {
    IntPtr p=IntPtr.Zero;
    if (!CredRead(target,1,0,out p)) { int e=Marshal.GetLastWin32Error(); if(e==1168) return null; throw new System.ComponentModel.Win32Exception(e); }
    try { CREDENTIAL c=Marshal.PtrToStructure<CREDENTIAL>(p); byte[] b=new byte[c.CredentialBlobSize]; if(b.Length>0) Marshal.Copy(c.CredentialBlob,b,0,b.Length); return b; }
    finally { CredFree(p); }
  }
  public static bool Delete(string target) {
    if(CredDelete(target,1,0)) return true; int e=Marshal.GetLastWin32Error(); if(e==1168) return false; throw new System.ComponentModel.Win32Exception(e);
  }
}
'@
switch ($Operation) {
  'set' { $inputText=[Console]::In.ReadToEnd().Trim(); $bytes=[Convert]::FromBase64String($inputText); [LocalMcpWinCred]::Write($Target,$bytes); [Console]::Out.Write('OK') }
  'get' { $bytes=[LocalMcpWinCred]::Read($Target); if($null -eq $bytes){[Console]::Out.Write('MISSING')}else{[Console]::Out.Write([Convert]::ToBase64String($bytes))} }
  'exists' { $bytes=[LocalMcpWinCred]::Read($Target); if($null -eq $bytes){[Console]::Out.Write('MISSING')}else{[Console]::Out.Write('PRESENT')} }
  'delete' { if([LocalMcpWinCred]::Delete($Target)){[Console]::Out.Write('DELETED')}else{[Console]::Out.Write('MISSING')} }
}
