# Query mapped file names and sizes only. No process memory contents are read.
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell' }
if (-not ('WeTypeMaps' -as [type])) {
Add-Type @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class WeTypeMaps {
 [StructLayout(LayoutKind.Sequential)] struct Info {
 public long Address,Allocation; public uint Protect,Padding;
 public long Size; public uint State,Flags,Type,Reserved;
 }
 [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access,bool inherit,int id);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32.dll")] static extern long VirtualQueryEx(IntPtr h,long addr,out Info info,long len);
 [DllImport("psapi.dll",CharSet=CharSet.Unicode)] static extern uint GetMappedFileName(IntPtr h,long addr,StringBuilder name,int len);
 public static Dictionary<string,long> List(int id,string suffix) {
 var result=new Dictionary<string,long>(StringComparer.OrdinalIgnoreCase);
 var h=OpenProcess(0x410,false,id);
 if(h==IntPtr.Zero) throw new Exception("Process unavailable: "+id);
 try {
 Info info; var name=new StringBuilder(2048);
 for(long p=0;VirtualQueryEx(h,p,out info,48)>0 && info.Size>0;p=info.Address+info.Size){
 if(info.Type!=0x40000 || info.State!=0x1000 || GetMappedFileName(h,p,name,name.Capacity)==0) continue;
 var path=name.ToString(); int i=path.IndexOf(suffix,StringComparison.OrdinalIgnoreCase);
 if(i<0) continue;
 path=path.Substring(i+suffix.Length);
 long old; result.TryGetValue(path,out old); result[path]=old+info.Size;
 }
 } finally {CloseHandle(h);}
 return result;
 }
}
"@
}
foreach ($proc in Get-Process wetype_server,wetype_update -ErrorAction SilentlyContinue) {
    $suffix = $proc.Path.Substring(2,$proc.Path.LastIndexOf('\')-1)
    foreach ($item in [WeTypeMaps]::List($proc.Id,$suffix).GetEnumerator()) {
        [pscustomobject]@{Process=$proc.Name; File=$item.Key; MappedMiB=[math]::Round($item.Value/1MB,2)}
    }
}
