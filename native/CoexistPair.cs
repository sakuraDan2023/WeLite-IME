// Run only in a new, empty AppContainer. Neither component is registered or activated in TSF.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
internal static class CoexistPair {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct Context {
        internal uint size, flags;
        [MarshalAs(UnmanagedType.LPWStr)] internal string file;
        internal ushort arch, lang;
        internal IntPtr directory,resource,name,module;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Data {
        internal uint size,version;
        internal IntPtr data;
        internal uint length;
        internal IntPtr global;
        internal uint globalSize;
        internal IntPtr section;
        internal uint sectionSize;
        internal IntPtr context;
        internal uint roster,flags;
        internal IntPtr info,root,assembly;
        internal uint rootLen,asmLen;
    }
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr h,uint mask,out IntPtr t);
    [DllImport("advapi32.dll")] static extern bool GetTokenInformation(IntPtr t,int kind,out int value,uint length,out uint used);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool IsProcessInJob(IntPtr p,IntPtr job,out bool ok);
    [DllImport("kernel32.dll")] static extern bool SetDefaultDllDirectories(uint flags);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr CreateActCtx(ref Context act);
    [DllImport("kernel32.dll")] static extern bool ActivateActCtx(IntPtr act,out UIntPtr cookie);
    [DllImport("kernel32.dll")] static extern bool DeactivateActCtx(uint flags,UIntPtr cookie);
    [DllImport("kernel32.dll")] static extern void ReleaseActCtx(IntPtr act);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    static extern bool FindActCtxSectionGuid(uint flags,IntPtr ext,uint section,ref Guid cls,ref Data data);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
    static extern bool GetModuleHandleEx(uint flags,IntPtr address,out IntPtr dll);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
    static extern uint GetModuleFileName(IntPtr dll, StringBuilder buf, uint len);
    [DllImport("ole32.dll")]
    static extern int CoCreateInstance(ref Guid cls,IntPtr outer,uint options,ref Guid iid,out IntPtr instance);
    static string FileFor(IntPtr obj){
        IntPtr dll;
        var path=new StringBuilder(1024);
        if(!GetModuleHandleEx(6,Marshal.ReadIntPtr(obj),out dll) ||
            GetModuleFileName(dll,path,1024)==0)return "";
        return path.ToString();
    }
    static int RunPair(string folder, bool reverse){
        string bitness=IntPtr.Size==8?"x64":"x86";
        var files=new string[]{"wetype_tip_"+bitness+".dll","welite_tip_"+bitness+".dll"};
        var cls=new Guid[]{new Guid("86598fb9-66a2-463e-b9c2-aeb906d477ad"),
                           new Guid("445c3c7a-fd1f-51df-9935-55872fa0fba0")};
        var tip=new Guid("aa80e7f7-2021-11d2-93e0-0060b067b86e");
        var identity=new Guid("00000000-0000-0000-c000-000000000046");
        var instances=new IntPtr[2];
        var ids=new IntPtr[2];
        try {
            for(int i=0;i<2;++i){
                Data data=new Data();
                data.size=(uint)Marshal.SizeOf(typeof(Data));
                if(!FindActCtxSectionGuid(0,IntPtr.Zero,4,ref cls[i],ref data) || data.data==IntPtr.Zero)
                    return 220+i;
            }
            for(int n=0;n<2;++n){
                int i=reverse?1-n:n;
                int hr=CoCreateInstance(ref cls[i],IntPtr.Zero,1,ref tip,out instances[i]);
                if(hr!=0)return hr;
                if(instances[i]==IntPtr.Zero || !String.Equals(FileFor(instances[i]),
                     Path.Combine(folder,files[i]),StringComparison.OrdinalIgnoreCase))return 230+i;
                if(Marshal.QueryInterface(instances[i],ref identity,out ids[i])!=0 || ids[i]==IntPtr.Zero)return 235+i;
            }
            if(ids[0]==ids[1])return 240;
            for(int i=0;i<2;++i){
                IntPtr last;
                if(Marshal.QueryInterface(ids[i],ref tip,out last)!=0 || last==IntPtr.Zero)return 241+i;
                bool ok=String.Equals(FileFor(last),Path.Combine(folder,files[i]),StringComparison.OrdinalIgnoreCase);
                Marshal.Release(last);
                if(!ok)return 243+i;
            }
            return 0;
        } finally {
            foreach(var ptr in ids)if(ptr!=IntPtr.Zero)Marshal.Release(ptr);
            foreach(var ptr in instances)if(ptr!=IntPtr.Zero)Marshal.Release(ptr);
        }
    }
    [STAThread] static int Main(string[] args){
        bool assigned;
        IntPtr token;
        int info;
        uint used;
        if(!IsProcessInJob(GetCurrentProcess(),IntPtr.Zero,out assigned) || !assigned ||
           !OpenProcessToken(GetCurrentProcess(),8,out token))return 210;
        try {
            if(!GetTokenInformation(token,29,out info,4,out used) || info!=1)return 211;
        } finally { CloseHandle(token); }
        if(!SetDefaultDllDirectories(0x200|0x800))return 212;
        var folder=Environment.CurrentDirectory;
        string manifest=Path.Combine(folder,IntPtr.Size==8?"Pair64.manifest":"Pair32.manifest");
        var act=new Context{size=(uint)Marshal.SizeOf(typeof(Context)),file=manifest};
        IntPtr h=CreateActCtx(ref act);
        if(h==new IntPtr(-1))return 0x30000+Marshal.GetLastWin32Error();
        UIntPtr cookie;
        try {
            if(!ActivateActCtx(h,out cookie))return 213;
            try {return RunPair(folder,args.Length==1 && args[0]=="reverse");}
            finally {DeactivateActCtx(0,cookie);}
        } finally {ReleaseActCtx(h);}
    }
}
