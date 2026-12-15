// Compile as x86. This is only an in-container COM identity check.
// No TSF activation or registration. No keyboard events.
using System;
using System.IO;
using System.Runtime.InteropServices;
internal static class PrivateTip32 {
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr h, uint mask, out IntPtr token);
    [DllImport("advapi32.dll")] static extern bool GetTokenInformation(IntPtr t, int kind, out int value, uint length, out uint size);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool ok);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr LoadLibraryExW(string dll,IntPtr file, uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi,ExactSpelling=true)]
    static extern IntPtr GetProcAddress(IntPtr dll, string name);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int GetFactory(ref Guid classId,ref Guid iid,out IntPtr value);
    [ComImport,InterfaceType(ComInterfaceType.InterfaceIsIUnknown),Guid("00000001-0000-0000-c000-000000000046")]
    interface Factory {
        [PreserveSig] int CreateInstance(IntPtr outer,ref Guid iid,out IntPtr value);
        [PreserveSig] int LockServer(int locked);
    }
    static int Main() {
        IntPtr token;
        int info;
        uint used;
        bool inJob;
        if(IntPtr.Size!=4 || !IsProcessInJob(GetCurrentProcess(),IntPtr.Zero,out inJob) || !inJob ||
            !OpenProcessToken(GetCurrentProcess(),8,out token)) return 201;
        try {
            if(!GetTokenInformation(token,29,out info,4,out used) || info!=1) return 202;
        } finally { CloseHandle(token); }
        var dir=Environment.CurrentDirectory;
        const uint flags=0x100 | 0x200 | 0x800;
        IntPtr dll=LoadLibraryExW(Path.Combine(dir,"welite_tip_x86.dll"),IntPtr.Zero,flags);
        if(dll==IntPtr.Zero) return 0x10000+Marshal.GetLastWin32Error();
        IntPtr export=GetProcAddress(dll,"DllGetClassObject");
        if(export==IntPtr.Zero) return 203;
        var get=(GetFactory)Marshal.GetDelegateForFunctionPointer(export,typeof(GetFactory));
        var oldId=new Guid("86598fb9-66a2-463e-b9c2-aeb906d477ad");
        var cls=new Guid("445c3c7a-fd1f-51df-9935-55872fa0fba0");
        var iid=typeof(Factory).GUID;
        var tip=new Guid("aa80e7f7-2021-11d2-93e0-0060b067b86e");
        IntPtr raw;
        if(get(ref oldId,ref iid,out raw)!=unchecked((int)0x80040111)||raw!=IntPtr.Zero) return 204;
        if(get(ref cls,ref iid,out raw)!=0||raw==IntPtr.Zero) return 205;
        Factory factory=(Factory)Marshal.GetObjectForIUnknown(raw);
        Marshal.Release(raw);
        IntPtr value;
        if(factory.CreateInstance(IntPtr.Zero,ref tip,out value)!=0||value==IntPtr.Zero) return 206;
        Marshal.Release(value);
        Marshal.FinalReleaseComObject(factory);
        var core=LoadLibraryExW(Path.Combine(Directory.GetParent(dir).FullName,
            @"WeliteCore_3.0.3.11\x86\welite_tip_core.dll"),IntPtr.Zero,flags);
        if(core==IntPtr.Zero) return 0x20000+Marshal.GetLastWin32Error();
        return GetProcAddress(core,"CreateTipTextService")==IntPtr.Zero?207:0;
    }
}
