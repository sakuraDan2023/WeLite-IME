// Normal-user, temporary registration of the editor-only trial component.
// Only responds while a machine metadata trial and controller are both present.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32;

static class TrialComGuard {
    const string Key = @"Software\Classes\CLSID\{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}";
    const string Marker = @"Local\WeLite.Switch.445C3C7A.";
    const string Expected = "08736DB128F0B688E232373A6169525AA99CD44C7A2CBA80D5C06CECFA441F7B";
    const string Leaf = "InprocServer32";
    static int Run() {
        var user = new WindowsPrincipal(WindowsIdentity.GetCurrent());
        if (!Environment.Is64BitProcess || user.IsInRole(WindowsBuiltInRole.Administrator)) return 1;
        string file = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "WeLiteTrialTip.dll");
        using (var ready = EventWaitHandle.OpenExisting(Marker+"Ready"))
        using (var finish = EventWaitHandle.OpenExisting(Marker+"Finish"))
        using (var bound = EventWaitHandle.OpenExisting(Marker+"Bound"))
        using (var stop = EventWaitHandle.OpenExisting(Marker+"Unbind"))
        using (var locked = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var sha = SHA256.Create()) {
            if (!ready.WaitOne(0) || finish.WaitOne(0) || stop.WaitOne(0) || bound.WaitOne(0)) return 2;
            if (BitConverter.ToString(sha.ComputeHash(locked)).Replace("-","") != Expected) return 3;
            using (var machine = Registry.LocalMachine.OpenSubKey(Key))
            using (var current = Registry.CurrentUser.OpenSubKey(Key))
                if (machine != null || current != null) return 4;
            using (var cls = Registry.CurrentUser.CreateSubKey(Key,RegistryKeyPermissionCheck.ReadWriteSubTree,RegistryOptions.Volatile)) {
                if (cls == null || cls.ValueCount != 0 || cls.SubKeyCount != 0) return 5;
                try {
                    using (var server = cls.CreateSubKey(Leaf,RegistryKeyPermissionCheck.ReadWriteSubTree,RegistryOptions.Volatile)) {
                        server.SetValue("ThreadingModel","Apartment");
                        server.SetValue("",file);
                    }
                    bound.Set();
                    return WaitHandle.WaitAny(new WaitHandle[]{stop, finish}, 150000) == WaitHandle.WaitTimeout ? 6 : 0;
                } finally {
                    using (var server = cls.OpenSubKey(Leaf,true)) {
                        if (server != null) {
                            if (Object.Equals(server.GetValue(""),file)) server.DeleteValue("",false);
                            if (Object.Equals(server.GetValue("ThreadingModel"),"Apartment")) server.DeleteValue("ThreadingModel",false);
                            if (server.ValueCount == 0 && server.SubKeyCount == 0) cls.DeleteSubKey(Leaf,false);
                        }
                    }
                    if (cls.SubKeyCount == 0 && cls.ValueCount == 0) Registry.CurrentUser.DeleteSubKey(Key,false);
                    bound.Reset();
                }
            }
        }
    }

    static int Main() {
        try { return Run(); }
        catch (Exception) { return 7; }
    }
}
