// Offline, portable test launcher. No installation, updater or online mode.
using System;
using System.IO;
using System.Text;
using System.Reflection;
using System.Diagnostics;
using System.Collections.Generic;
using System.Security.Cryptography;

static class PortableTrial {
    static readonly string root = AppDomain.CurrentDomain.BaseDirectory;
    static void CheckDirectory(DirectoryInfo dir, HashSet<string> expected) {
        if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Unexpected link");
        foreach (FileSystemInfo item in dir.EnumerateFileSystemInfos()) {
            if ((item.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Unexpected link");
            if (item is DirectoryInfo) CheckDirectory((DirectoryInfo)item, expected);
            else if (!expected.Remove(item.FullName)) throw new IOException("Unexpected file in test directory");
        }
    }

    static void Verify() {
        var asm = Assembly.GetExecutingAssembly();
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hashes = new Dictionary<string,string>();
        paths.Add(asm.Location);
        using (var stream = new StreamReader(asm.GetManifestResourceStream("OfflineHashes"), Encoding.UTF8)) {
            string row;
            while ((row = stream.ReadLine()) != null) {
                var file = Path.GetFullPath(Path.Combine(root, row.Substring(65)));
                if (!file.StartsWith(root, StringComparison.OrdinalIgnoreCase) || !paths.Add(file))
                    throw new IOException("Invalid entry");
                hashes.Add(file, row.Substring(0,64));
            }
        }
        CheckDirectory(new DirectoryInfo(root), paths);
        if (paths.Count != 0 || hashes.Count == 0) throw new IOException("Incomplete archive");
        using (var sha = SHA256.Create()) {
            foreach (var pair in hashes) using (var file = File.OpenRead(pair.Key)) {
                if (BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "").ToLowerInvariant() != pair.Value)
                    throw new IOException("File check failed");
            }
        }
        Console.WriteLine("Verified {0} files.", hashes.Count);
    }

    static int Run(string app, string args) {
        var start = new ProcessStartInfo(Path.Combine(root, app), args);
        start.UseShellExecute = false;
        start.WorkingDirectory = root;
        using (var p = Process.Start(start)) {
            p.WaitForExit();
            return p.ExitCode;
        }
    }

    static int Main(string[] args) {
        try {
            Verify();
            string mode = args.Length == 0 ? "--native" : (args.Length == 1 ? args[0] : "");
            switch (mode) {
                case "--check": return 0;
                case "--native":
                    Console.WriteLine("WeLite  离线试打。切到英文键盘，输入 nihao 后按空格。请关闭试打窗口退出。");
                    return Run("WeLiteTest.exe", "--private-setup --native");
                case "--test":
                    int code = Run("WeLiteTest.exe", "--private-setup --link");
                    if (code != 0) return code;
                    code = Run("WeLiteTest.exe", "--private-setup --two-editors");
                    return code == 0 ? Run("WeLitePad.exe", "--sink") : code;
                case "--focus":
                    Console.WriteLine("请点一下试打编辑框。程序将自动输入固定拼音。");
                    return Run("WeLitePad.exe", "--focus");
                default: return 2;
            }
        } catch (Exception e) {
            Console.Error.WriteLine("WeLite  " + e.Message);
            return 3;
        }
    }
}
