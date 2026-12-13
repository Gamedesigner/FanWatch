using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Windows.Forms;

class WRow { public int Pid, Ppid; public string Cmd, Exe; public DateTime Start = DateTime.MinValue; }

static class Wmi {
    public static List<WRow> Query(string exe) {
        var res = new List<WRow>();
        using (var s = new System.Management.ManagementObjectSearcher("SELECT ProcessId,ParentProcessId,CommandLine,CreationDate,ExecutablePath FROM Win32_Process WHERE Name='" + exe.Replace("'", "''") + "'"))
        using (var c = s.Get()) {
            foreach (System.Management.ManagementBaseObject o in c) {
                try {
                    var r = new WRow();
                    r.Pid = Convert.ToInt32(o["ProcessId"]); r.Ppid = Convert.ToInt32(o["ParentProcessId"]);
                    r.Cmd = o["CommandLine"] as string; r.Exe = o["ExecutablePath"] as string;
                    string cd = o["CreationDate"] as string;
                    if (!string.IsNullOrEmpty(cd)) r.Start = System.Management.ManagementDateTimeConverter.ToDateTime(cd);
                    res.Add(r);
                } finally { o.Dispose(); }
            }
        }
        return res;
    }
}

static class Details {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acc, bool inh, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder sb, ref int size);
    static readonly string winDir = (Environment.GetEnvironmentVariable("SystemRoot") ?? "C:\\Windows").ToLowerInvariant().TrimEnd('\\') + "\\";
    static readonly string[] sysNames = { "svchost", "csrss", "lsass", "services", "winlogon", "smss", "wininit", "dwm", "taskhostw", "conhost", "runtimebroker", "spoolsv", "sihost", "fontdrvhost", "searchindexer", "ctfmon", "dllhost", "audiodg", "wmiprvse", "taskmgr", "explorer", "lsaiso", "msmpeng" };

    public static string PathOf(int pid) {
        IntPtr h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return null;
        try { var sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : null; }
        finally { CloseHandle(h); }
    }

    // Keep the same handles through confirmation so a recycled PID cannot redirect the action.
    public sealed class EndTargets : IDisposable {
        const uint Query = 0x1000, Terminate = 1, Synchronize = 0x100000;
        [DllImport("kernel32.dll")] static extern bool IsProcessCritical(IntPtr handle, out bool critical);
        [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(int pid, out int session);
        [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr handle, uint code);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle, uint ms);
        readonly List<IntPtr> handles = new List<IntPtr>();
        public readonly int[] Pids;
        public readonly string Image;
        public bool Allowed { get; private set; }
        readonly bool canEnd;

        static bool Safe(IntPtr handle, string image) {
            bool critical;
            if (!IsProcessCritical(handle, out critical) || critical || WaitForSingleObject(handle, 0) != 258) return false;
            var path = new StringBuilder(1024);
            int size = path.Capacity;
            return QueryFullProcessImageName(handle, 0, path, ref size)
                && string.Equals(path.ToString(), image, StringComparison.OrdinalIgnoreCase);
        }

        public EndTargets(FlagEvent e, bool forConfirmation) {
            canEnd = forConfirmation;
            Image = e.Path;
            Pids = e.Pids.Distinct().ToArray();
            try {
                if (e.Demo || !e.Running || Pids.Length == 0 || string.IsNullOrEmpty(Image)
                    || !string.Equals(Path.GetFileNameWithoutExtension(Image), e.Name, StringComparison.OrdinalIgnoreCase)
                    || sysNames.Contains(e.Name, StringComparer.OrdinalIgnoreCase)) return;
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (string.IsNullOrEmpty(windows) || Image.StartsWith(windows.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) return;
                using (var self = Process.GetCurrentProcess()) {
                    foreach (int pid in Pids) {
                        if (pid <= 4 || pid == self.Id) return;
                        IntPtr h = OpenProcess(Query | Synchronize | (forConfirmation ? Terminate : 0u), false, pid);
                        if (h == IntPtr.Zero) return;
                        handles.Add(h);
                        int session;
                        if (!ProcessIdToSessionId(pid, out session) || session == 0 || session != self.SessionId || !Safe(h, Image)) return;
                    }
                }
                Allowed = true;
            } catch { Allowed = false; }
        }

        public int EndConfirmed() {
            if (!Allowed || !canEnd) return 0;
            Allowed = false;
            int ended = 0;
            foreach (IntPtr h in handles)
                if (Safe(h, Image) && TerminateProcess(h, 1) && WaitForSingleObject(h, 2000) == 0) ended++;
            return ended;
        }

        public void Dispose() {
            Allowed = false;
            foreach (IntPtr h in handles) CloseHandle(h);
            handles.Clear();
        }
    }

    public static string ProperCase(string p) {
        try {
            if (string.IsNullOrEmpty(p) || !File.Exists(p)) return p;
            string root = Path.GetPathRoot(p); string cur = root.ToUpperInvariant();
            foreach (var seg in p.Substring(root.Length).Split('\\')) {
                if (seg.Length == 0) continue;
                var m = Directory.GetFileSystemEntries(cur, seg);
                cur = m.Length > 0 ? m[0] : Path.Combine(cur, seg);
            }
            return cur;
        } catch { return p; }
    }

    public static void Fill(FlagEvent e) {
        if (e.Demo) { e.Likely = Likely(e); return; }
        try { Live(e); } catch { }
        try { FileData(e); } catch { }
        try { SigData(e); } catch { }
        try { e.Likely = Likely(e); } catch { }
        e.Filled = true;
    }

    static void Live(FlagEvent e) {
        var live = new List<int>();
        foreach (var p in Process.GetProcessesByName(e.Name)) {
            try {
                string pp = PathOf(p.Id);
                if (e.Path != null && pp != null && !string.Equals(pp, e.Path, StringComparison.OrdinalIgnoreCase)) continue;
                if (e.Path == null && pp != null) e.Path = pp.ToLowerInvariant();
                live.Add(p.Id);
            } catch { } finally { p.Dispose(); }
        }
        if (live.Count == 0) { e.Running = false; return; }
        e.Running = true; live.Sort(); e.Pids = live;
        string exe = e.Path != null ? Path.GetFileName(e.Path) : e.Name + ".exe";
        WRow best = null;
        foreach (var r in Wmi.Query(exe)) { if (!live.Contains(r.Pid)) continue; if (best == null || (r.Start != DateTime.MinValue && (best.Start == DateTime.MinValue || r.Start < best.Start))) best = r; }
        if (best == null) {
            try { using (var pr = Process.GetProcessById(live[0])) e.Start = pr.StartTime; } catch { }
            return;
        }
        if (!string.IsNullOrEmpty(best.Cmd)) e.Cmd = best.Cmd;
        if (best.Start != DateTime.MinValue) e.Start = best.Start;
        e.ParentPid = best.Ppid;
        try { using (var pp = Process.GetProcessById(best.Ppid)) e.ParentName = pp.ProcessName; } catch { e.ParentName = "(exited)"; }
        if (e.Path == null && !string.IsNullOrEmpty(best.Exe)) e.Path = best.Exe.ToLowerInvariant();
    }

    static void FileData(FlagEvent e) {
        if (e.Path == null || !File.Exists(e.Path)) return;
        e.Path = ProperCase(e.Path);
        var fi = new FileInfo(e.Path); e.Size = fi.Length; e.Created = fi.CreationTime; e.Modified = fi.LastWriteTime;
        var vi = FileVersionInfo.GetVersionInfo(e.Path);
        if (!string.IsNullOrEmpty(vi.CompanyName)) e.Company = vi.CompanyName.Trim();
        if (!string.IsNullOrEmpty(vi.FileDescription)) e.Desc = vi.FileDescription.Trim();
        string ver = !string.IsNullOrEmpty(vi.FileVersion) ? vi.FileVersion : vi.ProductVersion;
        if (!string.IsNullOrEmpty(ver)) e.Version = ver.Trim();
    }

    static void SigData(FlagEvent e) {
        if (e.Path == null) return;
        if (!File.Exists(e.Path)) { if (e.Sig == null) e.Sig = "File no longer exists"; return; }
        try {
            var c = X509Certificate.CreateFromSignedFile(e.Path);
            var c2 = new X509Certificate2(c);
            e.Signer = c2.GetNameInfo(X509NameType.SimpleName, false);
            using (var ch = new X509Chain()) {
                ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; ch.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(3);
                if (ch.Build(c2)) e.Sig = "Signed - certificate chain valid";
                else if (ch.ChainStatus.Length > 0 && ch.ChainStatus.All(x => x.Status == X509ChainStatusFlags.NotTimeValid)) e.Sig = "Signed - signing certificate has expired (normal for older files)";
                else e.Sig = "Signed - certificate not trusted" + (ch.ChainStatus.Length > 0 ? " (" + ch.ChainStatus[0].Status + ")" : "");
            }
        }
        catch (CryptographicException) { e.Signer = null; e.Sig = e.Path.ToLowerInvariant().StartsWith(winDir) ? "No embedded signature (Windows files are often catalog-signed)" : "Unsigned - no digital signature"; }
        catch { e.Sig = "Could not check signature"; }
    }

    public static string Sha256(string path) {
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var sha = SHA256.Create()) { var h = sha.ComputeHash(fs); var sb = new StringBuilder(); foreach (byte b in h) sb.Append(b.ToString("x2")); return sb.ToString(); }
    }

    static string KnownDesc(string ln, bool win) {
        switch (ln) {
            case "svchost": return "Windows Service Host - runs built-in Windows services. The real one lives in C:\\Windows\\System32.";
            case "dwm": return "Desktop Window Manager - draws the Windows desktop. GPU use rises with monitors, animations and video.";
            case "csrss": return "Client/Server Runtime - core Windows component.";
            case "lsass": return "Windows security authority process - core Windows component.";
            case "winlogon": case "wininit": case "smss": case "services": return "Core Windows startup/logon component.";
            case "system": return "The Windows kernel (the 'System' process) - drivers and kernel work.";
            case "explorer": return "Windows Explorer - the desktop, taskbar and file windows.";
            case "python": case "pythonw": return "Python interpreter - running a script, tool or dev environment.";
            case "node": return "Node.js runtime - scripts, dev servers or Electron-based tools.";
            case "chrome": case "msedge": return "Web browser (or one of its tabs/GPU helpers).";
            case "ollama": case "ollama app": return "Local LLM server - uses the GPU for model inference.";
            case "claude": return "Claude desktop / Claude Code tooling.";
            case "grok bot": return "Grok Bot desktop app.";
            case "fanwatch": return "This app.";
            case "msmpeng": return "Microsoft Defender antimalware scan engine.";
            case "searchindexer": return "Windows Search indexer.";
        }
        if (ln.StartsWith("awcc")) return "Alienware Command Center background component.";
        if (ln.StartsWith("nv")) return "NVIDIA driver/tool component.";
        return null;
    }

    public static string Likely(FlagEvent e) {
        string ln = e.Name.ToLowerInvariant(); string p = e.Path != null ? e.Path.ToLowerInvariant() : null;
        if (Array.IndexOf(sysNames, ln) >= 0 && p != null && !p.StartsWith(winDir))
            return "Pretends to be the Windows '" + e.Name + "' process but is not in the Windows folder. This is a classic malware disguise - the real one is in C:\\Windows\\System32.";
        var parts = new List<string>();
        string k = KnownDesc(ln, p != null && p.StartsWith(winDir));
        if (k != null) parts.Add(k);
        else if (!string.IsNullOrEmpty(e.Desc) || !string.IsNullOrEmpty(e.Company)) {
            string d = !string.IsNullOrEmpty(e.Desc) ? e.Desc : e.Name;
            parts.Add(d + (string.IsNullOrEmpty(e.Company) ? "." : " by " + e.Company + "."));
        } else parts.Add("Not a program FanWatch recognises" + (p == null ? " (path not readable without admin)." : "."));
        if (p != null) {
            if (p.Contains("\\appdata\\local\\temp\\") || p.Contains("\\windows\\temp\\")) parts.Add("It runs from a Temp folder - typical of installers, extracted downloads or unwanted software.");
            else if (p.Contains("\\downloads\\")) parts.Add("It runs straight from Downloads - a portable tool or an installer that was never installed.");
            else if (p.Contains("\\appdata\\roaming\\")) parts.Add("It runs from AppData\\Roaming - uncommon for normal programs, common for droppers.");
        }
        if (e.Sig != null && e.Sig.StartsWith("Unsigned")) parts.Add("No digital signature, so the publisher cannot be verified.");
        return string.Join(" ", parts.ToArray());
    }

    static string D(DateTime d) { return d == DateTime.MinValue ? "unknown" : d.ToString("yyyy-MM-dd HH:mm:ss"); }
    public static string Size(long n) { if (n < 0) return "unknown"; if (n < 1024) return n + " B"; if (n < 1048576) return (n / 1024.0).ToString("0.#") + " KB"; return (n / 1048576.0).ToString("0.#") + " MB"; }
    public static string Uptime(DateTime start) {
        if (start == DateTime.MinValue) return "";
        var t = DateTime.Now - start; if (t.TotalSeconds < 0) return "";
        if (t.TotalMinutes < 1) return (int)t.TotalSeconds + " s";
        if (t.TotalHours < 1) return (int)t.TotalMinutes + " min";
        if (t.TotalDays < 1) return (int)t.TotalHours + " h " + t.Minutes + " min";
        return (int)t.TotalDays + " d " + t.Hours + " h";
    }
    public static IEnumerable<string> WhyList(FlagEvent e) {
        if (e.Reasons != null && e.Reasons.Count > 0) return e.Reasons;
        string r = e.Reason ?? ""; int b = r.IndexOf("  ["); if (b > 0) r = r.Substring(0, b);
        return r.Split(new string[] { "; " }, StringSplitOptions.RemoveEmptyEntries);
    }
    public static string Describe(FlagEvent e) {
        var sb = new StringBuilder();
        sb.AppendLine("FanWatch details - " + e.Name + (e.Level == 2 ? "  [SUSPICIOUS]" : "  [ODD]"));
        sb.AppendLine("Flagged: " + D(e.Time) + (e.Running ? "   (running now)" : "   (not running now)"));
        sb.AppendLine(); sb.AppendLine("Why flagged:");
        foreach (var r in WhyList(e)) sb.AppendLine("  - " + r);
        if (!string.IsNullOrEmpty(e.Ctx)) sb.AppendLine("  At that moment: " + e.Ctx);
        sb.AppendLine(); sb.AppendLine("Likely: " + e.Likely); sb.AppendLine();
        sb.AppendLine("PID(s): " + (e.Pids.Count > 0 ? string.Join(", ", e.Pids.Select(x => x.ToString()).ToArray()) : "unknown"));
        sb.AppendLine("Path: " + (e.Path ?? (e.Running ? "unreadable (needs admin)" : "not recorded")));
        sb.AppendLine("Command line: [omitted for privacy]");
        sb.AppendLine("Parent: " + (e.ParentName != null ? e.ParentName + " (PID " + e.ParentPid + ")" : "unknown"));
        sb.AppendLine("Started: " + D(e.Start) + (e.Running && e.Start != DateTime.MinValue ? "   uptime " + Uptime(e.Start) : ""));
        sb.AppendLine("Signature: " + (e.Sig ?? "unknown") + (e.Signer != null ? "   signer: " + e.Signer : ""));
        sb.AppendLine("Company: " + (e.Company ?? "-") + "   Description: " + (e.Desc ?? "-") + "   Version: " + (e.Version ?? "-"));
        sb.AppendLine("File size: " + Size(e.Size) + "   Created: " + D(e.Created) + "   Modified: " + D(e.Modified));
        return sb.ToString();
    }
}

static class LogIO {
    static string Esc(string s) { if (s == null) return ""; return s.Replace("\\", "\\\\").Replace("\t", "\\t").Replace("\r", "").Replace("\n", "\\n"); }
    static string Unesc(string s) {
        if (s.IndexOf('\\') < 0) return s; var sb = new StringBuilder();
        for (int i = 0; i < s.Length; i++) {
            if (s[i] == '\\' && i + 1 < s.Length) { i++; sb.Append(s[i] == 't' ? '\t' : s[i] == 'n' ? '\n' : s[i]); } else sb.Append(s[i]);
        }
        return sb.ToString();
    }
    static string Dt(DateTime d) { return d == DateTime.MinValue ? "" : d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture); }
    static DateTime PDt(string s) { DateTime d; return DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out d) ? d : DateTime.MinValue; }
    static string Ser(float[] a) { if (a == null) return ""; return string.Join(",", a.Select(x => x.ToString("0.##", CultureInfo.InvariantCulture)).ToArray()); }
    static float[] PSer(string s) {
        if (string.IsNullOrEmpty(s)) return null; var l = new List<float>();
        foreach (var t in s.Split(',')) { float f; if (float.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out f)) l.Add(f); }
        return l.Count > 0 ? l.ToArray() : null;
    }
    public static string ToLine(FlagEvent e) {
        // Keep the legacy field position without writing command-line arguments to disk.
        var f = new string[] { "v2", Dt(e.Time), e.Level.ToString(), e.Name, e.Reason, e.Key, e.Path, string.Join(",", e.Pids.Select(x => x.ToString()).ToArray()), "", e.ParentName, e.ParentPid.ToString(), Dt(e.Start),
            e.Sig, e.Signer, e.Company, e.Desc, e.Version, e.Size.ToString(), Dt(e.Created), Dt(e.Modified), e.Likely, e.Ctx, string.Join("\n", e.Reasons.ToArray()), Ser(e.SerC), Ser(e.SerG) };
        return string.Join("\t", f.Select(x => Esc(x)).ToArray());
    }
    static string N(string s) { return s.Length == 0 ? null : s; }
    public static FlagEvent FromLine(string line) {
        if (line.StartsWith("v2\t")) {
            var f = line.Split('\t').Select(x => Unesc(x)).ToArray(); if (f.Length < 25) return null;
            var e = new FlagEvent(); e.Time = PDt(f[1]); int lv; int.TryParse(f[2], out lv); e.Level = lv; e.Name = f[3]; e.Reason = f[4]; e.Key = N(f[5]); e.Path = N(f[6]);
            foreach (var t in f[7].Split(',')) { int pid; if (int.TryParse(t, out pid)) e.Pids.Add(pid); }
            e.Cmd = N(f[8]); e.ParentName = N(f[9]); int pp; int.TryParse(f[10], out pp); e.ParentPid = pp; e.Start = PDt(f[11]);
            e.Sig = N(f[12]); e.Signer = N(f[13]); e.Company = N(f[14]); e.Desc = N(f[15]); e.Version = N(f[16]); long sz; e.Size = long.TryParse(f[17], out sz) ? sz : -1;
            e.Created = PDt(f[18]); e.Modified = PDt(f[19]); e.Likely = N(f[20]); e.Ctx = N(f[21]);
            if (f[22].Length > 0) e.Reasons.AddRange(f[22].Split('\n'));
            e.SerC = PSer(f[23]); e.SerG = PSer(f[24]); e.Filled = true;
            return e.Time == DateTime.MinValue ? null : e;
        }
        var p = line.Split(new char[] { '|' }, 4); if (p.Length < 4) return null;
        DateTime t2; int l; if (!DateTime.TryParse(p[0], CultureInfo.InvariantCulture, DateTimeStyles.None, out t2) || !int.TryParse(p[1], out l)) return null;
        return new FlagEvent { Time = t2, Level = l, Name = p[2], Reason = p[3] };
    }
}
