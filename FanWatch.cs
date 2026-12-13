using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("FanWatch")]
[assembly: System.Reflection.AssemblyProduct("FanWatch")]
[assembly: System.Reflection.AssemblyCompany("Ron Millar")]
[assembly: System.Reflection.AssemblyCopyright("Copyright (c) 2026 Ron Millar (original creator of FanWatch)")]
[assembly: System.Reflection.AssemblyVersion("1.1.0.0")]

class Row { public string Name; public int Count; public double Cpu, Gpu, DCpu, DGpu; public int Flag; public string Reason; public double Score { get { return Cpu + Gpu; } } public double DScore { get { return DCpu + DGpu; } } }
class FlagEvent {
    public DateTime Time; public string Name; public int Level; public string Reason;
    public string Key, Path, Cmd, ParentName, Sig, Signer, Company, Desc, Version, Likely, Ctx;
    public int ParentPid, FlagIdx = -1; public List<int> Pids = new List<int>(); public List<string> Reasons = new List<string>();
    public DateTime Start = DateTime.MinValue, Created = DateTime.MinValue, Modified = DateTime.MinValue; public long Size = -1;
    public float[] SerC, SerG; public bool Running, Demo, Filled;
}

class Snap {
    public double TotalCpu; public int Cores;
    public double GpuTemp = double.NaN, GpuUtil = double.NaN, GpuPower = double.NaN, GpuLimit = double.NaN, GpuFan = double.NaN, GpuClock = double.NaN, MemUsed = double.NaN, MemTotal = double.NaN;
    public double AcpiTemp = double.NaN, IdleSec;
    public string TopName = ""; public string Banner; public int BannerLevel, FlagCount;
    public List<Row> Rows = new List<Row>();
    public List<FlagEvent> NewFlags = new List<FlagEvent>();
}

class Track {
    public DateTime First, Until; public DateTime LastSeen; public bool Late; public double Hi, Mod, IdleHi, Comp, ExtIdle; public int Level, Alerted; public string Reason, Ctx;
    public List<string> Reasons; public List<float> SC = new List<float>(), SG = new List<float>();
    public void Push(float c, float g) { SC.Add(c); SG.Add(g); if (SC.Count > 900) { SC.RemoveRange(0, 100); SG.RemoveRange(0, 100); } }
}
class KeyAgg { public string Name, Path; public double Cores, Gpu, G3, GComp; public List<int> Pids = new List<int>(); }

class Hist {
    public const int Cap = 1830;
    public long[] T = new long[Cap]; public float[] Fan = new float[Cap], Load = new float[Cap], Temp = new float[Cap]; public short[] Who = new short[Cap];
    public int N, Head;
    public List<string> Names = new List<string>();
    Dictionary<string, short> idx = new Dictionary<string, short>();
    public Hist() { Names.Add(""); }
    public short NameIdx(string n) {
        if (string.IsNullOrEmpty(n)) return 0;
        short i; if (idx.TryGetValue(n, out i)) return i;
        if (Names.Count >= 30000) return 0;
        i = (short)Names.Count; Names.Add(n); idx[n] = i; return i;
    }
    public void Add(long t, float fan, float load, float temp, short who) {
        T[Head] = t; Fan[Head] = fan; Load[Head] = load; Temp[Head] = temp; Who[Head] = who;
        Head = (Head + 1) % Cap; if (N < Cap) N++;
    }
    public int Idx(int i) { return (Head - N + i + Cap * 2) % Cap; }
}

class Canvas : Panel {
    public Canvas() { SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true); }
}

class Spike { public int Col; public double Val; public string Name; }


class Sampler {
    public volatile Snap Latest;
    static readonly HashSet<string> trust = new HashSet<string>();
    static readonly string trustFile = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "whitelist.txt");
    public static bool IsTrusted(string p) { if (p == null) return false; lock (trust) return trust.Contains(p.ToLowerInvariant()); }
    public static void AddTrust(string p) { string l = p.ToLowerInvariant(); bool add; lock (trust) add = trust.Add(l); if (add) { try { File.AppendAllText(trustFile, l + "\r\n"); } catch { } } }
    static void LoadTrust() {
        try { if (File.Exists(trustFile)) foreach (var line in File.ReadAllLines(trustFile)) { var l = line.Trim().ToLowerInvariant(); if (l.Length > 0 && !l.StartsWith("#")) lock (trust) trust.Add(l); } } catch { }
    }
    public float[][] GetSeries(string key) {
        lock (tracks) { Track t; if (key == null || !tracks.TryGetValue(key, out t)) return null; return new float[][] { t.SC.ToArray(), t.SG.ToArray() }; }
    }
    static float[] Down(List<float> src, int n) {
        int cnt = Math.Min(src.Count, 300); if (cnt < 2) return null;
        int off = src.Count - cnt; int bins = Math.Min(n, cnt); var o = new float[bins];
        for (int b = 0; b < bins; b++) { int a = off + b * cnt / bins, z = off + (b + 1) * cnt / bins; float s = 0; for (int i = a; i < z; i++) s += src[i]; o[b] = s / Math.Max(1, z - a); }
        return o;
    }
    readonly ManualResetEvent stopEv = new ManualResetEvent(false);
    Thread th; Process smi; volatile double[] gv;
    readonly int cores = Environment.ProcessorCount;
    Dictionary<int, TimeSpan> prevCpu = new Dictionary<int, TimeSpan>();
    HashSet<int> denied = new HashSet<int>();
    Dictionary<string, CounterSample> prevGpu = new Dictionary<string, CounterSample>();
    long pI, pK, pU; bool havePrev; Stopwatch clock = new Stopwatch();
    PerformanceCounterCategory gpuCat, thCat;
    int sampleNo;
    Dictionary<int, string[]> pathCache = new Dictionary<int, string[]>();
    sealed class SignatureSample {
        public DateTime Written, Expires;
        public long Size;
        public Authenticode.Result Result;
    }
    readonly Dictionary<string, SignatureSample> sigCache = new Dictionary<string, SignatureSample>();
    Dictionary<string, Track> tracks = new Dictionary<string, Track>();
    static string Norm(string s) { s = s.ToLowerInvariant().TrimEnd('\\'); return s + "\\"; }
    static readonly string winDir = Norm(Environment.GetEnvironmentVariable("SystemRoot") ?? "C:\\Windows");
    static readonly string pf = Norm(Environment.GetEnvironmentVariable("ProgramFiles") ?? "C:\\Program Files");
    static readonly string pf86 = Norm(Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? "C:\\Program Files (x86)");
    static readonly string progData = Norm(Environment.GetEnvironmentVariable("ProgramData") ?? "C:\\ProgramData");
    static readonly string localApp = Norm(Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? "");
    static readonly string roaming = Norm(Environment.GetEnvironmentVariable("APPDATA") ?? "");
    static readonly string myDir = Norm(AppDomain.CurrentDomain.BaseDirectory);

    static readonly string[] sysNames = { "svchost", "csrss", "lsass", "services", "winlogon", "smss", "wininit", "dwm", "taskhostw", "conhost", "runtimebroker", "spoolsv", "sihost", "fontdrvhost", "searchindexer", "ctfmon", "dllhost", "audiodg", "wmiprvse", "taskmgr", "explorer", "lsaiso", "msmpeng" };
    static readonly string[] lookNames = { "svchost", "csrss", "lsass", "winlogon", "explorer", "services" };
    static readonly string[] winOnly = { "system", "idle", "registry", "memory compression", "secure system", "vmmem", "memcompression" };
    static readonly string[] known = { "claude", "chatgpt", "codex", "node", "grok bot", "chrome", "msedge", "dwm", "system", "awcc", "occontrol", "ocservice", "xtuservice", "wmiprvse", "nv", "nvidia", "gemini", "powertoys", "tailscale", "spotify", "parsec", "protonvpn", "lghub", "logi", "pwsh", "powershell", "windowsterminal", "openconsole", "code", "cursor", "git", "docker", "com.docker", "ollama", "lm studio", "lms", "blender", "unreal", "ue4", "ue5", "fortnite", "epic", "steam", "obs", "discord", "onedrive", "msmpeng", "mpdefender", "searchindexer", "tiworker", "trustedinstaller", "backblaze", "bz", "acro", "adobe", "creative cloud", "ccx", "corsair", "ipf", "realtek", "rtk", "intel", "igfx", "dptf", "python", "uv", "fanwatch", "linkwatch", "vmwp", "wsl", "unity", "msbuild", "dotnet", "runner" };

    [DllImport("kernel32.dll")] static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acc, bool inh, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder sb, ref int size);
    [StructLayout(LayoutKind.Sequential)] struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
    [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LASTINPUTINFO p);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr a, string n);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr h, int cls, IntPtr info, int len);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr proc);
    IntPtr job;

    public void Start() { LoadTrust(); th = new Thread(Run); th.IsBackground = true; th.Priority = ThreadPriority.BelowNormal; th.Start(); }
    public void Stop() { stopEv.Set(); try { if (smi != null && !smi.HasExited) smi.Kill(); } catch { } }

    static double IdleSeconds() {
        var li = new LASTINPUTINFO(); li.cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO));
        if (!GetLastInputInfo(ref li)) return 0;
        return (uint)(Environment.TickCount - (int)li.dwTime) / 1000.0;
    }

    void StartSmi() {
        try {
            string tool = Path.Combine(Environment.SystemDirectory, "nvidia-smi.exe");
            if (!File.Exists(tool)) tool = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"NVIDIA Corporation\NVSMI\nvidia-smi.exe");
            if (!File.Exists(tool)) return;
            var psi = new ProcessStartInfo(tool, "--query-gpu=temperature.gpu,utilization.gpu,power.draw,power.limit,fan.speed,clocks.sm,memory.used,memory.total --format=csv,noheader,nounits -lms 2000");
            psi.UseShellExecute = false; psi.RedirectStandardOutput = true; psi.CreateNoWindow = true;
            smi = Process.Start(psi);
            try {
                // job object so nvidia-smi dies with FanWatch even if FanWatch is killed
                job = CreateJobObject(IntPtr.Zero, null);
                IntPtr buf = Marshal.AllocHGlobal(144);
                for (int i = 0; i < 144; i++) Marshal.WriteByte(buf, i, 0);
                Marshal.WriteInt32(buf, 16, 0x2000);
                SetInformationJobObject(job, 9, buf, 144);
                Marshal.FreeHGlobal(buf);
                AssignProcessToJobObject(job, smi.Handle);
            } catch { }
            var p = smi;
            var t = new Thread(() => {
                try {
                    string line;
                    while ((line = p.StandardOutput.ReadLine()) != null) {
                        var parts = line.Split(',');
                        var v = new double[parts.Length];
                        for (int i = 0; i < parts.Length; i++) { double d; if (!double.TryParse(parts[i].Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out d)) d = double.NaN; v[i] = d; }
                        gv = v;
                    }
                } catch { }
            });
            t.IsBackground = true; t.Start();
        } catch { smi = null; }
    }

    void Run() {
        StartSmi();
        try { gpuCat = new PerformanceCounterCategory("GPU Engine"); } catch { }
        try { thCat = new PerformanceCounterCategory("Thermal Zone Information"); } catch { }
        clock.Start();
        try { Sample(); } catch { }
        if (stopEv.WaitOne(800)) return;
        while (true) {
            try { Sample(); } catch { }
            if (stopEv.WaitOne(2000)) return;
            if (smi != null && smi.HasExited) { smi = null; gv = null; }
        }
    }

    // ---------- suspicion helpers ----------
    string GetPath(int pid, string name) {
        string[] c;
        if (pathCache.TryGetValue(pid, out c) && c[0] == name) return c[1];
        string res = null;
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h != IntPtr.Zero) {
            try { var sb = new StringBuilder(1024); int n = sb.Capacity; if (QueryFullProcessImageName(h, 0, sb, ref n)) res = sb.ToString().ToLowerInvariant(); }
            finally { CloseHandle(h); }
        }
        pathCache[pid] = new string[] { name, res };
        return res;
    }
    static bool In(string[] arr, string n) { foreach (var s in arr) if (n == s) return true; return false; }
    static bool IsKnown(string n) { foreach (var s in known) if (n.StartsWith(s)) return true; return false; }
    static int Lev(string a, string b) {
        var d = new int[a.Length + 1, b.Length + 1];
        for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (int j = 0; j <= b.Length; j++) d[0, j] = j;
        for (int i = 1; i <= a.Length; i++) for (int j = 1; j <= b.Length; j++)
            d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
        return d[a.Length, b.Length];
    }
    static bool LookAlike(string n) {
        if (n.Length < 5 || In(sysNames, n)) return false;
        foreach (var s in lookNames) if (Math.Abs(s.Length - n.Length) <= 1 && Lev(s, n) == 1) return true;
        return false;
    }
    static bool TrustedDir(string p) {
        return p.StartsWith(pf) || p.StartsWith(pf86) || p.StartsWith(progData) || p.StartsWith(myDir) ||
            (localApp.Length > 1 && (p.StartsWith(localApp + "google\\") || p.StartsWith(localApp + "microsoft\\") || p.StartsWith(localApp + "programs\\") || p.StartsWith(localApp + "linkwatch\\"))) ||
            p.Contains("\\epicgames\\") || p.Contains("\\epic games\\") || p.Contains("\\steamapps\\");
    }
    static bool WinTier(string p) {
        return p.StartsWith(winDir) || p.StartsWith(pf + "windowsapps\\") || p.StartsWith(progData + "microsoft\\") || p.StartsWith(pf + "windows defender\\") || p.StartsWith(pf + "common files\\microsoft shared\\");
    }
    static int Tier(string lname, string p) {
        if (p == null) return (In(sysNames, lname) || In(winOnly, lname)) ? 2 : 0;
        if (WinTier(p)) return 2;
        if (TrustedDir(p) && IsKnown(lname)) return 2;
        if (TrustedDir(p)) return 1;
        return 0;
    }
    static bool IsOdd(string p) {
        if (p.Contains("\\.venv\\") || p.Contains("\\uv\\") || p.Contains("\\node_modules\\")) return false;
        if (p.Contains("\\appdata\\local\\temp\\") || p.Contains("\\windows\\temp\\") || p.Contains("\\downloads\\") || p.Contains("\\users\\public\\") || p.Contains("$recycle.bin")) return true;
        if (roaming.Length > 1 && p.StartsWith(roaming)) return true;
        if (p.StartsWith(progData) && p.IndexOf('\\', progData.Length) < 0) return true;
        return false;
    }
    // Short-lived hints for the sampler only. Opening a detail card always rechecks.
    Authenticode.Result Sig(string path) {
        try {
            var file = new FileInfo(path);
            SignatureSample entry;
            if (sigCache.TryGetValue(path, out entry) && entry.Expires > DateTime.UtcNow
                && entry.Written == file.LastWriteTimeUtc && entry.Size == file.Length) return entry.Result;
            if (sigCache.Count >= 256) sigCache.Clear();
            entry = new SignatureSample { Written = file.LastWriteTimeUtc, Size = file.Length,
                Expires = DateTime.UtcNow.AddMinutes(1), Result = Authenticode.Check(path) };
            sigCache[path] = entry;
            return entry.Result;
        } catch { return null; }
    }
    static string Short(string p) { return p.Length > 58 ? "..." + p.Substring(p.Length - 55) : p; }
    static string Fmt(double cores, double gb) {
        string s = cores.ToString("0.0") + " cores";
        if (gb >= 1) s += " + GPU " + (int)gb + "%";
        return s;
    }
    static double Upd(double v, bool c, double dt) { return c ? v + dt : Math.Max(0, v - 2 * dt); }
    static string Mins(double s) { return s >= 90 ? (int)(s / 60) + " min" : (int)s + " s"; }

    void Eval(KeyAgg k, Track t, DateTime now, double idle, double dt) {
        string ln = k.Name.ToLowerInvariant(); string p = k.Path;
        if (p != null && IsTrusted(p)) { t.Level = 0; t.Reason = null; t.Reasons = null; t.Until = DateTime.MinValue; return; }
        int tier = Tier(ln, p);
        double cr = k.Cores, gb = k.G3, comp = k.GComp;
        bool hi = cr >= 1.0 || gb >= 25;
        bool mod = cr >= 0.5 || gb >= 15 || comp >= 15;
        bool hiIdle = tier == 1 ? (cr >= 2 || gb >= 40) : hi;
        t.Hi = Upd(t.Hi, hi, dt); t.Mod = Upd(t.Mod, mod, dt); t.Comp = Upd(t.Comp, comp >= 15, dt);
        t.IdleHi = Upd(t.IdleHi, hiIdle && idle >= 180, dt);
        t.ExtIdle = Upd(t.ExtIdle, (cr >= 4 || gb >= 80) && idle >= 600, dt);
        int level = 0; var rs = new List<string>();
        Action<int, string> add = (l, r) => { if (l > level) level = l; rs.Add(r); };
        string load = Fmt(cr, gb);
        if (In(sysNames, ln) && p != null && !p.StartsWith(winDir)) add(2, "Named like a Windows process but runs from " + Short(p));
        else if (p != null && tier == 0 && LookAlike(ln)) add(2, "Name imitates a Windows process");
        var sig = (p != null && mod && t.Mod >= 10) ? Sig(p) : null;
        if (sig != null && sig.Failed) add(2, sig.Label);
        if (tier == 2) {
            if (t.ExtIdle >= 600) add(1, "Extreme load (" + load + ") for " + Mins(t.ExtIdle) + " while you're away");
        } else {
            bool odd = p != null && IsOdd(p);
            bool uns = sig != null && sig.Label.StartsWith("Unsigned");
            if (odd && t.Mod >= 60) add(uns ? 2 : 1, "Runs from " + Short(p) + " using " + load);
            if (uns && t.Hi >= 120) add(odd ? 2 : 1, "Unsigned program using " + load + " for " + Mins(t.Hi));
            if (t.IdleHi >= (tier == 1 ? 300 : 120)) add((odd || uns) ? 2 : 1, "High load (" + load + ") for " + Mins(t.IdleHi) + " while you're away");
            if (t.Comp >= 60) add((odd || uns) ? 2 : 1, "GPU compute workload (" + (int)comp + "%) from a non-whitelisted app");
            if (tier == 0 && t.Late && (now - t.First).TotalSeconds < 30 && (cr >= 2 || gb >= 40)) add(1, "Appeared suddenly and immediately used " + load);
        }
        if (level > 0) {
            t.Level = level; t.Reason = string.Join("; ", rs.Take(2).ToArray()); t.Reasons = rs; t.Until = now.AddSeconds(60);
            t.Ctx = "CPU " + cr.ToString("0.0") + " cores, GPU " + (int)k.Gpu + "% (3D/compute " + (int)gb + "%, compute " + (int)comp + "%), you were idle " + Mins(idle);
        }
        else if (now > t.Until) { t.Level = 0; t.Reason = null; }
    }



    void Sample() {
        double dt = clock.Elapsed.TotalSeconds; clock.Restart(); sampleNo++;
        var now = DateTime.Now;
        var sn = new Snap(); sn.Cores = cores; sn.IdleSec = IdleSeconds();
        long i, k, u;
        if (GetSystemTimes(out i, out k, out u)) {
            if (havePrev) { long dK = k - pK, dU = u - pU, dI = i - pI, tot = dK + dU; if (tot > 0) sn.TotalCpu = Math.Max(0, (tot - dI) * 100.0 / tot); }
            pI = i; pK = k; pU = u; havePrev = true;
        }
        var nameOf = new Dictionary<int, string>();
        var pidCpu = new Dictionary<int, double>();
        var agg = new Dictionary<string, Row>();
        var newPrev = new Dictionary<int, TimeSpan>();
        var procs = Process.GetProcesses();
        foreach (var p in procs) {
            try {
                int id = p.Id; if (id == 0) continue;
                string n = p.ProcessName; nameOf[id] = n;
                Row r; if (!agg.TryGetValue(n, out r)) { r = new Row(); r.Name = n; agg[n] = r; }
                r.Count++;
                if (denied.Contains(id)) continue;
                TimeSpan t;
                try { t = p.TotalProcessorTime; } catch { denied.Add(id); continue; }
                newPrev[id] = t;
                TimeSpan old;
                if (prevCpu.TryGetValue(id, out old) && dt > 0) { double pct = (t - old).TotalSeconds / dt / cores * 100.0; if (pct > 0) { r.Cpu += pct; pidCpu[id] = pct; } }
            } catch { } finally { p.Dispose(); }
        }
        prevCpu = newPrev;
        denied.RemoveWhere(x => !nameOf.ContainsKey(x));
        foreach (var dead in pathCache.Keys.Where(x => !nameOf.ContainsKey(x)).ToList()) pathCache.Remove(dead);

        var pidG = new Dictionary<int, double[]>(); // any, 3D+compute, compute
        if (gpuCat != null) {
            try {
                var data = gpuCat.ReadCategory();
                if (data.Contains("Utilization Percentage")) {
                    var col = data["Utilization Percentage"];
                    var cur = new Dictionary<string, CounterSample>();
                    var perEng = new Dictionary<string, double>();
                    foreach (DictionaryEntry de in col) {
                        string inst = (string)de.Key; var s = ((InstanceData)de.Value).Sample; cur[inst] = s;
                        CounterSample ps;
                        if (!prevGpu.TryGetValue(inst, out ps)) continue;
                        float v = CounterSample.Calculate(ps, s);
                        if (v <= 0) continue;
                        int a = inst.IndexOf("pid_"); if (a < 0) continue; a += 4;
                        int b = inst.IndexOf('_', a); if (b < 0) continue;
                        int pid; if (!int.TryParse(inst.Substring(a, b - a), out pid)) continue;
                        int e = inst.IndexOf("engtype_"); string et = e >= 0 ? inst.Substring(e + 8) : "?";
                        string key = pid + "|" + et;
                        double cv; perEng.TryGetValue(key, out cv); perEng[key] = cv + v;
                    }
                    prevGpu = cur;
                    foreach (var kv in perEng) {
                        int bar = kv.Key.IndexOf('|');
                        int pid = int.Parse(kv.Key.Substring(0, bar)); string et = kv.Key.Substring(bar + 1);
                        double[] g; if (!pidG.TryGetValue(pid, out g)) { g = new double[3]; pidG[pid] = g; }
                        double val = Math.Min(100, kv.Value);
                        if (val > g[0]) g[0] = val;
                        bool comp = et.StartsWith("Compute") || et.StartsWith("Cuda");
                        if ((et == "3D" || comp) && val > g[1]) g[1] = val;
                        if (comp && val > g[2]) g[2] = val;
                    }
                    foreach (var kv in pidG) {
                        string n; if (!nameOf.TryGetValue(kv.Key, out n)) continue;
                        Row r; if (!agg.TryGetValue(n, out r)) continue;
                        r.Gpu = Math.Min(100, r.Gpu + kv.Value[0]);
                    }
                }
            } catch { }
        }
        if (thCat != null) {
            try {
                var data = thCat.ReadCategory();
                if (data.Contains("Temperature")) {
                    foreach (DictionaryEntry de in data["Temperature"]) {
                        double c = ((InstanceData)de.Value).RawValue - 273.15;
                        if (c > 0 && c < 120) { sn.AcpiTemp = c; break; }
                    }
                }
            } catch { }
        }
        var g2 = gv;
        if (g2 != null) {
            if (g2.Length > 0) sn.GpuTemp = g2[0];
            if (g2.Length > 1) sn.GpuUtil = g2[1];
            if (g2.Length > 2) sn.GpuPower = g2[2];
            if (g2.Length > 3) sn.GpuLimit = g2[3];
            if (g2.Length > 4) sn.GpuFan = g2[4];
            if (g2.Length > 5) sn.GpuClock = g2[5];
            if (g2.Length > 6) sn.MemUsed = g2[6];
            if (g2.Length > 7) sn.MemTotal = g2[7];
        }

        // ---- suspicion analysis ----
        try {
            Monitor.Enter(tracks);
            var keys = new Dictionary<string, KeyAgg>();
            foreach (var kv in nameOf) {
                int pid = kv.Key; string n = kv.Value; string ln = n.ToLowerInvariant();
                double cp; pidCpu.TryGetValue(pid, out cp);
                double[] gg; pidG.TryGetValue(pid, out gg);
                bool cand = cp * cores / 100.0 >= 0.05 || gg != null || In(sysNames, ln) || LookAlike(ln);
                if (!cand) continue;
                string path = GetPath(pid, n);
                string key = path ?? ("name:" + ln);
                KeyAgg ka; if (!keys.TryGetValue(key, out ka)) { ka = new KeyAgg(); ka.Name = n; ka.Path = path; keys[key] = ka; }
                ka.Cores += cp * cores / 100.0; ka.Pids.Add(pid);
                if (gg != null) { ka.Gpu = Math.Max(ka.Gpu, gg[0]); ka.G3 = Math.Max(ka.G3, gg[1]); ka.GComp = Math.Max(ka.GComp, gg[2]); }
            }
            foreach (var kv in keys) {
                Track t; if (!tracks.TryGetValue(kv.Key, out t)) { t = new Track(); t.First = now; t.Late = sampleNo > 3; tracks[kv.Key] = t; }
                t.LastSeen = now; t.Push((float)kv.Value.Cores, (float)kv.Value.Gpu);
                Eval(kv.Value, t, now, sn.IdleSec, dt);
                int eff = now < t.Until ? t.Level : 0;
                if (eff > 0) {
                    Row r; if (agg.TryGetValue(kv.Value.Name, out r) && eff > r.Flag) { r.Flag = eff; r.Reason = t.Reason + (kv.Value.Path != null ? "  [" + Short(kv.Value.Path) + "]" : ""); }
                    if (t.Alerted < eff) { t.Alerted = eff; var fe = new FlagEvent { Time = now, Name = kv.Value.Name, Level = eff, Reason = t.Reason, Key = kv.Key, Path = kv.Value.Path, Ctx = t.Ctx, FlagIdx = t.SC.Count };
                        if (t.Reasons != null) fe.Reasons.AddRange(t.Reasons);
                        fe.Pids.AddRange(kv.Value.Pids); fe.SerC = Down(t.SC, 90); fe.SerG = Down(t.SG, 90); fe.Running = true;
                        sn.NewFlags.Add(fe); }
                }
            }
            foreach (var kz in tracks) if (!keys.ContainsKey(kz.Key)) kz.Value.Push(0, 0);
            foreach (var old in tracks.Where(x => (now - x.Value.LastSeen).TotalSeconds > 600).Select(x => x.Key).ToList()) tracks.Remove(old);
        } catch { } finally { if (Monitor.IsEntered(tracks)) Monitor.Exit(tracks); }

        var all = agg.Values.Where(x => x.Score > 0.05 || x.Flag > 0).ToList();
        var byScore = all.OrderByDescending(x => x.Score).ToList();
        var topR = byScore.FirstOrDefault(x => x.Name != "FanWatch" && x.Score >= 2);
        sn.TopName = topR != null ? topR.Name : "";
        var sel = byScore.Where(x => x.Flag > 0).Take(3).ToList();
        foreach (var rr in byScore) { if (sel.Count >= 8) break; if (!sel.Contains(rr)) sel.Add(rr); }
        sn.Rows = sel.OrderByDescending(x => x.Score).ToList();
        var fl = byScore.Where(x => x.Flag > 0).OrderByDescending(x => x.Flag).ToList();
        sn.FlagCount = fl.Count;
        if (fl.Count > 0) {
            sn.BannerLevel = fl[0].Flag;
            sn.Banner = string.Join("  |  ", fl.Take(2).Select(x => x.Name + ": " + (x.Reason.IndexOf("  [") > 0 ? x.Reason.Substring(0, x.Reason.IndexOf("  [")) : x.Reason)).ToArray());
        }
        Latest = sn;
    }
}


class MainForm : Form {
    const int W = 560, H = 800, PW = 380, CW = 324;
    const float FanCX = 280, FanCY = 178, FanR = 112;
    Sampler S = new Sampler();
    Canvas cv = new Canvas();
    System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
    NotifyIcon tray = new NotifyIcon();
    readonly ContextMenuStrip coffee = new ContextMenuStrip();
    static readonly RectangleF CoffeeRect = new RectangleF(388, 10, 154, 32);

    void OpenTip(string url) {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not open Stripe"); }
    }
    ToolTip tt = new ToolTip();
    Stopwatch sw = Stopwatch.StartNew();
    Snap snap;
    float scale = 1f;
    double angle, spinDps = 30, loadD, heatD, cpuD, gpuD = double.NaN, tempD = double.NaN, powD = double.NaN, scaleC = 4, scaleG = 10, flame;
    List<Row> board = new List<Row>();
    GraphicsPath blade;
    Font fSmall, fTiny, fTinyB, fBig, fMid, fName, fNameB, fHub, fTileV, fTitle;
    LinearGradientBrush fireBr, elecBr;
    int lastTrayBucket = -1, snapCount = 0;
    [DllImport("psapi.dll")] static extern bool EmptyWorkingSet(IntPtr h);
    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr h);
    public static string ShotPath, ShotCard; public static bool ShotPanel, ShotDemo;

    Hist hist = new Hist();
    double panelCur, panelTarget; int rightEdge;
    double[] cFan = new double[CW], cLoad = new double[CW], cTemp = new double[CW]; int[] cWho = new int[CW];
    int[] minTop = new int[60]; List<KeyValuePair<string, int>> topNames = new List<KeyValuePair<string, int>>();
    List<Spike> spikes = new List<Spike>();
    string statPeakLoad = "", statPeakTemp = "", statAvg = "";
    List<FlagEvent> log = new List<FlagEvent>();
    int hoverLog = -1, hoverRow = -1;
    int unseen; DateTime lastBalloon = DateTime.MinValue; string lastTip = "";
    static string Dir { get { return Path.GetDirectoryName(Application.ExecutablePath); } }
    static readonly Color CLoad = Color.FromArgb(255, 150, 40), CFan = Color.FromArgb(70, 220, 200), CTemp = Color.FromArgb(255, 85, 120);
    static readonly Color Amber = Color.FromArgb(255, 185, 20), RedF = Color.FromArgb(245, 70, 70);

    static long Now() { return DateTimeOffset.UtcNow.ToUnixTimeSeconds(); }

    public MainForm() {
        Text = "FanWatch"; FormBorderStyle = FormBorderStyle.FixedSingle; MaximizeBox = false; StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(14, 17, 23);
        using (var g = CreateGraphics()) scale = g.DpiX / 96f;
        if (ShotPanel) { panelCur = PW; panelTarget = PW; }
        ClientSize = new Size((int)((W + panelCur) * scale), (int)(H * scale));
        cv.Dock = DockStyle.Fill; cv.BackColor = BackColor; cv.Paint += OnPaintCanvas; Controls.Add(cv);
        cv.MouseDown += OnMouseDown; cv.MouseMove += OnMouseMove; cv.MouseLeave += delegate { hoverLog = -1; hoverRow = -1; };
        tt.AutoPopDelay = 25000; tt.InitialDelay = 150; tt.ReshowDelay = 100;

        fTitle = new Font("Segoe UI Semibold", 17f, FontStyle.Bold); fSmall = new Font("Segoe UI", 8.5f); fTiny = new Font("Segoe UI", 7.5f); fTinyB = new Font("Segoe UI", 7.5f, FontStyle.Bold);
        fBig = new Font("Segoe UI Semibold", 11f, FontStyle.Bold); fMid = new Font("Segoe UI Semibold", 9f, FontStyle.Bold);
        fName = new Font("Segoe UI", 10f); fNameB = new Font("Segoe UI Semibold", 10f, FontStyle.Bold);
        fHub = new Font("Segoe UI Semibold", 18f, FontStyle.Bold); fTileV = new Font("Segoe UI Semibold", 16f, FontStyle.Bold);
        var tr = new RectangleF(170, 0, 300, 10);
        fireBr = new LinearGradientBrush(tr, Color.FromArgb(255, 215, 70), Color.FromArgb(255, 50, 40), 0f);
        elecBr = new LinearGradientBrush(tr, Color.FromArgb(60, 230, 190), Color.FromArgb(190, 80, 255), 0f);
        blade = new GraphicsPath();
        blade.AddBezier(new PointF(8, -22), new PointF(62, -40), new PointF(78, -84), new PointF(46, -FanR + 6));
        blade.AddBezier(new PointF(46, -FanR + 6), new PointF(12, -FanR + 12), new PointF(-18, -60), new PointF(-10, -22));
        blade.CloseFigure();

        var menu = new ContextMenuStrip();
        menu.Items.Add("Show FanWatch", null, delegate { ShowMe(); });
        coffee.Items.Add("One-time tip in USD via Stripe").Enabled = false;
        coffee.Items.Add("One coffee  \u2014  $4.99", null, delegate { OpenTip("https://buy.stripe.com/bJe28t0JR1aSd0k3xrgYU0d"); });
        coffee.Items.Add("A bunch of coffees  \u2014  $14.99", null, delegate { OpenTip("https://buy.stripe.com/cNi3cx64b9Hod0k4BvgYU0e"); });
        menu.Items.Add(new ToolStripMenuItem("Buy me a coffee") { DropDown = coffee });
        menu.Items.Add("Exit", null, delegate { Close(); });
        tray.ContextMenuStrip = menu; tray.Visible = ShotPath == null;
        tray.DoubleClick += delegate { ShowMe(); };
        SetTrayIcon(Color.FromArgb(64, 140, 255));
        Icon = tray.Icon;

        if (ShotPath == null) { LoadHistory(); LoadLog(); }
        if (ShotDemo) Demo();
        S.Start();
        timer.Interval = 40; timer.Tick += Tick; timer.Start();
        Resize += delegate {
            if (WindowState == FormWindowState.Minimized) { Hide(); timer.Interval = 1000; }
        };
        VisibleChanged += delegate { timer.Interval = Visible ? 40 : 1000; };
        FormClosed += delegate { timer.Stop(); S.Stop(); if (ShotPath == null) SaveHistory(); tray.Visible = false; tray.Dispose(); };
    }

    void ShowMe() { Show(); WindowState = FormWindowState.Normal; timer.Interval = 40; Activate(); }

    void SaveHistory() {
        try {
            long now = Now(); var sb = new StringBuilder();
            for (int i = 0; i < hist.N; i++) {
                int ix = hist.Idx(i); if (now - hist.T[ix] > 3600) continue;
                sb.Append(hist.T[ix]).Append(',').Append(hist.Fan[ix].ToString(CultureInfo.InvariantCulture)).Append(',').Append(hist.Load[ix].ToString(CultureInfo.InvariantCulture)).Append(',')
                  .Append(hist.Temp[ix].ToString(CultureInfo.InvariantCulture)).Append(',').Append(hist.Names[hist.Who[ix]].Replace(',', '_')).Append('\n');
            }
            File.WriteAllText(Path.Combine(Dir, "history.csv"), sb.ToString());
        } catch { }
    }
    void LoadHistory() {
        try {
            string f = Path.Combine(Dir, "history.csv"); if (!File.Exists(f)) return;
            long now = Now();
            foreach (var line in File.ReadAllLines(f)) {
                var p = line.Split(','); if (p.Length < 5) continue;
                long t; float a, b, c;
                if (!long.TryParse(p[0], out t) || now - t > 3600 || t > now) continue;
                if (!float.TryParse(p[1], NumberStyles.Float, CultureInfo.InvariantCulture, out a)) a = float.NaN;
                if (!float.TryParse(p[2], NumberStyles.Float, CultureInfo.InvariantCulture, out b)) b = float.NaN;
                if (!float.TryParse(p[3], NumberStyles.Float, CultureInfo.InvariantCulture, out c)) c = float.NaN;
                hist.Add(t, a, b, c, hist.NameIdx(p[4]));
            }
        } catch { }
    }
    static readonly object logLock = new object();
    void LoadLog() {
        try {
            string f = Path.Combine(Dir, "flags.log"); if (!File.Exists(f)) return;
            var lines = File.ReadAllLines(f);
            if (lines.Length > 300) { lines = lines.Skip(lines.Length - 100).ToArray(); File.WriteAllLines(f, lines); }
            foreach (var line in lines.Reverse().Take(30)) { var ev = LogIO.FromLine(line); if (ev != null) log.Add(ev); }
        } catch { }
    }
    void AppendLog(FlagEvent e) {
        try { lock (logLock) File.AppendAllText(Path.Combine(Dir, "flags.log"), LogIO.ToLine(e) + "\n"); } catch { }
    }
    void OpenCard(FlagEvent ev) { if (ev != null) DetailsForm.Open(ev, this, delegate(string key) { return S.GetSeries(key); }); }
    FlagEvent EventForRow(Row r) {
        var ev = log.FirstOrDefault(x => x.Name == r.Name);
        if (ev != null) return ev;
        string re = r.Reason ?? ""; int b = re.IndexOf("  ["); if (b > 0) re = re.Substring(0, b);
        return new FlagEvent { Time = DateTime.Now, Name = r.Name, Level = r.Flag, Reason = re };
    }
    void Demo() {
        long now = Now(); var rnd = new Random(7); string[] who = { "claude", "chrome", "node", "ollama", "Grok Bot" };
        for (int i = 1800; i >= 1; i--) {
            double m = i / 30.0; double load = 14 + 6 * Math.Sin(m / 3);
            if (m > 38 && m < 43) load += 55 - Math.Abs(m - 40.5) * 15;
            if (m > 12 && m < 15) load += 50 - Math.Abs(m - 13.5) * 20;
            if (m > 52 && m < 54) load += 35;
            if (m < 3) load += 25;
            load = Math.Max(2, Math.Min(100, load + rnd.NextDouble() * 4));
            double temp = 40 + load * 0.35 + rnd.NextDouble(); double fan = temp > 52 ? (temp - 52) * 3.2 : 0;
            if (m > 21 && m < 24) continue;
            string w = m > 38 && m < 43 ? "ollama" : m > 12 && m < 15 ? "node" : m < 3 ? "chrome" : who[((int)(m / 7)) % 2 == 0 ? 0 : 4];
            hist.Add(now - i * 2, (float)fan, (float)load, (float)temp, hist.NameIdx(w));
        }
        var d1 = new FlagEvent { Time = DateTime.Now.AddMinutes(-4), Level = 2, Name = "svchost", Reason = "Named like a Windows process but runs from c:\\users\\demo\\appdata\\local\\temp\\svchost.exe", Demo = true, Running = true, Filled = true,
            Key = "c:\\users\\demo\\appdata\\local\\temp\\svchost.exe", Path = "C:\\Users\\Demo\\AppData\\Local\\Temp\\svchost.exe",
            Cmd = "\"C:\\Users\\Demo\\AppData\\Local\\Temp\\svchost.exe\" --cpu-priority 5 -o pool.example.net:4444 -u demo",
            ParentName = "powershell", ParentPid = 7312, Start = DateTime.Now.AddMinutes(-4).AddSeconds(-20), Sig = "Unsigned - no digital signature", Version = "1.0.0.0", Size = 2516992,
            Created = DateTime.Now.AddMinutes(-5), Modified = DateTime.Now.AddMinutes(-5), Ctx = "CPU 6.2 cores, GPU 0% (3D/compute 0%, compute 0%), you were idle 6 min" };
        d1.Pids.Add(9184); d1.Pids.Add(9190);
        d1.Reasons.Add("Named like a Windows process but runs from ...\\appdata\\local\\temp\\svchost.exe");
        d1.Reasons.Add("Runs from ...\\appdata\\local\\temp\\svchost.exe using 6.2 cores");
        d1.Reasons.Add("Unsigned program using 6.2 cores for 3 min");
        d1.Reasons.Add("High load (6.2 cores) for 2 min while you\'re away");
        var dc = new float[90]; var dg = new float[90];
        for (int i = 0; i < 90; i++) { dc[i] = i < 20 ? 0.05f : 5.4f + (float)Math.Sin(i * 0.7) * 0.9f; dg[i] = i > 60 ? 3f + (i % 5) : 0f; }
        d1.SerC = dc; d1.SerG = dg; d1.Likely = Details.Likely(d1);
        log.Insert(0, d1);
        log.Insert(1, new FlagEvent { Time = DateTime.Now.AddMinutes(-31), Level = 1, Name = "demo-miner", Reason = "High load (6.2 cores) for 9 min while you\'re away", Demo = true, Filled = true });
        log.Insert(2, new FlagEvent { Time = DateTime.Now.AddHours(-3), Level = 1, Name = "demo-converter", Reason = "GPU compute workload (62%) from a non-whitelisted app", Demo = true, Filled = true });
        board.Add(new Row { Name = "svchost", Count = 1, Flag = 2, Reason = "demo", Cpu = 0.2, DCpu = 0.2 });
    }

    static Color Lerp(Color a, Color b, double t) {
        t = Math.Max(0, Math.Min(1, t));
        return Color.FromArgb((int)(a.R + (b.R - a.R) * t), (int)(a.G + (b.G - a.G) * t), (int)(a.B + (b.B - a.B) * t));
    }
    static readonly double[] HT = { 0, 0.2, 0.45, 0.65, 1 };
    static readonly Color[] HC = { Color.FromArgb(64, 140, 255), Color.FromArgb(60, 215, 210), Color.FromArgb(255, 205, 60), Color.FromArgb(255, 140, 40), Color.FromArgb(255, 45, 45) };
    static Color Heat(double t) {
        t = Math.Max(0, Math.Min(1, t));
        for (int i = 1; i < HT.Length; i++) if (t <= HT[i]) return Lerp(HC[i - 1], HC[i], (t - HT[i - 1]) / (HT[i] - HT[i - 1]));
        return HC[HC.Length - 1];
    }
    static readonly Color[] Pal = { Color.FromArgb(90, 160, 255), Color.FromArgb(255, 150, 60), Color.FromArgb(90, 220, 150), Color.FromArgb(220, 110, 240), Color.FromArgb(255, 210, 70), Color.FromArgb(70, 210, 230), Color.FromArgb(255, 110, 130), Color.FromArgb(170, 200, 90) };
    static Color NameColor(string n) { int h = 17; foreach (char c in n) h = h * 31 + c; return Pal[(h & 0x7fffffff) % Pal.Length]; }

    void SetTrayIcon(Color c) {
        using (var bmp = new Bitmap(32, 32))
        using (var g = Graphics.FromImage(bmp)) {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var b = new SolidBrush(Color.FromArgb(30, 34, 42))) g.FillEllipse(b, 1, 1, 30, 30);
            using (var p = new Pen(c, 2.5f)) g.DrawEllipse(p, 2, 2, 28, 28);
            using (var b = new SolidBrush(c)) {
                var st = g.Save(); g.TranslateTransform(16, 16);
                for (int i = 0; i < 3; i++) g.FillPie(b, -12, -12, 24, 24, -90 + i * 120, 60);
                g.Restore(st);
            }
            using (var b = new SolidBrush(Color.FromArgb(30, 34, 42))) g.FillEllipse(b, 11, 11, 10, 10);
            IntPtr h = bmp.GetHicon();
            Icon old = tray.Icon;
            tray.Icon = (Icon)Icon.FromHandle(h).Clone();
            DestroyIcon(h);
            if (old != null) old.Dispose();
        }
    }

    static double Sm(double cur, double target, double k) { if (double.IsNaN(target)) return double.NaN; if (double.IsNaN(cur)) return target; return cur + (target - cur) * k; }


    void OnNewSnap(Snap s) {
        snap = s; snapCount++;
        if (snapCount % 6 == 3) { try { EmptyWorkingSet(Process.GetCurrentProcess().Handle); } catch { } }
        double gpu = double.IsNaN(s.GpuUtil) ? 0 : s.GpuUtil;
        double load = (Math.Max(s.TotalCpu, gpu) * 0.65 + (s.TotalCpu + gpu) / 2 * 0.35) / 100.0;
        hist.Add(Now(), (float)s.GpuFan, (float)(Math.Max(0, Math.Min(1, load)) * 100), (float)s.GpuTemp, hist.NameIdx(s.TopName));
        if (snapCount % 150 == 0 && ShotPath == null) SaveHistory();
        foreach (var ev in s.NewFlags) {
            log.Insert(0, ev); if (log.Count > 40) log.RemoveAt(log.Count - 1);
            if (ShotPath == null) { var fev = ev; ThreadPool.QueueUserWorkItem(delegate { Details.Fill(fev); AppendLog(fev); }); }
            if (panelTarget < 1) unseen++;
            if ((DateTime.Now - lastBalloon).TotalSeconds >= 30 && ShotPath == null) {
                lastBalloon = DateTime.Now;
                try { tray.ShowBalloonTip(9000, "FanWatch: " + (ev.Level == 2 ? "suspicious" : "odd") + " fan use - " + ev.Name, ev.Reason, ev.Level == 2 ? ToolTipIcon.Error : ToolTipIcon.Warning); } catch { }
            }
        }
        if (panelCur > 0.5 || ShotPanel) Rebuild();
        if (ShotPath != null && snapCount == 4) { Shot(); return; }
        var seen = new HashSet<string>();
        foreach (var r in s.Rows) {
            seen.Add(r.Name);
            Row b = board.FirstOrDefault(x => x.Name == r.Name);
            if (b == null) { b = new Row(); b.Name = r.Name; board.Add(b); }
            b.Cpu = r.Cpu; b.Gpu = r.Gpu; b.Count = r.Count; b.Flag = r.Flag; b.Reason = r.Reason;
        }
        foreach (var b in board) if (!seen.Contains(b.Name)) { b.Cpu = 0; b.Gpu = 0; b.Flag = 0; b.Reason = null; }
        board = board.OrderByDescending(x => x.Score).ThenByDescending(x => x.DScore).ToList();
        board.RemoveAll(x => x.Score <= 0 && x.Flag == 0 && x.DScore < 0.05);
        if (board.Count > 8) {
            var keep = board.Where(x => x.Flag > 0).Take(3).ToList();
            foreach (var x in board) { if (keep.Count >= 8) break; if (!keep.Contains(x)) keep.Add(x); }
            board = board.Where(x => keep.Contains(x)).ToList();
        }
        double tT = double.IsNaN(s.GpuTemp) ? 0 : (s.GpuTemp - 35) / 50.0;
        double heat = Math.Max(Math.Max(0, Math.Min(1, tT)), Math.Min(1, load * 0.8));
        int bucket = (int)(heat * 20) + (s.FlagCount > 0 ? 100 * s.BannerLevel : 0);
        string top = board.Count > 0 ? board[0].Name : "nobody";
        string tip = "FanWatch  CPU " + (int)s.TotalCpu + "%  GPU " + (int)gpu + "%" + (double.IsNaN(s.GpuTemp) ? "" : "  " + (int)s.GpuTemp + "C") + "  top: " + top + (s.FlagCount > 0 ? "  !" + s.FlagCount : "");
        tray.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;
        if (bucket != lastTrayBucket) { lastTrayBucket = bucket; SetTrayIcon(s.FlagCount > 0 ? (s.BannerLevel == 2 ? RedF : Amber) : Heat(heat)); }
    }

    void Rebuild() {
        long now = Now(), start = now - 3600;
        var sF = new double[CW]; var nF = new int[CW]; var sT = new double[CW]; var nT = new int[CW];
        for (int c = 0; c < CW; c++) { cLoad[c] = double.NaN; cWho[c] = 0; }
        var mc = new Dictionary<int, int>();
        double sumF = 0, cntF = 0, sumL = 0, cntL = 0, peakL = -1, peakT = -1; double peakLAgo = 0, peakTAgo = 0; int peakLW = 0;
        for (int i = 0; i < hist.N; i++) {
            int ix = hist.Idx(i); long t = hist.T[ix]; if (t < start || t > now + 5) continue;
            int col = (int)((t - start) * CW / 3600); if (col >= CW) col = CW - 1; if (col < 0) col = 0;
            float f = hist.Fan[ix], l = hist.Load[ix], tp = hist.Temp[ix]; short w = hist.Who[ix];
            if (!float.IsNaN(f)) { sF[col] += f; nF[col]++; sumF += f; cntF++; }
            if (!float.IsNaN(tp)) { sT[col] += tp; nT[col]++; if (tp > peakT) { peakT = tp; peakTAgo = (now - t) / 60.0; } }
            if (!float.IsNaN(l)) {
                if (double.IsNaN(cLoad[col]) || l > cLoad[col]) { cLoad[col] = l; cWho[col] = w; }
                sumL += l; cntL++; if (l > peakL) { peakL = l; peakLAgo = (now - t) / 60.0; peakLW = w; }
            }
            if (w != 0) { int m = (int)((t - start) / 60); if (m > 59) m = 59; int key = m * 65536 + w; int cur; mc.TryGetValue(key, out cur); mc[key] = cur + 1; }
        }
        for (int c = 0; c < CW; c++) { cFan[c] = nF[c] > 0 ? sF[c] / nF[c] : double.NaN; cTemp[c] = nT[c] > 0 ? sT[c] / nT[c] : double.NaN; }
        var best = new int[60];
        for (int m = 0; m < 60; m++) minTop[m] = 0;
        foreach (var kv in mc) { int m = kv.Key / 65536, w = kv.Key % 65536; if (kv.Value > best[m]) { best[m] = kv.Value; minTop[m] = w; } }
        var tn = new Dictionary<string, int>();
        for (int m = 0; m < 60; m++) if (minTop[m] != 0) { string n = hist.Names[minTop[m]]; int cur; tn.TryGetValue(n, out cur); tn[n] = cur + 1; }
        topNames = tn.OrderByDescending(x => x.Value).Take(5).ToList();
        spikes.Clear();
        for (int k = 0; k < 4; k++) {
            int bc = -1; double bv = 40;
            for (int c = 0; c < CW; c++) {
                if (double.IsNaN(cLoad[c]) || cLoad[c] <= bv) continue;
                bool near = false; foreach (var sp in spikes) if (Math.Abs(sp.Col - c) < 45) near = true;
                if (!near) { bv = cLoad[c]; bc = c; }
            }
            if (bc < 0) break; spikes.Add(new Spike { Col = bc, Val = bv, Name = hist.Names[cWho[bc]] });
        }
        statPeakLoad = peakL < 0 ? "no data yet" : (int)peakL + "%  (" + Ago(peakLAgo) + (peakLW != 0 ? ", " + hist.Names[peakLW] : "") + ")";
        statPeakTemp = peakT < 0 ? "no data yet" : (int)peakT + "\u00B0C  (" + Ago(peakTAgo) + ")";
        statAvg = cntL > 0 ? "load " + (int)(sumL / cntL) + "%    fan " + (cntF > 0 ? (int)(sumF / cntF) + "%" : "n/a") : "";
    }
    static string Ago(double m) { return m < 1 ? "just now" : (int)m + "m ago"; }

    void Shot() {
        using (var bmp = new Bitmap(cv.Width, cv.Height)) { cv.DrawToBitmap(bmp, new Rectangle(0, 0, cv.Width, cv.Height)); bmp.Save(ShotPath, System.Drawing.Imaging.ImageFormat.Png); }
        try { if (ShotCard != null) CardShot(); } catch { }
        Application.Exit();
    }
    void CardShot() {
        FlagEvent ev;
        if (ShotCard == "demo") ev = log.Count > 0 ? log[0] : null;
        else { ev = new FlagEvent { Time = DateTime.Now, Name = ShotCard, Level = 1, Reason = "Test card (not a real flag)" }; Details.Fill(ev); }
        if (ev == null) return;
        var f = DetailsForm.Create(ev, null, delegate(string key) { return S.GetSeries(key); });
        f.StartPosition = FormStartPosition.CenterScreen; f.Show(); Application.DoEvents(); Thread.Sleep(400); Application.DoEvents();
        f.ShotTo(Path.Combine(Path.GetDirectoryName(ShotPath), Path.GetFileNameWithoutExtension(ShotPath) + "_card.png")); f.Close();
    }
    RectangleF TabRect { get { return new RectangleF(0, 60, 22, 112); } }
    void TogglePanel() {
        rightEdge = Left + Width;
        panelTarget = panelTarget > 1 ? 0 : PW;
        if (panelTarget > 1) { unseen = 0; Rebuild(); }
    }
    int LogHit(MouseEventArgs e) {
        if (panelCur < 100) return -1;
        float sx = e.X / scale, sy = e.Y / scale, px = sx + PW - (float)panelCur;
        if (sx >= panelCur - 2 || px < 10 || px > PW - 10 || sy < 546) return -1;
        int i = (int)((sy - 546) / 27);
        return i >= 0 && i < log.Count && i < 8 ? i : -1;
    }
    int RowHit(MouseEventArgs e) {
        float mx = e.X / scale - (float)panelCur, my = e.Y / scale;
        if (mx < 10 || mx > W - 10 || my < 449) return -1;
        int i = (int)((my - 449) / 42);
        return i >= 0 && i < board.Count && board[i].Flag > 0 ? i : -1;
    }
    bool BannerHit(MouseEventArgs e) {
        float mx = e.X / scale - (float)panelCur, my = e.Y / scale;
        return mx >= 10 && mx <= W - 10 && my >= 398 && my <= 420 && snap != null && snap.Banner != null;
    }
    void OnMouseDown(object o, MouseEventArgs e) {
        if (e.Button != MouseButtons.Left) return;
        float mx = e.X / scale - (float)panelCur, my = e.Y / scale;
        if (TabRect.Contains(mx, my)) { TogglePanel(); return; }
        if (CoffeeRect.Contains(mx, my)) { coffee.Show(cv, e.Location); return; }
        int li = LogHit(e); if (li >= 0) { OpenCard(log[li]); return; }
        int ri = RowHit(e); if (ri >= 0) { OpenCard(EventForRow(board[ri])); return; }
        if (BannerHit(e)) { var fr = board.Where(x => x.Flag > 0).OrderByDescending(x => x.Flag).FirstOrDefault(); if (fr != null) OpenCard(EventForRow(fr)); }
    }
    void OnMouseMove(object o, MouseEventArgs e) {
        float mx = e.X / scale - (float)panelCur, my = e.Y / scale;
        string text = ""; bool hand = false;
        hoverLog = LogHit(e); hoverRow = RowHit(e);
        if (CoffeeRect.Contains(mx, my)) { hand = true; text = "Support Ron Millar with a one-time tip via Stripe"; }
        else if (TabRect.Contains(mx, my)) { hand = true; text = panelTarget > 1 ? "Hide fan history" : "Show fan history + suspicious log"; }
        else if (hoverLog >= 0) { hand = true; var ev = log[hoverLog]; text = ev.Name + " (" + ev.Time.ToString("g") + ")\n" + ev.Reason + "\nClick for details"; }
        else if (hoverRow >= 0) { hand = true; text = (board[hoverRow].Flag == 2 ? "SUSPICIOUS: " : "ODD: ") + board[hoverRow].Name + "\n" + board[hoverRow].Reason + "\nClick for details"; }
        else if (BannerHit(e)) { hand = true; text = snap.Banner + "\nClick for details"; }
        cv.Cursor = hand ? Cursors.Hand : Cursors.Default;
        if (text != lastTip) { lastTip = text; tt.SetToolTip(cv, text); }
    }
    void Tick(object o, EventArgs e) {
        double dt = sw.Elapsed.TotalSeconds; sw.Restart(); if (dt > 0.25) dt = 0.25;
        var s = S.Latest;
        if (s != null && s != snap) OnNewSnap(s);
        if (!Visible) return;
        if (Math.Abs(panelCur - panelTarget) > 0.01) {
            panelCur += (panelTarget - panelCur) * (1 - Math.Exp(-dt * 14));
            if (Math.Abs(panelCur - panelTarget) < 1) panelCur = panelTarget;
            if (WindowState == FormWindowState.Normal) {
                ClientSize = new Size((int)((W + panelCur) * scale), (int)(H * scale));
                int wl = Screen.FromControl(this).WorkingArea.Left;
                Left = Math.Max(wl, rightEdge - Width);
            }
        }
        if (snap != null) {
            double k = 1 - Math.Exp(-dt * 5);
            double gpu = double.IsNaN(snap.GpuUtil) ? 0 : snap.GpuUtil;
            double load = (Math.Max(snap.TotalCpu, gpu) * 0.65 + (snap.TotalCpu + gpu) / 2 * 0.35) / 100.0;
            load = Math.Max(0, Math.Min(1, load));
            double tT = double.IsNaN(snap.GpuTemp) ? 0 : (snap.GpuTemp - 35) / 50.0;
            double heat = Math.Max(Math.Max(0, Math.Min(1, tT)), Math.Min(1, load * 0.8));
            loadD += (load - loadD) * k; heatD += (heat - heatD) * k;
            cpuD += (snap.TotalCpu - cpuD) * k;
            gpuD = Sm(gpuD, snap.GpuUtil, k); tempD = Sm(tempD, snap.GpuTemp, k); powD = Sm(powD, snap.GpuPower, k);
            double targetDps = 30 + (590 - 30) * Math.Pow(loadD, 0.7);
            spinDps += (targetDps - spinDps) * (1 - Math.Exp(-dt * 2));
            double mc = 0, mg = 0;
            foreach (var r in board) { r.DCpu += (r.Cpu - r.DCpu) * k; r.DGpu += (r.Gpu - r.DGpu) * k; mc = Math.Max(mc, r.DCpu); mg = Math.Max(mg, r.DGpu); }
            scaleC += (Math.Max(4, mc * 1.15) - scaleC) * k; scaleG += (Math.Max(10, mg * 1.15) - scaleG) * k;
        }
        angle = (angle + spinDps * dt) % 360; flame += dt;
        cv.Invalidate();
    }


    void Txt(Graphics g, string t, Font f, Brush b, float x, float y, StringAlignment al) {
        using (var sf = new StringFormat()) { sf.Alignment = al; sf.Trimming = StringTrimming.None; sf.FormatFlags = StringFormatFlags.NoWrap; g.DrawString(t, f, b, x, y, sf); }
    }
    void TxtClip(Graphics g, string t, Font f, Brush b, RectangleF r) {
        using (var sf = new StringFormat()) { sf.Trimming = StringTrimming.EllipsisCharacter; sf.FormatFlags = StringFormatFlags.NoWrap; sf.LineAlignment = StringAlignment.Center; g.DrawString(t, f, b, r, sf); }
    }

    void OnPaintCanvas(object sender, PaintEventArgs pe) {
        var g = pe.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
        g.ScaleTransform(scale, scale);
        g.Clear(Color.FromArgb(14, 17, 23));
        if (panelCur > 0.5) {
            var gs = g.Save();
            g.SetClip(new RectangleF(0, 0, (float)panelCur, H));
            g.TranslateTransform((float)(panelCur - PW), 0);
            DrawPanel(g);
            g.Restore(gs);
        }
        g.TranslateTransform((float)panelCur, 0);
        DrawMain(g);
    }

    void DrawTab(Graphics g) {
        var r = TabRect; bool open = panelTarget > 1; bool alert = unseen > 0 && !open;
        bool pulse = alert && ((int)(flame * 2) % 2 == 0);
        using (var b = new SolidBrush(pulse ? Color.FromArgb(120, 80, 20) : Color.FromArgb(30, 36, 46))) g.FillRectangle(b, r);
        using (var p = new Pen(alert ? Amber : Color.FromArgb(60, 68, 82))) g.DrawRectangle(p, r.X, r.Y, r.Width, r.Height);
        using (var wb = new SolidBrush(alert ? Amber : Color.FromArgb(200, 208, 220))) {
            Txt(g, open ? "\u25C0" : "\u25B6", fTiny, wb, 11, 66, StringAlignment.Center);
            var st = g.Save(); g.TranslateTransform(11, 168); g.RotateTransform(-90);
            Txt(g, "HISTORY" + (alert ? "  !" + unseen : ""), fTinyB, wb, 0, -7, StringAlignment.Near);
            g.Restore(st);
        }
    }

    void DrawMain(Graphics g) {
        Color heat = Heat(heatD);
        using (var wb = new SolidBrush(Color.FromArgb(235, 240, 248))) using (var gb = new SolidBrush(Color.FromArgb(125, 135, 150))) {
            Txt(g, "FANWATCH", fTitle, wb, 28, 10, StringAlignment.Near);
            Txt(g, "by Ron Millar", fSmall, gb, 173, 20, StringAlignment.Near);
            using (var gold = new SolidBrush(Color.FromArgb(255, 209, 101))) {
                g.FillRectangle(gold, CoffeeRect);
                Txt(g, "\u2615  Buy me a coffee", fMid, Brushes.Black, 465, 17, StringAlignment.Center);
            }
        }
        DrawTab(g);
        for (int i = 1; i <= 5; i++) using (var p = new Pen(Color.FromArgb(Math.Max(6, (int)((70 - i * 12) * (0.35 + heatD * 0.65))), heat), 5f))
            g.DrawEllipse(p, FanCX - FanR - i * 5, FanCY - FanR - i * 5, (FanR + i * 5) * 2, (FanR + i * 5) * 2);
        using (var hb = new SolidBrush(Color.FromArgb(22, 27, 34))) g.FillEllipse(hb, FanCX - FanR, FanCY - FanR, FanR * 2, FanR * 2);
        using (var p = new Pen(Color.FromArgb(45, 52, 63), 6f)) g.DrawEllipse(p, FanCX - FanR, FanCY - FanR, FanR * 2, FanR * 2);
        using (var p = new Pen(heat, 2f)) g.DrawEllipse(p, FanCX - FanR + 5, FanCY - FanR + 5, (FanR - 5) * 2, (FanR - 5) * 2);
        float ang = (float)angle;
        var st = g.Save();
        g.TranslateTransform(FanCX, FanCY);
        using (var gh = new SolidBrush(Color.FromArgb((int)(Math.Min(1, spinDps / 400) * 70), heat))) {
            g.RotateTransform(ang - (float)(spinDps * 0.03));
            for (int i = 0; i < 7; i++) { g.FillPath(gh, blade); g.RotateTransform(360f / 7); }
        }
        g.Restore(st);
        st = g.Save();
        g.TranslateTransform(FanCX, FanCY); g.RotateTransform(ang);
        using (var bb = new SolidBrush(Color.FromArgb(215, heat))) using (var bp = new Pen(Lerp(heat, Color.Black, 0.45), 1.5f)) {
            for (int i = 0; i < 7; i++) { g.FillPath(bb, blade); g.DrawPath(bp, blade); g.RotateTransform(360f / 7); }
        }
        g.Restore(st);
        using (var hb = new SolidBrush(Color.FromArgb(24, 29, 37))) g.FillEllipse(hb, FanCX - 34, FanCY - 34, 68, 68);
        using (var p = new Pen(heat, 3f)) g.DrawEllipse(p, FanCX - 34, FanCY - 34, 68, 68);
        using (var wb = new SolidBrush(Color.White)) Txt(g, (int)Math.Round(loadD * 100) + "%", fHub, wb, FanCX, FanCY - 17, StringAlignment.Center);
        using (var gb = new SolidBrush(Color.FromArgb(140, 150, 165))) Txt(g, "LOAD", fTiny, gb, FanCX, FanCY + 12, StringAlignment.Center);

        string mood = heatD < 0.2 ? "Chill. Fans are napping." : heatD < 0.45 ? "Warming up..." : heatD < 0.7 ? "Spinning up!" : heatD < 0.88 ? "Hot hot hot" : "JET ENGINE MODE";
        using (var mb = new SolidBrush(heat)) Txt(g, mood, fBig, mb, FanCX, 305, StringAlignment.Center);

        string[] lab = { "CPU (all cores)", "GPU LOAD", "GPU TEMP", "GPU POWER" };
        double gv = double.IsNaN(gpuD) ? 0 : gpuD;
        string[] val = { (int)Math.Round(cpuD) + "%", double.IsNaN(gpuD) ? "--" : (int)Math.Round(gpuD) + "%", double.IsNaN(tempD) ? "--" : (int)Math.Round(tempD) + "\u00B0C", double.IsNaN(powD) ? "--" : (int)Math.Round(powD) + " W" };
        double lim = (snap != null && !double.IsNaN(snap.GpuLimit) && snap.GpuLimit > 0) ? snap.GpuLimit : 450;
        Color[] cols = { Heat(cpuD / 80), Heat(gv / 80), Heat(heatD), Heat((double.IsNaN(powD) ? 0 : powD) / lim * 1.2) };
        for (int i = 0; i < 4; i++) {
            float x = 18 + i * 133, y = 332;
            using (var tb = new SolidBrush(Color.FromArgb(22, 27, 34))) g.FillRectangle(tb, x, y, 125, 50);
            using (var ab = new SolidBrush(cols[i])) { g.FillRectangle(ab, x, y, 4, 50); Txt(g, val[i], fTileV, ab, x + 12, y + 14, StringAlignment.Near); }
            using (var gb = new SolidBrush(Color.FromArgb(125, 135, 150))) Txt(g, lab[i], fTiny, gb, x + 12, y + 3, StringAlignment.Near);
        }
        using (var gb = new SolidBrush(Color.FromArgb(125, 135, 150))) {
            string l1 = "";
            if (snap != null) {
                l1 = "GPU fan " + (double.IsNaN(snap.GpuFan) ? "n/a" : (int)snap.GpuFan + "%" + (snap.GpuFan < 1 ? " (fan-stop)" : ""));
                if (!double.IsNaN(snap.MemUsed)) l1 += "   VRAM " + (snap.MemUsed / 1024).ToString("0.0") + "/" + (snap.MemTotal / 1024).ToString("0") + " GB";
                if (!double.IsNaN(snap.GpuClock)) l1 += "   GPU clock " + (int)snap.GpuClock + " MHz";
                if (!double.IsNaN(snap.AcpiTemp)) l1 += "   board zone " + (int)snap.AcpiTemp + "\u00B0C";
            }
            Txt(g, l1, fTiny, gb, 18, 386, StringAlignment.Near);
        }
        if (snap != null && snap.Banner != null) {
            Color bc = snap.BannerLevel == 2 ? RedF : Amber;
            using (var bb = new SolidBrush(Color.FromArgb(40, bc))) g.FillRectangle(bb, 10, 400, W - 20, 20);
            using (var bb = new SolidBrush(bc)) { Txt(g, snap.BannerLevel == 2 ? "!" : "?", fMid, bb, 20, 401, StringAlignment.Near); TxtClip(g, snap.FlagCount + " flagged  -  " + snap.Banner, fTinyB, bb, new RectangleF(34, 400, W - 50, 20)); }
        } else using (var gb = new SolidBrush(Color.FromArgb(90, 190, 140))) Txt(g, "\u2713 No suspicious activity" + (snap != null && snap.IdleSec >= 180 ? "   (you've been away " + (int)(snap.IdleSec / 60) + " min)" : ""), fTiny, gb, 18, 404, StringAlignment.Near);

        using (var wb = new SolidBrush(Color.FromArgb(235, 240, 248))) using (var gb = new SolidBrush(Color.FromArgb(125, 135, 150))) {
            Txt(g, "BLAME BOARD", fMid, wb, 18, 428, StringAlignment.Near);
            Txt(g, "CPU = % of all " + (snap != null ? snap.Cores : 0) + " cores   GPU = busiest engine %", fTiny, gb, W - 18, 431, StringAlignment.Far);
        }
        if (board.Count == 0) using (var gb = new SolidBrush(Color.FromArgb(125, 135, 150))) Txt(g, "All quiet. Nobody is heating anything up.", fName, gb, W / 2f, 600, StringAlignment.Center);
        var cpuCol = Color.FromArgb(255, 150, 40); var gpuCol = Color.FromArgb(70, 220, 200);
        for (int i = 0; i < board.Count; i++) {
            var r = board[i]; float y = 452 + i * 42;
            using (var rb = new SolidBrush(i % 2 == 0 ? Color.FromArgb(18, 22, 29) : Color.FromArgb(14, 17, 23))) g.FillRectangle(rb, 10, y - 3, W - 20, 40);
            Color fc = r.Flag == 2 ? RedF : Amber;
            if (r.Flag > 0) using (var rb = new SolidBrush(Color.FromArgb(i == hoverRow ? 70 : 28, fc))) g.FillRectangle(rb, 10, y - 3, W - 20, 40);
            using (var nb = new SolidBrush(r.Flag > 0 ? fc : i == 0 ? Color.FromArgb(255, 90, 70) : Color.FromArgb(215, 222, 232)))
            using (var rk = new SolidBrush(Color.FromArgb(90, 100, 115))) {
                Txt(g, (i + 1).ToString(), fMid, rk, 14, y + 8, StringAlignment.Near);
                if (r.Flag > 0) {
                    using (var bb = new SolidBrush(fc)) g.FillEllipse(bb, 32, y + 8, 17, 17);
                    using (var bt = new SolidBrush(Color.FromArgb(20, 20, 20))) Txt(g, r.Flag == 2 ? "!" : "?", fMid, bt, 40.5f, y + 7, StringAlignment.Center);
                }
                string nm = r.Name + (r.Count > 1 ? "  x" + r.Count : "");
                TxtClip(g, nm, i == 0 || r.Flag > 0 ? fNameB : fName, nb, new RectangleF(r.Flag > 0 ? 53 : 34, y + 3, r.Flag > 0 ? 113 : 132, 30));
            }
            DrawBar(g, 170, y + 5, 300, 10, r.DCpu / scaleC, fireBr, cpuCol, i);
            DrawBar(g, 170, y + 20, 300, 10, r.DGpu / scaleG, elecBr, gpuCol, i + 3);
            using (var cb = new SolidBrush(cpuCol)) Txt(g, "CPU " + r.DCpu.ToString("0.0") + "%", fTiny, cb, W - 14, y + 4, StringAlignment.Far);
            using (var gb = new SolidBrush(gpuCol)) Txt(g, "GPU " + r.DGpu.ToString("0") + "%", fTiny, gb, W - 14, y + 19, StringAlignment.Far);
        }
    }

    void DrawBar(Graphics g, float x, float y, float w, float h, double frac, LinearGradientBrush br, Color tip, int seed) {
        frac = Math.Max(0, Math.Min(1, frac));
        using (var tb = new SolidBrush(Color.FromArgb(28, 34, 43))) g.FillRectangle(tb, x, y, w, h);
        float fw = (float)(frac * w);
        if (fw < 1.5f) return;
        var st = g.Save(); g.TranslateTransform(0, y);
        g.FillRectangle(br, x, 0, fw, h);
        g.Restore(st);
        if (fw > 8) {
            float fx = x + fw;
            float f1 = (float)(0.5 + 0.5 * Math.Sin(flame * 13 + seed * 1.7)), f2 = (float)(0.5 + 0.5 * Math.Sin(flame * 9 + seed * 2.9 + 1));
            using (var fb = new SolidBrush(Color.FromArgb(150, tip)))
                g.FillPolygon(fb, new PointF[] { new PointF(fx - 7, y + h), new PointF(fx - 2 + f1 * 3, y - 2 - f1 * 7), new PointF(fx + 3, y + h) });
            using (var fb = new SolidBrush(Color.FromArgb(110, Color.White)))
                g.FillPolygon(fb, new PointF[] { new PointF(fx - 5, y + h), new PointF(fx - 1 + f2 * 2, y + 1 - f2 * 4), new PointF(fx + 1, y + h) });
        }
    }


    void Series(Graphics g, double[] v, Color c, float cx, float cy, float ch, bool fill) {
        var run = new List<PointF>();
        using (var pen = new Pen(c, 1.6f)) using (var fb = new SolidBrush(Color.FromArgb(38, c))) using (var db = new SolidBrush(c)) {
            pen.LineJoin = LineJoin.Round;
            for (int i = 0; i <= CW; i++) {
                bool ok = i < CW && !double.IsNaN(v[i]);
                if (ok) { double y = Math.Max(0, Math.Min(100, v[i])); run.Add(new PointF(cx + i + 0.5f, cy + ch - (float)(y / 100.0 * ch))); }
                else if (run.Count > 0) {
                    if (run.Count >= 2) {
                        if (fill) { var poly = new List<PointF>(run); poly.Add(new PointF(run[run.Count - 1].X, cy + ch)); poly.Add(new PointF(run[0].X, cy + ch)); g.FillPolygon(fb, poly.ToArray()); }
                        g.DrawLines(pen, run.ToArray());
                    } else g.FillEllipse(db, run[0].X - 1.5f, run[0].Y - 1.5f, 3, 3);
                    run.Clear();
                }
            }
        }
    }

    void DrawPanel(Graphics g) {
        using (var bg = new SolidBrush(Color.FromArgb(17, 21, 28))) g.FillRectangle(bg, 0, 0, PW, H);
        using (var p = new Pen(Color.FromArgb(50, 58, 72))) g.DrawLine(p, PW - 1, 0, PW - 1, H);
        using (var wb = new SolidBrush(Color.FromArgb(235, 240, 248))) using (var gb = new SolidBrush(Color.FromArgb(125, 135, 150))) {
            Txt(g, "FAN HISTORY", fBig, wb, 16, 10, StringAlignment.Near);
            Txt(g, "last 60 min \u00B7 sampled every 2 s", fTiny, gb, PW - 16, 14, StringAlignment.Far);
            Color[] lc = { CLoad, CFan, CTemp }; string[] lnm = { "Combined load % (peak)", "GPU fan %", "GPU temp \u00B0C" }; float[] lx = { 16, 150, 236 };
            for (int i = 0; i < 3; i++) { using (var pn = new Pen(lc[i], 2.5f)) g.DrawLine(pn, lx[i], 45, lx[i] + 12, 45); Txt(g, lnm[i], fTiny, gb, lx[i] + 16, 38, StringAlignment.Near); }
            float cx = 40, cy = 64, ch = 250;
            using (var cb = new SolidBrush(Color.FromArgb(12, 15, 21))) g.FillRectangle(cb, cx, cy, CW, ch);
            using (var gp = new Pen(Color.FromArgb(34, 40, 52))) using (var tp = new Pen(Color.FromArgb(26, 31, 41))) {
                for (int v = 0; v <= 100; v += 25) { float y = cy + ch - v / 100f * ch; g.DrawLine(gp, cx, y, cx + CW, y); Txt(g, v.ToString(), fTiny, gb, cx - 5, y - 7, StringAlignment.Far); }
                for (int m = 0; m <= 60; m += 10) { float x = cx + m / 60f * CW; g.DrawLine(tp, x, cy, x, cy + ch); }
            }
            string[] tl = { "-60m", "-40m", "-20m", "now" };
            for (int i = 0; i < 4; i++) Txt(g, tl[i], fTiny, gb, cx + (i * 20f / 60f) * CW, cy + ch + 3, i == 0 ? StringAlignment.Near : i == 3 ? StringAlignment.Far : StringAlignment.Center);
            if (hist.N < 2) Txt(g, "collecting data...", fSmall, gb, cx + CW / 2f, cy + ch / 2, StringAlignment.Center);
            Series(g, cLoad, CLoad, cx, cy, ch, true);
            Series(g, cTemp, CTemp, cx, cy, ch, false);
            Series(g, cFan, CFan, cx, cy, ch, false);
            foreach (var sp in spikes) {
                float x = cx + sp.Col + 0.5f, y = cy + ch - (float)(sp.Val / 100 * ch);
                using (var db = new SolidBrush(Color.White)) g.FillEllipse(db, x - 2.5f, y - 2.5f, 5, 5);
                if (!string.IsNullOrEmpty(sp.Name)) {
                    string label = sp.Name + " " + (int)sp.Val + "%"; var sz = g.MeasureString(label, fTiny);
                    float lxp = Math.Max(cx + 2, Math.Min(cx + CW - sz.Width - 2, x - sz.Width / 2)); float lyp = y - 20 < cy + 2 ? y + 5 : y - 20;
                    using (var lb = new SolidBrush(Color.FromArgb(215, 12, 15, 21))) g.FillRectangle(lb, lxp - 2, lyp, sz.Width + 4, sz.Height);
                    using (var tb = new SolidBrush(Color.FromArgb(235, 240, 248))) Txt(g, label, fTiny, tb, lxp, lyp, StringAlignment.Near);
                }
            }
            using (var np = new Pen(Color.FromArgb(120, 255, 255, 255))) g.DrawLine(np, cx + CW, cy, cx + CW, cy + ch);
            Txt(g, "TOP CULPRIT PER MINUTE", fTinyB, gb, 16, 336, StringAlignment.Near);
            float sy = 352, sh = 16, sw1 = CW / 60f;
            using (var sb = new SolidBrush(Color.FromArgb(12, 15, 21))) g.FillRectangle(sb, cx, sy, CW, sh);
            for (int m = 0; m < 60; m++) if (minTop[m] != 0) using (var mb = new SolidBrush(NameColor(hist.Names[minTop[m]]))) g.FillRectangle(mb, cx + m * sw1, sy, sw1 - 0.6f, sh);
            Txt(g, "-60m", fTiny, gb, cx, sy + sh + 1, StringAlignment.Near); Txt(g, "now", fTiny, gb, cx + CW, sy + sh + 1, StringAlignment.Far);
            float ly = 392;
            if (topNames.Count == 0) Txt(g, "no process stood out yet", fTiny, gb, 16, ly, StringAlignment.Near);
            for (int i = 0; i < topNames.Count; i++) {
                using (var sb = new SolidBrush(NameColor(topNames[i].Key))) g.FillRectangle(sb, 16, ly + i * 15 + 2, 9, 9);
                Txt(g, topNames[i].Key + "  -  " + topNames[i].Value + " min", fTiny, wb, 30, ly + i * 15, StringAlignment.Near);
            }
            float sty = 474;
            Txt(g, "Peak load", fTiny, gb, 16, sty, StringAlignment.Near); Txt(g, statPeakLoad, fTiny, wb, 80, sty, StringAlignment.Near);
            Txt(g, "Peak temp", fTiny, gb, 16, sty + 14, StringAlignment.Near); Txt(g, statPeakTemp, fTiny, wb, 80, sty + 14, StringAlignment.Near);
            Txt(g, "Average", fTiny, gb, 16, sty + 28, StringAlignment.Near); Txt(g, statAvg, fTiny, wb, 80, sty + 28, StringAlignment.Near);
            Txt(g, "SUSPICIOUS LOG", fMid, wb, 16, 520, StringAlignment.Near);
            Txt(g, "? odd   ! suspicious", fTiny, gb, PW - 16, 524, StringAlignment.Far);
            if (log.Count == 0) using (var okb = new SolidBrush(Color.FromArgb(90, 190, 140))) Txt(g, "\u2713 Nothing suspicious so far. Watching...", fSmall, okb, 16, 550, StringAlignment.Near);
            for (int i = 0; i < log.Count && i < 8; i++) {
                var e = log[i]; float y = 548 + i * 27; Color fc = e.Level == 2 ? RedF : Amber;
                if (i == hoverLog) {
                    using (var hb = new SolidBrush(Color.FromArgb(34, 255, 255, 255))) g.FillRectangle(hb, 10, y - 2, PW - 22, 27);
                    using (var hb = new SolidBrush(Color.FromArgb(235, 240, 248))) Txt(g, "details \u203A", fTinyB, hb, PW - 16, y, StringAlignment.Far);
                }
                using (var fb = new SolidBrush(fc)) {
                    g.FillEllipse(fb, 16, y + 1, 13, 13);
                    using (var bt = new SolidBrush(Color.FromArgb(20, 20, 20))) Txt(g, e.Level == 2 ? "!" : "?", fTinyB, bt, 22.5f, y, StringAlignment.Center);
                    string ts = e.Time.Date == DateTime.Today ? e.Time.ToString("HH:mm") : e.Time.ToString("MMM d HH:mm");
                    TxtClip(g, ts + "  " + e.Name, fTinyB, fb, new RectangleF(34, y, PW - 50, 14));
                }
                TxtClip(g, e.Reason, fTiny, gb, new RectangleF(34, y + 12, PW - 50, 13));
            }
            Txt(g, "CPU temperature and fan RPM are unavailable", fTiny, gb, 16, 778, StringAlignment.Near);
        }
    }
}

static class Program {
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [STAThread] static void Main(string[] args) {
        bool created;
        if (args.Length > 1 && args[0] == "--shot") {
            MainForm.ShotPath = args[1];
            for (int i = 2; i < args.Length; i++) { if (args[i] == "--panel") MainForm.ShotPanel = true; if (args[i] == "--demo") MainForm.ShotDemo = true; if (args[i] == "--card") MainForm.ShotCard = "demo"; if (args[i] == "--cardname" && i + 1 < args.Length) MainForm.ShotCard = args[++i]; }
        }
        using (var m = new Mutex(true, MainForm.ShotPath != null ? "FanWatchShot" : "FanWatchSingleton", out created)) {
            if (!created) return;
            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }
}
