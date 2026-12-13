using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

class DetailsForm : Form {
    const int BW = 560;
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int v, int sz);
    FlagEvent e; Func<string, float[][]> getSer; float sc = 1f, lw = BW;
    Panel scroller = new Panel(); Canvas body = new Canvas(); Panel bar = new Panel(); Label status = new Label();
    Button bOpen, bCopy, bSearch, bVt, bTrust, bEnd;
    System.Windows.Forms.Timer tm = new System.Windows.Forms.Timer();
    static DetailsForm cur;
    float Y; Graphics G; bool Dr; float contentH = 600;
    static readonly Color Bg = Color.FromArgb(14, 17, 23), Card = Color.FromArgb(22, 27, 34), Tx = Color.FromArgb(228, 233, 242), Mut = Color.FromArgb(125, 135, 150),
        Amb = Color.FromArgb(255, 185, 20), Red = Color.FromArgb(245, 70, 70), Grn = Color.FromArgb(90, 200, 140), Org = Color.FromArgb(255, 150, 40), Teal = Color.FromArgb(70, 220, 200);
    Font fH = new Font("Segoe UI Semibold", 20f, FontStyle.Bold, GraphicsUnit.Pixel), fSec = new Font("Segoe UI Semibold", 10.5f, FontStyle.Bold, GraphicsUnit.Pixel),
        fK = new Font("Segoe UI", 11.5f, GraphicsUnit.Pixel), fV = new Font("Segoe UI", 12.5f, GraphicsUnit.Pixel), fVB = new Font("Segoe UI Semibold", 12.5f, FontStyle.Bold, GraphicsUnit.Pixel),
        fM = new Font("Consolas", 12f, GraphicsUnit.Pixel), fS = new Font("Segoe UI", 11f, GraphicsUnit.Pixel);
    StringFormat sfL = new StringFormat(), sfC = new StringFormat(), sfE = new StringFormat(), sfR = new StringFormat();

    public static DetailsForm Create(FlagEvent ev, Form owner, Func<string, float[][]> gs) {
        if (cur != null && !cur.IsDisposed) cur.Close();
        var f = new DetailsForm(ev, gs); if (owner != null) f.Owner = owner; cur = f; return f;
    }
    public static void Open(FlagEvent ev, Form owner, Func<string, float[][]> gs) {
        var f = Create(ev, owner, gs); f.Show(); f.Activate();
        f.RefreshAsync();
    }

    DetailsForm(FlagEvent ev, Func<string, float[][]> gs) {
        e = ev; getSer = gs;
        using (var g = CreateGraphics()) sc = g.DpiX / 96f;
        sfC.Alignment = StringAlignment.Center; sfC.FormatFlags = StringFormatFlags.NoWrap;
        sfE.Trimming = StringTrimming.EllipsisCharacter; sfE.FormatFlags = StringFormatFlags.NoWrap;
        sfR.Alignment = StringAlignment.Far; sfR.FormatFlags = StringFormatFlags.NoWrap;
        AutoScaleMode = AutoScaleMode.None; Text = "FanWatch - " + e.Name; FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false; MinimizeBox = false; ShowInTaskbar = false; StartPosition = FormStartPosition.CenterParent; BackColor = Bg;
        scroller.Dock = DockStyle.Fill; scroller.AutoScroll = true; scroller.BackColor = Bg; Controls.Add(scroller);
        body.Location = new Point(0, 0); body.BackColor = Bg; body.Paint += OnPaintBody; scroller.Controls.Add(body);
        bar.Dock = DockStyle.Bottom; bar.Height = (int)(116 * sc); bar.BackColor = Color.FromArgb(17, 21, 28); Controls.Add(bar);
        bOpen = MkBtn("Open file location", delegate { DoOpen(); }); bCopy = MkBtn("Copy details", delegate { DoCopy(); }); bSearch = MkBtn("Search the web", delegate { DoSearch(); });
        bVt = MkBtn("Check on VirusTotal", delegate { DoVt(); }); bTrust = MkBtn("Trust this path", delegate { DoTrust(); }); bEnd = MkBtn("End process", delegate { DoEnd(); });
        bEnd.ForeColor = Color.FromArgb(255, 120, 110);
        status.ForeColor = Mut; status.Font = new Font("Segoe UI", 8.5f); status.AutoEllipsis = true; status.BackColor = Color.Transparent; bar.Controls.Add(status);
        PlaceBar();
        HandleCreated += delegate { try { int one = 1; DwmSetWindowAttribute(Handle, 20, ref one, 4); } catch { } };
        Relayout(true);
        UpdateButtons();
        tm.Interval = 2000; tm.Tick += delegate { if (Visible) { UpdateButtons(); body.Invalidate(); } };
        if (MainForm.ShotPath == null) tm.Start();
        FormClosed += delegate { tm.Stop(); if (cur == this) cur = null; };
    }

    Button MkBtn(string t, EventHandler h) {
        var b = new Button(); b.Text = t; b.FlatStyle = FlatStyle.Flat; b.UseVisualStyleBackColor = false; b.BackColor = Color.FromArgb(30, 36, 46); b.ForeColor = Tx;
        b.FlatAppearance.BorderColor = Color.FromArgb(60, 68, 82); b.FlatAppearance.MouseOverBackColor = Color.FromArgb(44, 52, 66); b.Font = new Font("Segoe UI", 9f); b.Cursor = Cursors.Hand;
        b.Click += h; bar.Controls.Add(b); return b;
    }
    void PlaceBar() {
        int w = (int)((BW - 36 - 16) / 3f * sc), h = (int)(32 * sc), x0 = (int)(18 * sc), gap = (int)(8 * sc);
        Button[] bs = { bOpen, bCopy, bSearch, bVt, bTrust, bEnd };
        for (int i = 0; i < 6; i++) { bs[i].SetBounds(x0 + (i % 3) * (w + gap), (int)(12 * sc) + (i / 3) * (h + gap), w, h); }
        status.SetBounds(x0, (int)(92 * sc), (int)((BW - 36) * sc), (int)(18 * sc));
    }
    void UpdateButtons() {
        bool dirOk = e.Path != null && Directory.Exists(Path.GetDirectoryName(e.Path));
        bool fileOk = e.Path != null && File.Exists(e.Path);
        bOpen.Enabled = e.Demo || dirOk; bVt.Enabled = e.Demo || fileOk;
        bTrust.Enabled = e.Path != null && !Sampler.IsTrusted(e.Path); bEnd.Enabled = e.Running;
        bTrust.Text = e.Path != null && Sampler.IsTrusted(e.Path) ? "Trusted" : "Trust this path";
    }
    void Say(string s) { status.Text = s; }

    public void RefreshAsync() {
        if (e.Demo) return;
        ThreadPool.QueueUserWorkItem(delegate {
            Details.Fill(e);
            try { BeginInvoke((Action)delegate { Relayout(true); UpdateButtons(); }); } catch { }
        });
    }
    public void ShotTo(string path) {
        using (var bmp = new Bitmap(Width, Height)) { DrawToBitmap(bmp, new Rectangle(0, 0, Width, Height)); bmp.Save(path, System.Drawing.Imaging.ImageFormat.Png); }
    }

    void Relayout(bool resize) {
        float maxClient = Screen.PrimaryScreen.WorkingArea.Height * 0.92f - 40;
        float barH = bar.Height;
        lw = BW;
        float h = Measure();
        if (h * sc + barH > maxClient) { lw = BW - SystemInformation.VerticalScrollBarWidth / sc; h = Measure(); }
        contentH = h;
        body.SetBounds(0, 0, (int)(lw * sc), (int)(h * sc));
        if (resize) {
            int ch = (int)Math.Min(h * sc + barH, maxClient);
            int cw = (int)(BW * sc);
            if (ClientSize.Width != cw || ClientSize.Height != ch) {
                int oldBottomFix = Top;
                ClientSize = new Size(cw, ch);
                if (Visible) { var wa = Screen.PrimaryScreen.WorkingArea; if (Top + Height > wa.Bottom) Top = Math.Max(wa.Top, wa.Bottom - Height); }
            }
        }
        body.Invalidate();
    }
    float Measure() {
        using (var g = Graphics.FromHwnd(IntPtr.Zero)) { G = g; Dr = false; DoLayout(); G = null; }
        return Y;
    }
    void OnPaintBody(object s, PaintEventArgs pe) {
        G = pe.Graphics; G.SmoothingMode = SmoothingMode.AntiAlias; G.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
        G.ScaleTransform(sc, sc); G.Clear(Bg); Dr = true; DoLayout(); G = null;
    }

    // ----- layout helpers -----
    void Str(string s, Font f, Color c, RectangleF r, StringFormat fmt) { using (var b = new SolidBrush(c)) G.DrawString(s, f, b, r, fmt); }
    float TextH(string s, Font f, float w) { return G.MeasureString(s, f, new SizeF(w, 5000), sfL).Height; }
    void Sec(string t) {
        Y += 8;
        if (Dr) {
            Str(t, fSec, Mut, new RectangleF(18, Y, 300, 14), sfE);
            using (var p = new Pen(Color.FromArgb(40, 48, 60))) G.DrawLine(p, 18, Y + 16, lw - 18, Y + 16);
        }
        Y += 22;
    }
    void KV(string k, string v, Font vf, Color vc) {
        bool none = string.IsNullOrEmpty(v); if (none) { v = "-"; vc = Mut; }
        float vw = lw - 118 - 18; float h = Math.Max(16, TextH(v, vf, vw) + 2);
        if (Dr) { Str(k, fK, Mut, new RectangleF(18, Y + 1, 96, 16), sfE); Str(v, vf, vc, new RectangleF(118, Y, vw, h + 2), sfL); }
        Y += h + 3;
    }
    static string Dt(DateTime d) { return d == DateTime.MinValue ? null : d.ToString("yyyy-MM-dd HH:mm:ss"); }

    void DoLayout() {
        Y = 14;
        Color lc = e.Level == 2 ? Red : Amb;
        bool trusted = e.Path != null && Sampler.IsTrusted(e.Path);
        if (Dr) {
            using (var b = new SolidBrush(lc)) G.FillEllipse(b, 18, Y, 38, 38);
            Str(e.Level == 2 ? "!" : "?", fH, Color.FromArgb(20, 20, 20), new RectangleF(18, Y + 6, 38, 30), sfC);
            Str(e.Name, fH, Tx, new RectangleF(66, Y - 2, lw - 66 - 130, 28), sfE);
            string chip = trusted ? "TRUSTED" : e.Level == 2 ? "SUSPICIOUS" : "ODD"; Color cc = trusted ? Grn : lc;
            var cr = new RectangleF(lw - 18 - 100, Y + 2, 100, 20);
            using (var b = new SolidBrush(Color.FromArgb(40, cc))) G.FillRectangle(b, cr);
            using (var p = new Pen(cc)) G.DrawRectangle(p, cr.X, cr.Y, cr.Width, cr.Height);
            Str(chip, fSec, cc, new RectangleF(cr.X, cr.Y + 4, cr.Width, 14), sfC);
            string ft = "Flagged " + (e.Time.Date == DateTime.Today ? "today " + e.Time.ToString("HH:mm:ss") : e.Time.ToString("MMM d, HH:mm:ss"));
            Str(ft, fS, Mut, new RectangleF(66, Y + 24, 220, 16), sfE);
            string st; Color sc2;
            if (e.Running) { st = "Running now" + (e.Pids.Count > 1 ? " - " + e.Pids.Count + " processes" : "") + (e.Start != DateTime.MinValue ? " - up " + Details.Uptime(e.Start) : ""); sc2 = Grn; }
            else { st = "Not running now"; sc2 = Mut; }
            Str(st, fS, sc2, new RectangleF(250, Y + 24, lw - 250 - 18, 16), sfR);
        }
        Y += 52;

        Sec("WHY IT WAS FLAGGED");
        foreach (var r in Details.WhyList(e)) {
            float h = Math.Max(16, TextH(r, fV, lw - 54) + 2);
            if (Dr) { using (var b = new SolidBrush(lc)) G.FillEllipse(b, 22, Y + 6, 6, 6); Str(r, fV, Tx, new RectangleF(36, Y, lw - 54, h + 2), sfL); }
            Y += h + 3;
        }
        if (!string.IsNullOrEmpty(e.Ctx)) {
            float h = TextH(e.Ctx, fS, lw - 54) + 2;
            if (Dr) Str("At that moment: " + e.Ctx, fS, Mut, new RectangleF(36, Y, lw - 54, h + 16), sfL);
            Y += TextH("At that moment: " + e.Ctx, fS, lw - 54) + 4;
        }

        Sec("CPU / GPU LOAD");
        DrawSpark();
        Y += 100;

        Sec("WHAT IS THIS LIKELY?");
        string lk = string.IsNullOrEmpty(e.Likely) ? "Gathering details..." : e.Likely;
        float lh = TextH(lk, fV, lw - 36) + 2;
        if (Dr) {
            using (var b = new SolidBrush(Card)) G.FillRectangle(b, 18, Y - 2, lw - 36, lh + 8);
            Str(lk, fV, Tx, new RectangleF(24, Y + 1, lw - 48, lh + 2), sfL);
        }
        Y += lh + 12;

        Sec("PROCESS");
        string pids = e.Pids.Count > 0 ? string.Join(", ", e.Pids.Take(8).Select(x => x.ToString()).ToArray()) + (e.Pids.Count > 8 ? "  (+" + (e.Pids.Count - 8) + " more)" : "") : null;
        KV("PID(s)", pids == null ? null : pids + (e.Running ? "" : "   (exited)"), fV, Tx);
        KV("Path", e.Path ?? (e.Running ? "unreadable (needs admin)" : "not recorded"), fM, e.Path == null ? Mut : Tx);
        KV("Command line", e.Cmd ?? "not readable", fM, e.Cmd == null ? Mut : Tx);
        KV("Parent", e.ParentName != null ? e.ParentName + " (PID " + e.ParentPid + ")" : null, fV, Tx);
        KV("Started", e.Start == DateTime.MinValue ? null : Dt(e.Start) + (e.Running ? "   (up " + Details.Uptime(e.Start) + ")" : ""), fV, Tx);

        Sec("FILE");
        Color sg = e.Sig == null ? Mut : e.Sig.StartsWith("Signed - certificate chain") ? Grn : e.Sig.StartsWith("Signed") ? Amb : e.Sig.StartsWith("Unsigned") ? Red : Tx;
        KV("Signature", e.Sig, fVB, sg);
        KV("Signer", e.Signer, fV, Tx);
        KV("Company", e.Company, fV, Tx);
        KV("Description", e.Desc, fV, Tx);
        KV("Version", e.Version, fV, Tx);
        KV("Size", e.Size >= 0 ? Details.Size(e.Size) : null, fV, Tx);
        KV("Created", Dt(e.Created), fV, Tx);
        KV("Modified", Dt(e.Modified), fV, Tx);
        float nh = TextH("Signature check reads the embedded Authenticode signature only (it does not re-hash the file).", fS, lw - 36);
        if (Dr) Str("Signature check reads the embedded Authenticode signature only (it does not re-hash the file).", fS, Mut, new RectangleF(18, Y + 2, lw - 36, nh + 4), sfL);
        Y += nh + 14;
    }

    void DrawSpark() {
        if (!Dr) return;
        var box = new RectangleF(18, Y, lw - 36, 72);
        using (var b = new SolidBrush(Color.FromArgb(12, 15, 21))) G.FillRectangle(b, box);
        using (var p = new Pen(Color.FromArgb(30, 36, 46))) { G.DrawRectangle(p, box.X, box.Y, box.Width, box.Height); G.DrawLine(p, box.X, box.Y + 36, box.Right, box.Y + 36); }
        float[] c = null, g = null; bool live = false; int fi = -1;
        var ser = getSer != null && e.Key != null && !e.Demo ? getSer(e.Key) : null;
        if (ser != null && ser[0].Length >= 3) { c = ser[0]; g = ser[1]; live = true; fi = e.FlagIdx; } else { c = e.SerC; g = e.SerG; }
        if (c == null || c.Length < 2) { Str("No load history stored for this entry", fS, Mut, new RectangleF(box.X, box.Y + 28, box.Width, 16), sfC); return; }
        int n = c.Length; float cmax = 1f, gmax = 100f; foreach (var v in c) if (v * 1.1f > cmax) cmax = v * 1.1f;
        float cpk = c.Max(), gpk = g != null ? g.Max() : 0;
        Action<float[], float, Color, bool> line = (arr, mx, col, fill) => {
            if (arr == null || arr.Length < 2) return;
            var pts = new PointF[arr.Length];
            for (int i = 0; i < arr.Length; i++) pts[i] = new PointF(box.X + 2 + i * (box.Width - 4) / (arr.Length - 1), box.Bottom - 2 - Math.Min(1f, arr[i] / mx) * (box.Height - 6));
            if (fill) { var poly = new List<PointF>(pts); poly.Add(new PointF(pts[pts.Length - 1].X, box.Bottom - 1)); poly.Add(new PointF(pts[0].X, box.Bottom - 1)); using (var b = new SolidBrush(Color.FromArgb(36, col))) G.FillPolygon(b, poly.ToArray()); }
            using (var p = new Pen(col, 1.6f)) G.DrawLines(p, pts);
        };
        line(c, cmax, Org, true); line(g, gmax, Teal, false);
        if (live && fi > 0 && fi < n) {
            float fx = box.X + 2 + fi * (box.Width - 4) / (n - 1);
            using (var p = new Pen(Red, 1f)) { p.DashStyle = DashStyle.Dash; G.DrawLine(p, fx, box.Y + 2, fx, box.Bottom - 2); }
            Str("flagged", fS, Red, new RectangleF(Math.Min(fx + 3, box.Right - 50), box.Y + 2, 50, 14), sfE);
        }
        Str("CPU peak " + cpk.ToString("0.0") + " cores", fS, Org, new RectangleF(box.X + 6, box.Y + 2, 150, 14), sfE);
        Str("GPU peak " + (int)gpk + "%", fS, Teal, new RectangleF(box.X + 6, box.Y + 15, 150, 14), sfE);
        string cap = live ? "since first seen (" + Details.Uptime(DateTime.Now.AddSeconds(-n * 2.0)) + ")" : "load in the minutes leading up to the flag (stored)";
        Str(cap, fS, Mut, new RectangleF(box.X, box.Bottom + 3, box.Width - 40, 14), sfE);
        if (live) Str("now", fS, Mut, new RectangleF(box.X, box.Bottom + 3, box.Width, 14), sfR);
    }

    // ----- actions -----
    void DoOpen() {
        try {
            if (e.Demo) { Say("Demo entry - file does not exist."); return; }
            if (e.Path != null && File.Exists(e.Path)) Process.Start("explorer.exe", "/select,\"" + e.Path + "\"");
            else if (e.Path != null && Directory.Exists(Path.GetDirectoryName(e.Path))) Process.Start("explorer.exe", "\"" + Path.GetDirectoryName(e.Path) + "\"");
            else Say("File location not available.");
        } catch (Exception ex) { Say(ex.Message); }
    }
    void DoCopy() { try { Clipboard.SetText(Details.Describe(e)); Say("Details copied to clipboard."); } catch (Exception ex) { Say("Copy failed: " + ex.Message); } }
    void DoSearch() {
        try {
            string nm = e.Path != null ? Path.GetFileName(e.Path) : e.Name;
            string q = "\"" + nm + "\" process";
            Process.Start(new ProcessStartInfo("https://www.google.com/search?q=" + Uri.EscapeDataString(q)) { UseShellExecute = true });
            Say("Opened web search.");
        } catch (Exception ex) { Say(ex.Message); }
    }
    void DoVt() {
        if (e.Demo) { Say("Demo entry - no file to hash."); return; }
        if (e.Path == null) return;
        bVt.Enabled = false; Say("Hashing file...");
        string path = e.Path;
        ThreadPool.QueueUserWorkItem(delegate {
            string h = null, err = null;
            try { h = Details.Sha256(path); } catch (Exception ex) { err = ex.Message; }
            try {
                BeginInvoke((Action)delegate {
                    bVt.Enabled = true;
                    if (h == null) { Say("Could not hash file: " + err); return; }
                    try { Process.Start(new ProcessStartInfo("https://www.virustotal.com/gui/search/" + h) { UseShellExecute = true }); Say("SHA256 " + h.Substring(0, 16) + "... - opened VirusTotal."); }
                    catch (Exception ex) { Say(ex.Message); }
                });
            } catch { }
        });
    }
    void DoTrust() {
        if (e.Path == null) return;
        if (MessageBox.Show(this, "Stop flagging this program?\n\n" + e.Path + "\n\nIt will be added to whitelist.txt next to FanWatch.exe (delete the line to undo).", "Trust this path", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        Sampler.AddTrust(e.Path); Say("Trusted. FanWatch will stop flagging this file."); UpdateButtons(); body.Invalidate();
    }
    void DoEnd() {
        if (e.Demo) { Say("Demo entry - nothing to end."); return; }
        if (e.Pids.Count == 0) return;
        bool win = e.Path != null && e.Path.ToLowerInvariant().StartsWith((Environment.GetEnvironmentVariable("SystemRoot") ?? "C:\\Windows").ToLowerInvariant());
        string msg = "End " + e.Pids.Count + " process" + (e.Pids.Count > 1 ? "es" : "") + " named " + e.Name + " (PID " + string.Join(", ", e.Pids.Select(x => x.ToString()).ToArray()) + ")?\n\nUnsaved work in it will be lost." +
            (win ? "\n\nWARNING: this lives in the Windows folder - ending it can destabilise Windows." : "");
        if (MessageBox.Show(this, msg, "End process", MessageBoxButtons.YesNo, win ? MessageBoxIcon.Warning : MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        int ok = 0, fail = 0;
        foreach (int pid in e.Pids.ToList()) {
            try { using (var p = Process.GetProcessById(pid)) { if (!string.Equals(p.ProcessName, e.Name, StringComparison.OrdinalIgnoreCase)) { fail++; continue; } p.Kill(); p.WaitForExit(2000); ok++; } }
            catch { fail++; }
        }
        Say("Ended " + ok + " process(es)" + (fail > 0 ? ", " + fail + " could not be ended (access denied or already gone)." : "."));
        RefreshAsync();
    }
}
