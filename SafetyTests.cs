using System;
using System.Diagnostics;
using System.Threading;

static class SafetyTests {
    static void Check(bool pass, string name) {
        if (!pass) throw new Exception(name);
        Console.WriteLine("PASS " + name);
    }
    static bool Blocked(FlagEvent e) {
        using (var targets = new Details.EndTargets(e, true)) return !targets.Allowed;
    }
    static void Main(string[] args) {
        if (args.Length > 0) { Thread.Sleep(12000); return; }
        using (var self = Process.GetCurrentProcess()) {
            var e = new FlagEvent { Running = true, Name = self.ProcessName, Path = self.MainModule.FileName,
                Cmd = "tool --password PRIVATE_SAMPLE_VALUE", Time = DateTime.Now };
            e.Pids.Add(self.Id);
            Check(!Details.Describe(e).Contains("PRIVATE_SAMPLE_VALUE") && Details.Describe(e).Contains(e.Name), "report omits arguments");
            Check(!LogIO.ToLine(e).Contains("PRIVATE_SAMPLE_VALUE"), "log omits arguments");
            Check(Blocked(e), "self");
            e.Pids[0] = 4;
            Check(Blocked(e), "system PID");
            using (var child = Process.Start(new ProcessStartInfo(e.Path, "child") { UseShellExecute=false, CreateNoWindow=true })) {
                e.Pids[0] = child.Id;
                e.Demo = true;
                Check(Blocked(e), "demo");
                e.Demo = false;
                string path = e.Path;
                e.Path = null;
                Check(Blocked(e), "unknown path");
                e.Path = Environment.SystemDirectory + "\\" + e.Name + ".exe";
                Check(Blocked(e), "Windows directory");
                e.Path = @"C:\Other\" + e.Name + ".exe";
                Check(Blocked(e), "mismatch");
                e.Path = path;
                e.Pids.Add(self.Id);
                Check(Blocked(e), "mixed group");
                e.Pids.Remove(self.Id);
                using (var preview = new Details.EndTargets(e, false))
                    Check(preview.Allowed && preview.EndConfirmed() == 0 && !child.HasExited, "preview cannot terminate");
                using (var targets = new Details.EndTargets(e, true)) {
                    Check(targets.Allowed, "test child eligible");
                    e.Pids[0] = self.Id;
                    Check(targets.EndConfirmed() == 1 && child.WaitForExit(3000), "only confirmed test child ended");
                    Check(targets.EndConfirmed() == 0, "confirmation single use");
                }
                e.Pids[0] = child.Id;
                Check(Blocked(e), "exited child");
            }
        }
    }
}
