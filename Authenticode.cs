using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

// Verify the on-disk image using Windows Authenticode policy. Keep network
// retrieval off during monitoring. Missing revocation data is inconclusive.
static class Authenticode {
    internal sealed class Result {
        public string Label, Publisher;
        public bool Verified { get { return Label.StartsWith("Verified - ", StringComparison.Ordinal); } }
        public bool Failed { get { return Label.StartsWith("Invalid") || Label.StartsWith("Untrusted"); } }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct TrustData {
        public int Size;
        public IntPtr Policy, Client;
        public int UI, Revoke, Choice;
        public IntPtr Subject;
        public int Action;
        public IntPtr State, Url;
        public int Flags, Context;
        public IntPtr Settings;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Image {
        public int Size;
        public string Path;
        public IntPtr Handle, Type;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Catalog {
        public int Size, Version;
        public string Path, Tag, Member;
        public IntPtr Handle, Hash;
        public int Length;
        public IntPtr Context, Admin;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CatalogPath {
        public int Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct CertHeader { public int Size; public IntPtr Certificate; }

    const string Dll = "wintrust.dll";
    const uint NoSignature = 0x800B0100;
    [DllImport(Dll, ExactSpelling = true)] static extern uint WinVerifyTrust(IntPtr window, ref Guid policy, ref TrustData data);
    [DllImport(Dll)] static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport(Dll)] static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, int index, bool counter, int counterIndex);
    [DllImport(Dll)] static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, int index);
    [DllImport(Dll, ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string hash, IntPtr policy, int flags);
    [DllImport(Dll)] static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, IntPtr file, ref int size, [Out] byte[] hash, int flags);
    [DllImport(Dll)] static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, int size, int flags, IntPtr previous);
    [DllImport(Dll)] static extern bool CryptCATCatalogInfoFromContext(IntPtr context, ref CatalogPath info, int flags);
    [DllImport(Dll)] static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr context, int flags);
    [DllImport(Dll)] static extern bool CryptCATAdminReleaseContext(IntPtr admin, int flags);

    static string Publisher(IntPtr state) {
        IntPtr p = WTHelperProvDataFromStateData(state);
        if (p == IntPtr.Zero) return null;
        p = WTHelperGetProvSignerFromChain(p, 0, false, 0);
        if (p == IntPtr.Zero) return null;
        p = WTHelperGetProvCertFromChain(p, 0);
        if (p == IntPtr.Zero) return null;
        var header = (CertHeader)Marshal.PtrToStructure(p, typeof(CertHeader));
        if (header.Certificate == IntPtr.Zero) return null;
        using (var cert = new X509Certificate2(header.Certificate))
            return cert.GetNameInfo(X509NameType.SimpleName, false);
    }

    static uint Verify(object subject, out string signer) {
        signer = null;
        var policy = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        const int NoUI = 2, VerifyState = 1, CloseState = 2;
        const int CacheOnly = 0x1000, RevokeExceptRoot = 0x80, DisableWeakHashes = 0x2000;
        var data = new TrustData {
            Size = Marshal.SizeOf(typeof(TrustData)), UI = NoUI, Choice = subject is Image ? 1 : 2,
            Action = VerifyState, Flags = CacheOnly | RevokeExceptRoot | DisableWeakHashes
        };
        IntPtr mem = Marshal.AllocHGlobal(Marshal.SizeOf(subject));
        try {
            Marshal.StructureToPtr(subject, mem, false);
            data.Subject = mem;
            uint status = WinVerifyTrust(new IntPtr(-1), ref policy, ref data);
            if (status == 0 && data.State != IntPtr.Zero) signer = Publisher(data.State);
            return status;
        } finally {
            if (data.State != IntPtr.Zero) {
                data.Action = CloseState;
                WinVerifyTrust(new IntPtr(-1), ref policy, ref data);
            }
            if (data.Subject != IntPtr.Zero) Marshal.DestroyStructure(mem, subject.GetType());
            Marshal.FreeHGlobal(mem);
        }
    }

    static uint CheckCatalog(string path, IntPtr file, string algorithm, out string signer) {
        signer = null;
        IntPtr admin;
        if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) throw new IOException();
        try {
            byte[] hash = new byte[64];
            int length = hash.Length;
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref length, hash, 0)) throw new IOException();
            IntPtr match = CryptCATAdminEnumCatalogFromHash(admin, hash, length, 0, IntPtr.Zero);
            if (match == IntPtr.Zero) return NoSignature;
            try {
                var info = new CatalogPath { Size = Marshal.SizeOf(typeof(CatalogPath)) };
                if (!CryptCATCatalogInfoFromContext(match, ref info, 0)) throw new IOException();
                return Verify(new Catalog {
                    Size = Marshal.SizeOf(typeof(Catalog)), Path = info.Path, Member = path, Handle = file,
                    Tag = BitConverter.ToString(hash, 0, length).Replace("-", ""), Admin = admin
                }, out signer);
            } finally { CryptCATAdminReleaseCatalogContext(admin, match, 0); }
        } finally { CryptCATAdminReleaseContext(admin, 0); }
    }

    internal static Result Check(string path) {
        try {
            using (var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read)) {
                IntPtr file = stream.SafeFileHandle.DangerousGetHandle();
                string signer;
                uint code = Verify(new Image { Size = Marshal.SizeOf(typeof(Image)), Path = path, Handle = file }, out signer);
                bool catalog = code == NoSignature;
                if (catalog) code = CheckCatalog(path, file, "SHA256", out signer);
                if (code == NoSignature) code = CheckCatalog(path, file, "SHA1", out signer);
                return Describe(code, catalog, signer);
            }
        } catch (Exception) { return new Result { Label = "Unknown - could not verify file" }; }
    }

    internal static Result Describe(uint status, bool catalog, string signer) {
        switch (status) {
            case 0: return new Result { Label = catalog ? "Verified - Windows catalog" : "Verified - embedded signature", Publisher = signer };
            case NoSignature: return new Result { Label = "Unsigned - no matching signature found" };
            case 0x80096010: return new Result { Label = "Invalid - file digest mismatch" };
            case 0x800B010C: return new Result { Label = "Invalid - certificate revoked" };
            case 0x800B0101: return new Result { Label = "Invalid - certificate outside validity period" };
            case 0x800B0109: case 0x800B0111: case 0x800B0004:
                return new Result { Label = "Untrusted - Windows rejected the signature" };
            case 0x80092012: case 0x80092013: case 0x800B010E:
                return new Result { Label = "Unknown - revocation status unavailable" };
            default: return new Result { Label = "Unknown - Windows status 0x" + status.ToString("X8") };
        }
    }
}
