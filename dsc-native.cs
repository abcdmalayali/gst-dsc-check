// Native helpers for GST DSC Check (compiled into the exe, or Add-Type'd by dsc-check.ps1).
// Nothing here asks for a PIN or changes anything: it only reads.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace DscCheck
{
    public class TokenReader
    {
        public string Name;
        public bool CardPresent;
        public bool InUse;
    }

    public static class SmartCard
    {
        [DllImport("winscard.dll")] static extern int SCardEstablishContext(uint scope, IntPtr r1, IntPtr r2, out IntPtr ctx);
        [DllImport("winscard.dll")] static extern int SCardReleaseContext(IntPtr ctx);
        [DllImport("winscard.dll", CharSet = CharSet.Unicode)] static extern int SCardListReadersW(IntPtr ctx, string groups, char[] readers, ref int len);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct SCARD_READERSTATE
        {
            public string szReader;
            public IntPtr pvUserData;
            public uint dwCurrentState;
            public uint dwEventState;
            public uint cbAtr;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 36)] public byte[] rgbAtr;
        }
        [DllImport("winscard.dll", CharSet = CharSet.Unicode)] static extern int SCardGetStatusChangeW(IntPtr ctx, uint timeout, [In, Out] SCARD_READERSTATE[] states, int count);

        public static int LastError;   // 0 ok, 0x8010002E no readers, 0x8010001D service not running

        public static List<TokenReader> List()
        {
            List<TokenReader> list = new List<TokenReader>();
            IntPtr ctx;
            LastError = SCardEstablishContext(0, IntPtr.Zero, IntPtr.Zero, out ctx);
            if (LastError != 0) return list;
            try
            {
                int len = 0;
                LastError = SCardListReadersW(ctx, null, null, ref len);
                if (LastError != 0) return list;
                char[] buf = new char[len];
                LastError = SCardListReadersW(ctx, null, buf, ref len);
                if (LastError != 0) return list;
                string[] names = new string(buf, 0, len).Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
                if (names.Length == 0) return list;
                SCARD_READERSTATE[] st = new SCARD_READERSTATE[names.Length];
                for (int i = 0; i < names.Length; i++) { st[i].szReader = names[i]; st[i].rgbAtr = new byte[36]; }
                int r = SCardGetStatusChangeW(ctx, 0, st, st.Length);
                for (int i = 0; i < names.Length; i++)
                {
                    TokenReader t = new TokenReader();
                    t.Name = names[i];
                    if (r == 0) { t.CardPresent = (st[i].dwEventState & 0x20) != 0; t.InUse = (st[i].dwEventState & 0x100) != 0; }
                    list.Add(t);
                }
            }
            finally { SCardReleaseContext(ctx); }
            return list;
        }
    }

    public static class KeyInfo
    {
        [DllImport("crypt32.dll", SetLastError = true)] static extern bool CertGetCertificateContextProperty(IntPtr ctx, uint prop, IntPtr data, ref uint size);

        // Name of the CSP / key storage provider that holds the private key, e.g. "ePass2003 CSP". No PIN asked.
        public static string Provider(X509Certificate2 c)
        {
            uint size = 0;
            if (!CertGetCertificateContextProperty(c.Handle, 2, IntPtr.Zero, ref size) || size == 0) return null;
            IntPtr p = Marshal.AllocHGlobal((int)size);
            try
            {
                if (!CertGetCertificateContextProperty(c.Handle, 2, p, ref size)) return null;
                IntPtr prov = Marshal.ReadIntPtr(p, IntPtr.Size);   // CRYPT_KEY_PROV_INFO.pwszProvName
                return prov == IntPtr.Zero ? null : Marshal.PtrToStringUni(prov);
            }
            finally { Marshal.FreeHGlobal(p); }
        }
    }

    public static class Proc
    {
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr tok, int cls, out int info, int len, out int ret);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, System.Text.StringBuilder name, ref int size);

        // 1 = elevated (Run as administrator), 0 = not elevated, -1 = cannot tell
        public static int Elevated(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return -1;
            try
            {
                IntPtr tok;
                if (!OpenProcessToken(h, 0x0008, out tok)) return -1;
                try { int v, r; return GetTokenInformation(tok, 20, out v, 4, out r) ? (v != 0 ? 1 : 0) : -1; }
                finally { CloseHandle(tok); }
            }
            finally { CloseHandle(h); }
        }

        // Full exe path; works for elevated processes too (limited-query right)
        public static string ImagePath(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                System.Text.StringBuilder sb = new System.Text.StringBuilder(1024); int n = sb.Capacity;
                return QueryFullProcessImageNameW(h, 0, sb, ref n) ? sb.ToString() : null;
            }
            finally { CloseHandle(h); }
        }
    }

    public static class Wts
    {
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)] static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int cls, out IntPtr buf, out int bytes);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
        public static string UserOfSession(int session)
        {
            IntPtr b; int n;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, session, 5, out b, out n)) return null;
            try { return Marshal.PtrToStringUni(b); } finally { WTSFreeMemory(b); }
        }
    }

    public class WsResult
    {
        public bool TlsOk;             // secure connection made
        public bool Upgraded;          // signer answered the WebSocket handshake (HTTP 101)
        public string Status;          // first line of the signer's HTTP answer
        public string PolicyErrors = "None";
        public string Protocol;
        public byte[] CertRaw;
        public string Error;
    }

    // Talks to the signer exactly like a browser does: TLS, WebSocket upgrade, then a proper close frame.
    // (A bare TLS connect-and-drop leaves GSTSigner's Java-WebSocket server with a hung connection.)
    public static class WsProbe
    {
        public static WsResult Run(int port, int timeoutMs)
        {
            WsResult r = new WsResult();
            System.Net.Sockets.TcpClient tcp = new System.Net.Sockets.TcpClient();
            try
            {
                IAsyncResult ia = tcp.BeginConnect("127.0.0.1", port, null, null);
                if (!ia.AsyncWaitHandle.WaitOne(timeoutMs)) { r.Error = "no answer on 127.0.0.1:" + port; return r; }
                tcp.EndConnect(ia);
                tcp.ReceiveTimeout = timeoutMs; tcp.SendTimeout = timeoutMs;
                using (System.Net.Security.SslStream ssl = new System.Net.Security.SslStream(tcp.GetStream(), false,
                    delegate (object s, X509Certificate c, X509Chain ch, System.Net.Security.SslPolicyErrors e)
                    {
                        if (c != null) r.CertRaw = c.GetRawCertData();
                        r.PolicyErrors = e.ToString();
                        return true;
                    }))
                {
                    ssl.ReadTimeout = timeoutMs; ssl.WriteTimeout = timeoutMs;
                    ssl.AuthenticateAsClient("127.0.0.1", null,
                        System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls11 | System.Security.Authentication.SslProtocols.Tls, false);
                    r.TlsOk = true; r.Protocol = ssl.SslProtocol.ToString();

                    string key = Convert.ToBase64String(Guid.NewGuid().ToByteArray());
                    string req = "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                                 "Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\nOrigin: http://127.0.0.1\r\n\r\n";
                    byte[] rb = System.Text.Encoding.ASCII.GetBytes(req);
                    ssl.Write(rb, 0, rb.Length); ssl.Flush();

                    System.Text.StringBuilder sb = new System.Text.StringBuilder();
                    byte[] one = new byte[1];
                    while (sb.Length < 8192)
                    {
                        int n = ssl.Read(one, 0, 1);
                        if (n <= 0) break;
                        sb.Append((char)one[0]);
                        if (sb.Length >= 4 && sb.ToString(sb.Length - 4, 4) == "\r\n\r\n") break;
                    }
                    string head = sb.ToString();
                    int eol = head.IndexOf("\r\n");
                    r.Status = eol > 0 ? head.Substring(0, eol) : head.Trim();
                    r.Upgraded = r.Status.Contains(" 101");

                    if (r.Upgraded)
                    {
                        // close frame: FIN+opcode 8, masked, 2-byte payload = 1000 (normal closure)
                        byte[] m = new byte[4]; new Random().NextBytes(m);
                        byte[] f = { 0x88, 0x82, m[0], m[1], m[2], m[3], (byte)(0x03 ^ m[0]), (byte)(0xE8 ^ m[1]) };
                        ssl.Write(f, 0, f.Length); ssl.Flush();
                        try
                        {   // wait for the signer's close frame (or the end of the stream), max 2 s
                            ssl.ReadTimeout = 2000; byte[] buf = new byte[256];
                            while (ssl.Read(buf, 0, buf.Length) > 0) { }
                        }
                        catch { }
                    }
                }
            }
            catch (Exception e)
            {
                Exception x = e; while (x.InnerException != null) x = x.InnerException;
                r.Error = x.Message;
            }
            finally { tcp.Close(); }
            return r;
        }
    }

    public static class WinTheme
    {
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int val, int size);
        public static void DarkTitle(IntPtr h, bool dark) { int v = dark ? 1 : 0; DwmSetWindowAttribute(h, 20, ref v, 4); }
    }
}
