// GST DSC Check.exe - runs the PowerShell window INSIDE this process (Windows' built-in
// PowerShell 5.1 engine), so it shows as its own app with its own icon. dsc-native.cs is compiled in.
// The scripts are packed inside the .exe; on start they are copied to a private folder in %TEMP%
// and deleted again when the window closes. Runs as the normal user (no admin needed): the token,
// the certificates and the browser all belong to the signed-in user.
// Build: build\build.ps1
using System;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("GST DSC Check")]
[assembly: AssemblyDescription("Checks the USB DSC token, GSTSigner (emSigner), Java and browser for GST return signing")]
[assembly: AssemblyCompany("")]
[assembly: AssemblyProduct("GST DSC Check")]
[assembly: AssemblyCopyright("MIT License")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

static class Launcher
{
    static readonly string[] Files = { "dsc-check.ps1", "browser-test.html", "README.md", "app.ico" };

    [STAThread]
    static int Main(string[] args)
    {
        string dir = Path.Combine(Path.GetTempPath(), "GstDscCheck-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            Assembly asm = Assembly.GetExecutingAssembly();
            foreach (string name in Files)
            {
                using (Stream s = asm.GetManifestResourceStream(name))
                using (FileStream f = File.Create(Path.Combine(dir, name)))
                {
                    s.CopyTo(f);
                }
            }

            InitialSessionState iss = InitialSessionState.CreateDefault();
            iss.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.Bypass;
            using (Runspace rs = RunspaceFactory.CreateRunspace(iss))
            {
                rs.ApartmentState = ApartmentState.STA;
                rs.ThreadOptions = PSThreadOptions.UseCurrentThread;
                rs.Open();
                using (PowerShell ps = PowerShell.Create())
                {
                    ps.Runspace = rs;
                    ps.AddCommand(Path.Combine(dir, "dsc-check.ps1"));
                    for (int i = 0; i < args.Length; i++)
                    {
                        if (!args[i].StartsWith("-")) continue;
                        string name = args[i].Substring(1);
                        if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) { ps.AddParameter(name, args[i + 1]); i++; }
                        else ps.AddParameter(name, true);
                    }
                    ps.Invoke();
                    if (ps.HadErrors && ps.Streams.Error.Count > 0)
                    {
                        StringBuilder sb = new StringBuilder();
                        foreach (ErrorRecord e in ps.Streams.Error) sb.AppendLine(e.ToString() + "  " + e.InvocationInfo.PositionMessage);
                        File.WriteAllText(Path.Combine(Path.GetTempPath(), "GST-DSC-Check-errors.txt"), sb.ToString());
                    }
                }
            }
            return 0;
        }
        catch (Exception e)
        {
            MessageBox.Show(e.Message, "GST DSC Check", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
