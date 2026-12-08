# GST DSC Check

**Diagnostic tool for DSC signing problems on the GST portal (gst.gov.in).**

When you register a DSC or sign a GST return with a USB token, the GST website often shows only
*"Failed to establish connection to the server. Kindly restart the Emsigner"* or simply does not detect the DSC.
That one message has many possible causes: the token, its driver, the DSC certificate, Java, the emSigner / GSTSigner
utility, its port or certificate, the browser, a proxy or the PC clock.

**GST DSC Check** tests each of these on your PC, shows exactly which one is failing, and tells you (or helps you) fix it -
in one click, without any technical knowledge.

![GST DSC Check window](screenshot.png)

> Not affiliated with GSTN, the GST portal or eMudhra. "GSTSigner" / "emSigner" are named only to describe what is checked.

## Download

Get `GST DSC Check.exe` from the [Releases](../../releases) page and run it. No installation, no admin rights needed.
Run it as the Windows user who signs, with the USB token plugged in.

Windows may show *"Windows protected your PC"* because the exe is not code-signed: click **More info > Run anyway**,
or run the PowerShell source yourself (see below).

## What it checks

**USB token and DSC**
- Windows "Smart Card" service
- Token plugged in and seen by Windows (no PIN is asked)
- Driver problems on the token device
- Token software installed (ePass2003, PROXKey, mToken, WatchData, HYP2003, SafeNet, ...)
- DSC certificate visible to Windows: CA, expiry, which token holds the key, full chain to CCA India

**GST signer (GSTSigner / emSigner)**
- Installed, and which version (v3.3 for tokens bought on or after 21-Sep-2026, v2.8 for older tokens)
- Java 8 (GSTSigner only runs on Java 1.8) and how old it is
- Running and listening on one of the GST ports 1585 / 2095 / 2568 / 2868 / 4587, as administrator or not
- **Stuck signer**: Java is running and the log says "Server started", but nothing listens or answers
- Remote Desktop servers: the port is held by the signer in *another user's* session
- The signer's own certificate, as the browser sees it: trusted by Windows? expired? expiring soon?
  (The GSTSigner 3.3 certificate for 127.0.0.1 expires on 02-Jun-2027.)
- Answers a real WebSocket connection (TLS, upgrade, clean close - the same way a browser connects, so the check never leaves the signer hung)

**Browser and internet**
- Chrome / Edge / Firefox versions and browser policies that block access to programs on the PC
- Proxy settings, GST portal reachable, PC clock correct

**Browser test**: one button per installed browser. The tool serves a small test page on 127.0.0.1;
the browser connects to the signer (`wss://127.0.0.1:port`) and reports back, proving the browser itself can reach it.

## Fix buttons

Start the Smart Card / Certificate Propagation service, start or restart GSTSigner as administrator
(only the Java process running GSTSigner is closed), trust the signer's certificate for the current user
(Windows shows its own warning first), and links to the GST download page, java.com, proxy and date/time settings.
**Copy report** copies a text report to send to whoever helps you.

## Privacy

Everything runs on your PC. The tool sends nothing anywhere: the only internet access is a plain request
to www.gst.gov.in and services.gst.gov.in to see whether the portal is reachable and whether your clock is right.
It never asks for the token PIN and never reads the private key.

## Run from source

```powershell
powershell -STA -ExecutionPolicy Bypass -File dsc-check.ps1
powershell -ExecutionPolicy Bypass -File dsc-check.ps1 -Report report.txt   # no window, text report
powershell -STA -ExecutionPolicy Bypass -File dsc-check.ps1 -Demo           # hides user, PC and certificate names
```

Build the exe (uses the C# compiler that ships with Windows):

```powershell
powershell -ExecutionPolicy Bypass -File build\build.ps1
```

## Files

- `dsc-check.ps1` - window and all checks
- `dsc-native.cs` - read-only Windows calls: smart card readers, key provider name, process elevation/path, session user, WebSocket probe
- `browser-test.html` - page opened by the browser test
- `build\` - exe launcher (`Launcher.cs`), manifest, build script

## License

MIT - see [LICENSE](LICENSE).

## Credits

Built with [Claude](https://claude.ai) by Anthropic.
