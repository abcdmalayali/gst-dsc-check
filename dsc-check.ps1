<#
  GST DSC Check - checks everything on this PC that GST return signing with a USB DSC token needs:
  token + driver + certificate, GSTSigner (emSigner) installed / running / port / certificate trust,
  Java 8, proxy, clock, GST portal reachable, and a live test from Chrome / Edge / Firefox.
  It only reads. Every change (start a service, trust the signer certificate, start the signer)
  is a button the user clicks, and Windows asks before anything needs admin rights.

    dsc-check.ps1                      window
    dsc-check.ps1 -Report out.txt      no window: run the checks and write a text report
#>
# testing: -Snap file.png saves a picture of the window after the checks (or after the browser test with -AutoBrowser Chrome) and closes
# -Demo hides the user name, PC name and certificate holder's name (for screenshots)
param([string]$Report, [string]$Snap, [string]$AutoBrowser, [switch]$Demo)

$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
if (-not ('DscCheck.SmartCard' -as [type])) { Add-Type -Path (Join-Path $root 'dsc-native.cs') }

$AppName = 'GST DSC Check'
$AppVersion = '1.0'
$sync = [hashtable]::Synchronized(@{
  Results = [Collections.ArrayList]::Synchronized((New-Object Collections.ArrayList))
  Facts   = [hashtable]::Synchronized(@{})
  Done    = $false
  Demo    = [bool]$Demo
  BrowserResult = $null
})

# =====================================================================================
#  Checks (run in a background runspace so the window stays responsive)
# =====================================================================================
$CheckScript = {
  param($sync)
  $ErrorActionPreference = 'Continue'
  $Ports = 1585, 2095, 2568, 2868, 4587           # GST: the signer uses one of these
  $F = $sync.Facts
  function Add-Result($g, $n, $s, $d, $fix = $null, $arg = $null, $fixText = $null) {
    [void]$sync.Results.Add([pscustomobject]@{ Group = $g; Name = $n; Status = $s; Detail = $d; Fix = $fix; FixArg = $arg; FixText = $fixText })
  }
  function Uninstall-List {
    $keys = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName }
  }
  $apps = @(Uninstall-List)
  $G1 = 'USB token and DSC'; $G2 = 'GST signer (emSigner)'; $G3 = 'Browser and internet'

  # ---------------- this PC ----------------
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $mySession = (Get-Process -Id $PID).SessionId
  $F.MySession = $mySession

  # ---------------- Smart Card service ----------------
  $svc = Get-CimInstance Win32_Service -Filter "Name='SCardSvr'" -ErrorAction SilentlyContinue
  if (-not $svc) { Add-Result $G1 'Smart Card service' 'fail' 'The Windows "Smart Card" service is missing. USB tokens cannot work without it.' }
  elseif ($svc.StartMode -eq 'Disabled') { Add-Result $G1 'Smart Card service' 'fail' 'The Windows "Smart Card" service is disabled, so the token cannot be read.' 'scard' $null 'Turn it on' }
  elseif ($svc.State -eq 'Running') { Add-Result $G1 'Smart Card service' 'ok' 'Running.' }
  else { Add-Result $G1 'Smart Card service' 'info' 'Not running now. Windows starts it by itself when a token is plugged in.' 'scard' $null 'Start it' }

  # ---------------- token readers (PC/SC) ----------------
  $readers = @()
  try { $readers = @([DscCheck.SmartCard]::List()) } catch { }
  $scErr = [DscCheck.SmartCard]::LastError
  $withCard = @($readers | Where-Object CardPresent)
  $F.TokenPresent = $withCard.Count -gt 0
  if ($withCard.Count) {
    Add-Result $G1 'USB token' 'ok' ("Token found: " + (($withCard | ForEach-Object Name) -join '; ') + '.')
  } elseif ($readers.Count) {
    Add-Result $G1 'USB token' 'warn' ("A token reader is there but Windows sees no card in it: " + (($readers | ForEach-Object Name) -join '; ') + '. Pull the token out, plug it in again, and wait 10 seconds.')
  } else {
    $why = if ($scErr -eq -2146435043 -or $scErr -eq 0x8010001D) { ' (Smart Card service not running)' } else { '' }
    Add-Result $G1 'USB token' 'fail' ("No USB token found$why. Plug in the DSC token (try another USB port, not a hub). If it is plugged in, its driver is missing: install the token software from the CA's website (ePass2003, Proxkey, mToken, WatchData, HYP2003, etc.). In a Remote Desktop session the token must be shared in Remote Desktop's 'Local Resources > Smart cards'.")
  }

  # ---------------- device driver problems ----------------
  try {
    $dev = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.Class -in 'SmartCardReader', 'SmartCard', 'SmartCardFilter' })
    $bad = @($dev | Where-Object { $_.Status -ne 'OK' })
    if ($bad.Count) { Add-Result $G1 'Token driver' 'fail' ("Windows reports a driver problem: " + (($bad | ForEach-Object { "$($_.FriendlyName) ($($_.Status))" }) -join '; ') + '. Reinstall the token software from the CA website, then plug the token in again.') }
    elseif ($dev.Count) { Add-Result $G1 'Token driver' 'ok' ("Working: " + ((($dev | ForEach-Object FriendlyName) | Select-Object -Unique) -join '; ') + '.') }
  } catch { }

  # ---------------- token software ----------------
  $tokPat = 'epass|proxkey|watch ?data|mtoken|longmai|hyp ?2003|hyper ?pki|safenet|etoken|trust ?key|cryptoid|bit4id|gemalto|pki ?client|token ?manager|smart ?card|xtra ?trust|signx|capricorn|pantasign|vsign|idsign|emudhra.*(token|driver)'
  $tok = @($apps | Where-Object { $_.DisplayName -match $tokPat -and $_.DisplayName -notmatch 'GSTSigner|emSigner' } | Sort-Object DisplayName -Unique)
  if ($tok.Count) { Add-Result $G1 'Token software' 'ok' ("Installed: " + (($tok | ForEach-Object { ($_.DisplayName + ' ' + $_.DisplayVersion).Trim() }) -join '; ') + '.') }
  else { Add-Result $G1 'Token software' 'warn' "No token software (driver) found in the installed programs list. Most Indian DSC tokens need their own software from the CA's website. (Some tokens work with Windows' built-in driver, so this is only a warning.)" }

  # ---------------- DSC certificates in the Personal store ----------------
  $dsc = @()
  foreach ($c in @(Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue)) {
    if (-not $c.HasPrivateKey -or $c.Subject -eq $c.Issuer) { continue }
    $prov = $null; try { $prov = [DscCheck.KeyInfo]::Provider($c) } catch { }
    $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
    $ch.ChainPolicy.RevocationMode = 'NoCheck'
    $chainOk = $ch.Build($c)
    $top = $ch.ChainElements[$ch.ChainElements.Count - 1].Certificate
    $india = ($top.Subject -match 'CCA India') -or ($c.Issuer -match 'C=IN')
    $onToken = $prov -and $prov -notmatch '^Microsoft (Software|Enhanced|Strong|Base|RSA|DH|Enhanced RSA)'
    if (-not ($india -or $onToken)) { continue }
    $dsc += [pscustomobject]@{ Cert = $c; Name = $c.GetNameInfo('SimpleName', $false); CA = $c.GetNameInfo('SimpleName', $true); Prov = $prov; ChainOk = $chainOk; Top = $top.Subject; OnToken = $onToken }
  }
  if (-not $dsc.Count) {
    if ($F.TokenPresent) { Add-Result $G1 'DSC certificate' 'warn' "The token is plugged in, but Windows cannot see a DSC certificate from it. Open the token's own software once (it copies the certificate into Windows), or start the Certificate Propagation service. If the token is new, the certificate may not have been downloaded into it yet." 'certprop' $null 'Start Certificate Propagation' }
    else { Add-Result $G1 'DSC certificate' 'info' 'No DSC certificate is visible yet. Plug in the token and run the checks again.' }
  } else {
    foreach ($d in $dsc) {
      $days = [int][Math]::Floor(($d.Cert.NotAfter - (Get-Date)).TotalDays)
      $line = "$(if ($sync.Demo) { 'SAMPLE NAME' } else { $d.Name }), issued by $($d.CA), valid till $($d.Cert.NotAfter.ToString('dd-MMM-yyyy'))"
      if ($d.Prov) { $line += ", key on: $($d.Prov)" }
      if ($days -lt 0) { Add-Result $G1 'DSC certificate' 'fail' "$line. EXPIRED - renew the DSC with the CA." }
      elseif (-not $d.ChainOk) { Add-Result $G1 'DSC certificate' 'warn' "$line. Windows cannot build the full certificate chain (CA / CCA India certificates missing). Install the CA's root and sub-CA certificates from the CA website." }
      elseif ($days -le 30) { Add-Result $G1 'DSC certificate' 'warn' "$line. Expires in $days days." }
      else { Add-Result $G1 'DSC certificate' 'ok' "$line." }
    }
  }
  $cp = Get-CimInstance Win32_Service -Filter "Name='CertPropSvc'" -ErrorAction SilentlyContinue
  if ($cp -and $cp.StartMode -eq 'Disabled') { Add-Result $G1 'Certificate Propagation service' 'warn' "Disabled. Some tokens rely on it to show their certificate in Windows." 'certprop' $null 'Turn it on' }

  # ---------------- GSTSigner installed ----------------
  $sig = @($apps | Where-Object { $_.DisplayName -match 'GSTSigner|emSigner|GST Signer' } | Sort-Object DisplayVersion -Descending)
  $exe = $null
  if (-not $sig.Count) {
    Add-Result $G2 'Installed' 'fail' 'GSTSigner (emSigner) is not installed. Download it from the GST site (v3.3 for tokens bought on or after 21-Sep-2026, v2.8 for older tokens), install, then start it with "Run as administrator".' 'url' 'https://www.gst.gov.in/help/docsigner' 'Open GST download page'
  } else {
    $s0 = $sig[0]
    $loc = $s0.InstallLocation
    foreach ($cand in @((Join-Path "$loc" 'GSTSigner\GSTSigner.exe'), (Join-Path "$loc" 'GSTSigner.exe'), (Join-Path "$loc" 'emSigner.exe'))) { if ($loc -and (Test-Path $cand)) { $exe = $cand; break } }
    if (-not $exe -and $loc -and (Test-Path $loc)) { $exe = (Get-ChildItem $loc -Recurse -Depth 2 -Filter *.exe -ErrorAction SilentlyContinue | Where-Object Name -match 'sign' | Select-Object -First 1).FullName }
    if (-not $exe) { foreach ($l in @("$env:PUBLIC\Desktop\GSTSigner.lnk", "$env:USERPROFILE\Desktop\GSTSigner.lnk")) { if (Test-Path $l) { $exe = (New-Object -ComObject WScript.Shell).CreateShortcut($l).TargetPath; break } } }
    $F.SignerExe = $exe
    $v = "$($s0.DisplayVersion)"
    $more = if ($sig.Count -gt 1) { " (also installed: " + (($sig | Select-Object -Skip 1 | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" }) -join ', ') + " - keep only one)" } else { '' }
    $txt = "$($s0.DisplayName) $v" + $(if ($exe) { " in $(Split-Path $exe)" } else { '' }) + $more
    if ($v -match '^3\.') { Add-Result $G2 'Installed' $(if ($more) { 'warn' } else { 'ok' }) "$txt." }
    elseif ($v -match '^2\.8') { Add-Result $G2 'Installed' 'warn' "$txt. Fine for tokens bought before 21-Sep-2026. Tokens bought on or after that date need v3.3." 'url' 'https://www.gst.gov.in/help/docsigner' 'Open GST download page' }
    else { Add-Result $G2 'Installed' 'warn' "$txt. This is an old version - install the current one from the GST site." 'url' 'https://www.gst.gov.in/help/docsigner' 'Open GST download page' }
    if (-not $exe) { Add-Result $G2 'Program file' 'warn' "Installed, but GSTSigner.exe was not found in '$loc'. Reinstall it." }
  }

  # ---------------- Java 8 ----------------
  $javas = @()
  foreach ($base in 'HKLM:\SOFTWARE\JavaSoft', 'HKLM:\SOFTWARE\WOW6432Node\JavaSoft') {
    foreach ($kind in 'Java Runtime Environment', 'Java Development Kit', 'JRE', 'JDK') {
      $k = Join-Path $base $kind
      if (-not (Test-Path $k)) { continue }
      foreach ($sub in @(Get-ChildItem $k -ErrorAction SilentlyContinue)) {
        $jhome = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).JavaHome
        if (-not $jhome) { continue }
        $jw = Join-Path $jhome 'bin\javaw.exe'
        if (-not (Test-Path $jw)) { continue }
        $javas += [pscustomobject]@{ Ver = $sub.PSChildName; Home = $jhome; Exe = $jw; Bits = $(if ($base -match 'WOW6432') { '32-bit' } else { '64-bit' }); Date = (Get-Item $jw).LastWriteTime }
      }
    }
  }
  $javas = @($javas | Sort-Object Home -Unique)
  $j8 = @($javas | Where-Object { $_.Ver -match '^1\.8\.0_\d+' -or ($_.Home -match 'jre1\.8\.0_|jdk1\.8\.0_') })
  $bundled = $exe -and (Test-Path (Join-Path (Split-Path $exe) 'jre\bin\javaw.exe'))
  if ($bundled) { Add-Result $G2 'Java' 'ok' 'GSTSigner has its own Java inside its folder.' }
  elseif (-not $j8.Count) {
    $other = if ($javas.Count) { " Found only: " + (($javas | ForEach-Object Ver | Select-Object -Unique) -join ', ') + " - GSTSigner does not use newer Java versions." } else { '' }
    Add-Result $G2 'Java 8' 'fail' ("GSTSigner needs Java 8 (1.8) and it is not installed.$other Install Java 8 from java.com, then start GSTSigner again.") 'url' 'https://www.java.com/en/download/' 'Open java.com'
  } else {
    $best = $j8 | Sort-Object { [int](($_.Home -replace '.*1\.8\.0_(\d+).*', '$1') -replace '\D', '0') } -Descending | Select-Object -First 1
    $upd = if ($best.Home -match '1\.8\.0_(\d+)') { "Java 8 Update $($Matches[1])" } else { "Java $($best.Ver)" }
    $age = [int]((Get-Date) - $best.Date).TotalDays
    $d = "$upd ($($best.Bits)), $($best.Home)"
    if ($age -gt 400) { Add-Result $G2 'Java 8' 'warn' "$d is $([int]($age/30)) months old. Update Java 8 from java.com." 'url' 'https://www.java.com/en/download/' 'Open java.com' }
    else { Add-Result $G2 'Java 8' 'ok' "$d." }
  }

  # ---------------- who listens on the signer ports ----------------
  $listen = @()
  try { $listen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -in $Ports } | Select-Object LocalPort, OwningProcess -Unique) }
  catch {
    foreach ($ln in (netstat -ano -p TCP) + (netstat -ano -p TCPv6)) {
      if ($ln -match '^\s*TCP\s+\S+:(\d+)\s+\S+\s+LISTENING\s+(\d+)' -and [int]$Matches[1] -in $Ports) { $listen += [pscustomobject]@{ LocalPort = [int]$Matches[1]; OwningProcess = [int]$Matches[2] } }
    }
    $listen = @($listen | Select-Object LocalPort, OwningProcess -Unique)
  }
  $signerPorts = @()
  if (-not $listen.Count) {
    $hint = ''
    $log = if ($exe) { Join-Path (Split-Path $exe) 'GSTSigner.log' }
    if ($log -and (Test-Path $log)) {
      $tail = @(Get-Content $log -Tail 30 -ErrorAction SilentlyContinue | Where-Object { $_ -match 'exception|error|denied|in use|bind' })
      if ($tail.Count) { $hint = " Its log says: " + ($tail[-1].Trim()) }
    }
    $j = @(Get-Process java, javaw -ErrorAction SilentlyContinue | Where-Object SessionId -eq $mySession)
    if ($j.Count) {
      Add-Result $G2 'Running' 'fail' ("GSTSigner looks STUCK: Java is running, but nothing is listening on ports $($Ports -join ', '), so the GST site cannot find the DSC. Restart it (closes the stuck signer and starts it again as administrator).$hint") $(if ($exe) { 'startsigner' }) $null 'Restart GSTSigner'
    } else {
      Add-Result $G2 'Running' 'fail' ("GSTSigner is not running. Start it from its desktop icon with right-click > Run as administrator and keep it running while signing.$hint") $(if ($exe) { 'startsigner' }) $null 'Start GSTSigner'
    }
  } else {
    foreach ($l in $listen) {
      $p = Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue
      $path = $null; try { $path = [DscCheck.Proc]::ImagePath([int]$l.OwningProcess) } catch { }
      $pname = if ($p) { $p.ProcessName } else { "process $($l.OwningProcess)" }
      $isJava = $pname -match '^javaw?$|sign'
      $sess = if ($p) { $p.SessionId } else { -1 }
      $user = $null; if ($sess -ge 0) { try { $user = [DscCheck.Wts]::UserOfSession($sess) } catch { } }
      $elev = try { [DscCheck.Proc]::Elevated([int]$l.OwningProcess) } catch { -1 }
      if (-not $isJava) {
        Add-Result $G2 "Port $($l.LocalPort)" 'warn' "Port $($l.LocalPort) is used by another program ($pname$(if ($path) { ", $path" })), not by GSTSigner. GSTSigner can still use one of the other ports, but if signing fails, close that program."
        continue
      }
      if ($sess -ne $mySession) {
        Add-Result $G2 "Running (port $($l.LocalPort))" 'fail' "The signer on port $($l.LocalPort) is running in ANOTHER user's session ($(if ($user) { $user } else { "session $sess" })). Your browser will talk to their signer, which cannot see your token. Ask them to close GSTSigner (or sign out), then start your own."
        continue
      }
      $signerPorts += [int]$l.LocalPort
      $how = switch ($elev) { 1 { 'as administrator' } 0 { 'NOT as administrator' } default { '' } }
      $jtxt = if ($path) { ", Java: $path" } else { '' }
      if ($elev -eq 0) { Add-Result $G2 'Running' 'warn' "Running on port $($l.LocalPort), $how$jtxt. GST asks to start it with right-click > Run as administrator; do that if signing fails." 'startsigner' $null 'Restart as administrator' }
      else { Add-Result $G2 'Running' 'ok' "Running on port $($l.LocalPort)$(if ($how) { ", $how" })$jtxt." }
    }
  }
  $F.SignerPorts = $signerPorts

  # ---------------- signer certificate (what the browser sees) ----------------
  foreach ($port in $signerPorts) {
    $w = [DscCheck.WsProbe]::Run($port, 5000)
    if (-not $w.TlsOk) {
      Add-Result $G2 'Signer answers' 'fail' "GSTSigner holds port $port but does not answer a secure (wss) connection ($($w.Error)). It is hung - restart it." $(if ($exe) { 'startsigner' }) $null 'Restart GSTSigner'
      continue
    }
    if ($w.Upgraded) { Add-Result $G2 'Signer answers' 'ok' "Answers WebSocket connections on wss://127.0.0.1:$port ($($w.Protocol))." }
    elseif ($w.Status) { Add-Result $G2 'Signer answers' 'warn' "Secure connection works, but the signer answered '$($w.Status)' instead of accepting a WebSocket connection." }
    else { Add-Result $G2 'Signer answers' 'fail' "Secure connection works, but the signer never answered the WebSocket request ($($w.Error)). It is hung - restart it." $(if ($exe) { 'startsigner' }) $null 'Restart GSTSigner' }
    if (-not $w.CertRaw) { continue }
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [byte[]]$w.CertRaw)
    $F["SignerCert$port"] = $cert.RawData
    $days = [int][Math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
    $till = $cert.NotAfter.ToString('dd-MMM-yyyy')
    if ($days -lt 0) {
      Add-Result $G2 'Signer certificate' 'fail' "The signer's own security certificate EXPIRED on $till. Browsers will refuse to connect. Install the latest GSTSigner from the GST site (or check eMudhra / GST for an update)." 'url' 'https://www.gst.gov.in/help/docsigner' 'Open GST download page'
    } elseif ($w.PolicyErrors -match 'ChainErrors') {
      Add-Result $G2 'Signer certificate' 'fail' "Windows does not trust the signer's certificate ($($cert.GetNameInfo('SimpleName', $false)), valid till $till). Chrome and Edge then silently block the GST portal from talking to the signer - the usual 'DSC not detected' cause. Fix: click 'Trust it' (Windows asks you to confirm), then close ALL browser windows and open the GST site again." 'trustcert' $port 'Trust it'
    } elseif ($w.PolicyErrors -match 'NameMismatch') {
      Add-Result $G2 'Signer certificate' 'warn' "The signer's certificate is not made out to 127.0.0.1 (it says $($cert.Subject)). Browsers may refuse it. Reinstall GSTSigner."
    } elseif ($days -le 60) {
      Add-Result $G2 'Signer certificate' 'warn' "Trusted, but it expires on $till ($days days left). After that date signing will stop working until GSTSigner is updated - watch the GST download page for a new version." 'url' 'https://www.gst.gov.in/help/docsigner' 'Open GST download page'
    } else {
      Add-Result $G2 'Signer certificate' 'ok' "Trusted by Windows (used by Chrome and Edge), valid till $till."
    }
  }

  # ---------------- browsers ----------------
  $br = [ordered]@{}
  foreach ($pair in @(@('Chrome', 'chrome.exe'), @('Edge', 'msedge.exe'), @('Firefox', 'firefox.exe'))) {
    $path = $null
    foreach ($k in "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($pair[1])", "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($pair[1])", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\$($pair[1])") {
      $v = (Get-ItemProperty $k -ErrorAction SilentlyContinue).'(default)'
      if ($v -and (Test-Path $v.Trim('"'))) { $path = $v.Trim('"'); break }
    }
    if ($path) { $br[$pair[0]] = [pscustomobject]@{ Path = $path; Version = (Get-Item $path).VersionInfo.ProductVersion } }
  }
  $F.Browsers = $br
  foreach ($name in $br.Keys) {
    $b = $br[$name]; $major = 0; [void][int]::TryParse(($b.Version -split '\.')[0], [ref]$major)
    $msg = "$name $($b.Version)."
    $st = 'ok'
    if ($name -ne 'Firefox' -and $major -lt 120) { $st = 'warn'; $msg += ' This is old - update the browser.' }
    if ($name -eq 'Firefox') { $msg += " Firefox keeps its own certificate list: if signing fails in Firefox only, open https://127.0.0.1:$(if ($signerPorts.Count) { $signerPorts[0] } else { 1585 }) in Firefox and accept the warning (Advanced > Accept the risk)." ; $st = 'info' }
    elseif ($major -ge 142) { $msg += " Newer $name versions ask before a website may talk to programs on this PC. If the GST site showed such a question and it was blocked: on the GST site click the icon left of the address, open Site settings and allow 'Local network access' / 'Apps on device'." }
    Add-Result $G3 $name $st $msg
  }
  if (-not $br.Count) { Add-Result $G3 'Browser' 'warn' 'Chrome, Edge or Firefox was not found.' }
  # browser policies that can block the portal from reaching 127.0.0.1
  $polHits = @()
  foreach ($pk in 'HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKCU:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKCU:\SOFTWARE\Policies\Microsoft\Edge') {
    foreach ($sub in @(Get-ChildItem $pk -ErrorAction SilentlyContinue | Where-Object PSChildName -match 'LocalNetworkAccess|PrivateNetwork|URLBlocklist|ExtensionInstall' )) {
      $vals = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object Value
      if ($sub.PSChildName -match 'Block' -and ($vals -match 'gst|127\.0\.0\.1|localhost|\*')) { $polHits += "$($sub.PSChildName) in $pk contains: $(($vals -match 'gst|127|localhost|\*') -join ', ')" }
    }
    $vv = Get-ItemProperty $pk -ErrorAction SilentlyContinue
    if ($vv -and $null -ne $vv.LocalNetworkAccessRestrictionsEnabled -and $vv.LocalNetworkAccessRestrictionsEnabled -eq 1) { $polHits += "LocalNetworkAccessRestrictionsEnabled=1 in $pk" }
  }
  if ($polHits.Count) { Add-Result $G3 'Browser policy' 'warn' ("A company browser policy may block the GST site from reaching the signer: " + ($polHits -join '; ') + '.') }

  # ---------------- proxy ----------------
  $is = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
  if ($is.ProxyEnable -eq 1) {
    $ovr = "$($is.ProxyOverride)"
    if ($ovr -match '<local>|127\.0\.0\.1|localhost') { Add-Result $G3 'Proxy' 'ok' "Proxy $($is.ProxyServer) is on, and local addresses bypass it." }
    else { Add-Result $G3 'Proxy' 'warn' "Proxy $($is.ProxyServer) is on and 'Don't use the proxy server for local addresses' is not ticked. Tick it (or add 127.0.0.1 to the exceptions)." 'settings' 'ms-settings:network-proxy' 'Open proxy settings' }
  } elseif ($is.AutoConfigURL) { Add-Result $G3 'Proxy' 'info' "A proxy script is set: $($is.AutoConfigURL). If signing fails, make sure it sends 127.0.0.1 DIRECT." 'settings' 'ms-settings:network-proxy' 'Open proxy settings' }
  else { Add-Result $G3 'Proxy' 'ok' 'No proxy.' }

  # ---------------- GST portal + clock ----------------
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
  $dateHdr = $null
  foreach ($u in 'https://www.gst.gov.in/', 'https://services.gst.gov.in/services/login') {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $code = $null; $err = $null
    try {
      $rq = [Net.HttpWebRequest]::Create($u); $rq.Timeout = 15000; $rq.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) GST-DSC-Check'; $rq.AllowAutoRedirect = $true
      $rs = $rq.GetResponse(); $code = [int]$rs.StatusCode; if (-not $dateHdr) { $dateHdr = $rs.Headers['Date'] }; $rs.Close()
    } catch [Net.WebException] {
      if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode; if (-not $dateHdr) { $dateHdr = $_.Exception.Response.Headers['Date'] } }
      else { $err = $_.Exception.Message }
    } catch { $err = $_.Exception.Message }
    $ms = $sw.ElapsedMilliseconds
    $host_ = ([uri]$u).Host
    if ($code) { Add-Result $G3 "GST portal ($host_)" $(if ($ms -gt 8000) { 'warn' } else { 'ok' }) ("Reachable (answered in $ms ms)" + $(if ($ms -gt 8000) { ' - slow; the portal or the internet line is slow right now.' } else { '.' })) }
    else { Add-Result $G3 "GST portal ($host_)" 'fail' "Cannot reach $host_ : $err. Check the internet connection; the portal may also be down - try again later." }
  }
  if ($dateHdr) {
    $srv = [datetime]::Parse($dateHdr).ToUniversalTime()
    $diff = [int][Math]::Round(((Get-Date).ToUniversalTime() - $srv).TotalMinutes)
    if ([Math]::Abs($diff) -gt 5) { Add-Result $G3 'PC clock' 'fail' "This PC's clock is off by $diff minutes. Wrong date/time breaks secure connections and DSC signing. Set time automatically." 'settings' 'ms-settings:dateandtime' 'Open date & time settings' }
    else { Add-Result $G3 'PC clock' 'ok' 'Correct.' }
  }

  $sync.Done = $true
}

# =====================================================================================
#  Report text
# =====================================================================================
function Get-ReportText {
  $who = if ($sync.Demo) { 'user on OFFICE-PC' } else { "$([Environment]::UserDomainName)\$([Environment]::UserName) on $env:COMPUTERNAME" }
  $lines = @("$AppName $AppVersion - $who -$(Get-Date -Format 'dd-MMM-yyyy HH:mm')", '')
  $g = $null
  foreach ($r in @($sync.Results)) {
    if ($r.Group -ne $g) { $g = $r.Group; $lines += ''; $lines += "== $g" }
    $lines += ('[{0,-4}] {1}: {2}' -f $r.Status.ToUpper(), $r.Name, $r.Detail)
  }
  if ($sync.BrowserResult) { $lines += ''; $lines += '== Browser test'; $lines += $sync.BrowserResult.Text }
  $lines -join "`r`n"
}

if ($Report) {
  & $CheckScript $sync
  Get-ReportText | Set-Content -Path $Report -Encoding utf8
  return
}

# =====================================================================================
#  Window
# =====================================================================================
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms

$light = $true
try { $light = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -ErrorAction Stop).AppsUseLightTheme -ne 0 } catch { }
$P = if ($light) {
  @{ Bg = '#F3F5F7'; Card = '#FFFFFF'; Text = '#1B1F24'; Muted = '#5D6670'; Line = '#DDE2E7'; Accent = '#0E7490'; AccentText = '#FFFFFF'; Ok = '#1A7F37'; Warn = '#B07800'; Bad = '#C62828'; Info = '#5D6670'; Btn = '#EEF2F5'; OkBg = '#E8F5EC'; WarnBg = '#FFF6E0'; BadBg = '#FDECEC' }
} else {
  @{ Bg = '#16191D'; Card = '#20242A'; Text = '#E6E9EC'; Muted = '#9AA4AE'; Line = '#323840'; Accent = '#38B2C9'; AccentText = '#0B1418'; Ok = '#4CC26A'; Warn = '#D6A32A'; Bad = '#EF6B6B'; Info = '#9AA4AE'; Btn = '#2A3038'; OkBg = '#1C2E22'; WarnBg = '#33291A'; BadBg = '#3A1F21' }
}
function Brush($hex) { [Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString($hex)) }

$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="$AppName" Width="940" Height="780" MinWidth="640" MinHeight="480" WindowStartupLocation="CenterScreen"
        Background="$($P.Bg)" FontFamily="Segoe UI" FontSize="14" Foreground="$($P.Text)" UseLayoutRounding="True">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Background" Value="$($P.Btn)"/><Setter Property="Foreground" Value="$($P.Text)"/>
      <Setter Property="BorderBrush" Value="$($P.Line)"/><Setter Property="Padding" Value="12,6"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="6" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="$($P.Accent)"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.5"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value></Setter>
    </Style>
  </Window.Resources>
  <Grid Margin="16">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Background="$($P.Card)" BorderBrush="$($P.Line)" BorderThickness="1" CornerRadius="10" Padding="16,14">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <StackPanel>
          <TextBlock Text="$AppName" FontSize="22" FontWeight="SemiBold"/>
          <TextBlock x:Name="Sub" Foreground="$($P.Muted)" TextWrapping="Wrap" Margin="0,2,0,0"/>
        </StackPanel>
        <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
          <Button x:Name="BtnCopy" Content="Copy report" Margin="0,0,8,0"/>
          <Button x:Name="BtnRun" Content="Check again" Background="$($P.Accent)" Foreground="$($P.AccentText)" BorderBrush="$($P.Accent)" FontWeight="SemiBold"/>
        </StackPanel>
      </Grid>
    </Border>
    <Border x:Name="Banner" Grid.Row="1" Margin="0,12,0,0" CornerRadius="10" Padding="16,12" BorderThickness="1" BorderBrush="$($P.Line)" Background="$($P.Card)">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <StackPanel>
          <TextBlock x:Name="BannerTitle" FontSize="17" FontWeight="SemiBold" Text="Checking..." TextWrapping="Wrap"/>
          <TextBlock x:Name="BannerText" Foreground="$($P.Muted)" TextWrapping="Wrap" Margin="0,2,0,0"/>
        </StackPanel>
        <StackPanel Grid.Column="1" VerticalAlignment="Center">
          <TextBlock Text="Test in browser:" Foreground="$($P.Muted)" FontSize="12" Margin="0,0,0,4"/>
          <StackPanel x:Name="BrowserButtons" Orientation="Horizontal"/>
        </StackPanel>
      </Grid>
    </Border>
    <ScrollViewer Grid.Row="2" Margin="0,12,0,0" VerticalScrollBarVisibility="Auto">
      <StackPanel x:Name="List"/>
    </ScrollViewer>
    <TextBlock Grid.Row="3" Margin="2,10,0,0" Foreground="$($P.Muted)" FontSize="12" TextWrapping="Wrap"
      Text="Only reads. Buttons that change something tell you first; Windows asks before anything needs admin rights.   Version $AppVersion"/>
  </Grid>
</Window>
"@
$win = [Windows.Markup.XamlReader]::Parse($xaml)
$ui = @{}
foreach ($n in 'Sub', 'BtnCopy', 'BtnRun', 'Banner', 'BannerTitle', 'BannerText', 'BrowserButtons', 'List') { $ui[$n] = $win.FindName($n) }
$ico = Join-Path $root 'app.ico'
if (Test-Path $ico) { try { $win.Icon = [Windows.Media.Imaging.BitmapFrame]::Create([uri]$ico) } catch { } }
$win.Add_SourceInitialized({ try { [DscCheck.WinTheme]::DarkTitle((New-Object Windows.Interop.WindowInteropHelper($win)).Handle, -not $light) } catch { } })

$sessName = $env:SESSIONNAME
$ui.Sub.Text = "$(if ($Demo) { 'user on OFFICE-PC' } else { "$([Environment]::UserName) on $env:COMPUTERNAME" })$(if ($sessName -and $sessName -ne 'Console') { " (Remote Desktop)" }) - checks everything needed to sign GST returns with a USB DSC token."

$state = @{ Shown = 0; Group = $null; PS = $null; Handle = $null; Server = $null; ServerPS = $null; BrowserCard = $null }

function Status-Color($s) { switch ($s) { 'ok' { $P.Ok } 'warn' { $P.Warn } 'fail' { $P.Bad } default { $P.Info } } }
function Status-Word($s) { switch ($s) { 'ok' { 'OK' } 'warn' { 'Check' } 'fail' { 'Problem' } default { 'Info' } } }

function New-Card($r) {
  $card = New-Object Windows.Controls.Border
  $card.Background = Brush $P.Card; $card.BorderBrush = Brush $P.Line; $card.BorderThickness = '1'; $card.CornerRadius = '8'
  $card.Padding = '14,10'; $card.Margin = '0,0,0,8'
  $g = New-Object Windows.Controls.Grid
  foreach ($w in 'Auto', '*', 'Auto') { $cd = New-Object Windows.Controls.ColumnDefinition; $cd.Width = $w; $g.ColumnDefinitions.Add($cd) }
  $pill = New-Object Windows.Controls.Border
  $pill.CornerRadius = '10'; $pill.Padding = '8,1'; $pill.Margin = '0,1,12,0'; $pill.VerticalAlignment = 'Top'; $pill.MinWidth = 62
  $pill.Background = Brush (Status-Color $r.Status)
  $pt = New-Object Windows.Controls.TextBlock; $pt.Text = Status-Word $r.Status; $pt.FontSize = 12; $pt.FontWeight = 'SemiBold'; $pt.HorizontalAlignment = 'Center'
  $pt.Foreground = Brush $(if ($light) { '#FFFFFF' } else { '#111417' })
  $pill.Child = $pt
  $sp = New-Object Windows.Controls.StackPanel; [Windows.Controls.Grid]::SetColumn($sp, 1)
  $t1 = New-Object Windows.Controls.TextBlock; $t1.Text = $r.Name; $t1.FontWeight = 'SemiBold'; $t1.TextWrapping = 'Wrap'
  $t2 = New-Object Windows.Controls.TextBlock; $t2.Text = $r.Detail; $t2.Foreground = Brush $P.Muted; $t2.TextWrapping = 'Wrap'; $t2.Margin = '0,2,0,0'
  [void]$sp.Children.Add($t1); [void]$sp.Children.Add($t2)
  [void]$g.Children.Add($pill); [void]$g.Children.Add($sp)
  if ($r.Fix) {
    $b = New-Object Windows.Controls.Button
    $b.Content = $(if ($r.FixText) { $r.FixText } else { 'Fix' }); $b.Margin = '12,0,0,0'; $b.VerticalAlignment = 'Center'
    $b.Tag = $r; [Windows.Controls.Grid]::SetColumn($b, 2)
    $b.Add_Click({ param($s, $e) Invoke-Fix $s.Tag })
    [void]$g.Children.Add($b)
  }
  $card.Child = $g
  $card | Add-Member -NotePropertyName Pill -NotePropertyValue $pill
  $card | Add-Member -NotePropertyName PillText -NotePropertyValue $pt
  $card | Add-Member -NotePropertyName DetailText -NotePropertyValue $t2
  $card
}
function Add-GroupHeader($name) {
  $h = New-Object Windows.Controls.TextBlock
  $h.Text = $name.ToUpper(); $h.FontSize = 12; $h.FontWeight = 'SemiBold'; $h.Foreground = Brush $P.Muted; $h.Margin = '2,10,0,6'
  [void]$ui.List.Children.Add($h)
}

function Update-Banner {
  $all = @($sync.Results)
  $fail = @($all | Where-Object Status -eq 'fail').Count; $warn = @($all | Where-Object Status -eq 'warn').Count
  if (-not $sync.Done) { $ui.BannerTitle.Text = 'Checking...'; $ui.BannerText.Text = "$($all.Count) checks done so far."; return }
  if ($fail) {
    $ui.Banner.Background = Brush $P.BadBg; $ui.Banner.BorderBrush = Brush $P.Bad
    $ui.BannerTitle.Text = "$fail problem$(if ($fail -gt 1) { 's' }) found - DSC signing will probably fail."
    $ui.BannerText.Text = 'Fix the red items from the top down (each has a hint or a button), then click Check again.'
  } elseif ($warn) {
    $ui.Banner.Background = Brush $P.WarnBg; $ui.Banner.BorderBrush = Brush $P.Warn
    $ui.BannerTitle.Text = "No blocking problems; $warn item$(if ($warn -gt 1) { 's' }) to check."
    $ui.BannerText.Text = 'Run the browser test to confirm the browser can reach the signer.'
  } else {
    $ui.Banner.Background = Brush $P.OkBg; $ui.Banner.BorderBrush = Brush $P.Ok
    $ui.BannerTitle.Text = 'Everything on this PC looks right.'
    $ui.BannerText.Text = 'Run the browser test to confirm the browser can reach the signer.'
  }
  # browser buttons
  $ui.BrowserButtons.Children.Clear()
  $br = $sync.Facts.Browsers
  if ($br) {
    foreach ($name in $br.Keys) {
      $b = New-Object Windows.Controls.Button; $b.Content = $name; $b.Margin = '0,0,6,0'; $b.Tag = $name
      $b.Add_Click({ param($s, $e) Start-BrowserTest $s.Tag })
      [void]$ui.BrowserButtons.Children.Add($b)
    }
  }
}

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(150)
$timer.Add_Tick({
  $all = @($sync.Results)
  while ($state.Shown -lt $all.Count) {
    $r = $all[$state.Shown]; $state.Shown++
    if ($r.Group -ne $state.Group) { $state.Group = $r.Group; Add-GroupHeader $r.Group }
    [void]$ui.List.Children.Add((New-Card $r))
  }
  if ($sync.Done -and $state.PS -and $state.Handle.IsCompleted) {
    try { $state.PS.EndInvoke($state.Handle) } catch { }
    $state.PS.Dispose(); $state.PS = $null
    $ui.BtnRun.IsEnabled = $true
    Update-Banner
    if ($AutoBrowser -and -not $state.AutoDone) { $state.AutoDone = $true; Start-BrowserTest $AutoBrowser }
    elseif ($Snap) { Save-Snap }
  } elseif (-not $sync.Done) { Update-Banner }
  # browser test result arrived?
  if ($sync.BrowserRaw) { $raw = $sync.BrowserRaw; $sync.BrowserRaw = $null; Show-BrowserResult $raw; if ($Snap -and $AutoBrowser) { Save-Snap } }
})

function Save-Snap {
      $win.UpdateLayout()
      $rtb = New-Object Windows.Media.Imaging.RenderTargetBitmap([int]$win.ActualWidth, [int]$win.ActualHeight, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
      $dv = New-Object Windows.Media.DrawingVisual; $dc = $dv.RenderOpen()
      $m = $win.Content.Margin
      $rect = New-Object Windows.Rect($m.Left, $m.Top, $win.Content.ActualWidth, $win.Content.ActualHeight)
      $W = [int]($win.Content.ActualWidth + $m.Left + $m.Right); $H = [int]($win.Content.ActualHeight + $m.Top + $m.Bottom)
      $rtb = New-Object Windows.Media.Imaging.RenderTargetBitmap($W, $H, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
      $dc.DrawRectangle((Brush $P.Bg), $null, (New-Object Windows.Rect(0, 0, $W, $H)))
      $dc.DrawRectangle((New-Object Windows.Media.VisualBrush($win.Content)), $null, $rect)
      $dc.Close(); $rtb.Render($dv)
      $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
      $fs = [IO.File]::Create($Snap); $enc.Save($fs); $fs.Close(); $win.Close()
}

function Start-Checks {
  if ($state.PS) { return }
  $sync.Results.Clear(); $sync.Done = $false
  foreach ($k in @($sync.Facts.Keys)) { $sync.Facts.Remove($k) }
  $state.Shown = 0; $state.Group = $null; $state.BrowserCard = $null; $sync.BrowserResult = $null
  $ui.List.Children.Clear(); $ui.BrowserButtons.Children.Clear()
  $ui.Banner.Background = Brush $P.Card; $ui.Banner.BorderBrush = Brush $P.Line
  $ui.BtnRun.IsEnabled = $false
  $ps = [PowerShell]::Create()
  [void]$ps.AddScript($CheckScript.ToString()).AddArgument($sync)
  $state.PS = $ps; $state.Handle = $ps.BeginInvoke()
  Update-Banner
}

function Run-Elevated($cmd) {
  try { Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', $cmd -Wait; return $true }
  catch { [Windows.MessageBox]::Show($win, "Not done: $($_.Exception.Message)", $AppName) | Out-Null; return $false }
}

function Invoke-Fix($r) {
  switch ($r.Fix) {
    'url' { Start-Process $r.FixArg }
    'settings' { Start-Process $r.FixArg }
    'scard' { if (Run-Elevated "Set-Service SCardSvr -StartupType Manual; Start-Service SCardSvr") { Start-Checks } }
    'certprop' { if (Run-Elevated "Set-Service CertPropSvc -StartupType Manual; Start-Service CertPropSvc") { Start-Checks } }
    'startsigner' {
      $exe = $sync.Facts.SignerExe
      if (-not $exe) { return }
      $running = @(Get-Process javaw, java -ErrorAction SilentlyContinue | Where-Object SessionId -eq $sync.Facts.MySession)
      $dir = (Split-Path $exe).Replace("'", "''")
      # one admin prompt: stop only Java processes of THIS session whose command line points at GSTSigner, then start it
      $cmd = "`$s = $($sync.Facts.MySession); Get-CimInstance Win32_Process -Filter `"Name='javaw.exe' OR Name='java.exe'`" | Where-Object { `$_.SessionId -eq `$s -and `$_.CommandLine -match 'GSTSigner|emsigner' } | ForEach-Object { Stop-Process -Id `$_.ProcessId -Force }; Start-Sleep -Seconds 1; Start-Process -FilePath '$($exe.Replace("'", "''"))' -WorkingDirectory '$dir'"
      if ($running.Count) {
        $a = [Windows.MessageBox]::Show($win, "GSTSigner will be closed and started again as administrator (other Java programs are left alone).`n`nContinue?", $AppName, 'OKCancel', 'Question')
        if ($a -ne 'OK') { return }
      }
      $ui.BannerTitle.Text = 'Starting GSTSigner...'
      try { Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', $cmd } catch { return }
      $ui.BannerTitle.Text = 'Starting GSTSigner... checking again in 10 seconds.'
      $t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromSeconds(10)
      $t.Add_Tick({ $this.Stop(); Start-Checks }.GetNewClosure()); $t.Start()
    }
    'trustcert' {
      $raw = $sync.Facts["SignerCert$($r.FixArg)"]
      if (-not $raw) { return }
      $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [byte[]]$raw)
      $a = [Windows.MessageBox]::Show($win, "This adds the GSTSigner certificate`n`n  $($c.Subject)`n  valid till $($c.NotAfter.ToString('dd-MMM-yyyy')), thumbprint $($c.Thumbprint)`n`nto YOUR trusted certificates (only for $([Environment]::UserName)), so Chrome and Edge accept the signer on https://127.0.0.1:$($r.FixArg).`nIt is a self-made certificate that only works for 127.0.0.1 (this PC). Windows will show a security warning - click Yes there.`n`nContinue?", $AppName, 'OKCancel', 'Question')
      if ($a -ne 'OK') { return }
      try {
        $st = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'CurrentUser'); $st.Open('ReadWrite'); $st.Add($c); $st.Close()
        [Windows.MessageBox]::Show($win, "Done. Close ALL Chrome / Edge windows (so they pick up the change), then open the GST site again.", $AppName) | Out-Null
      } catch { [Windows.MessageBox]::Show($win, "Not added: $($_.Exception.Message)", $AppName) | Out-Null }
      Start-Checks
    }
  }
}

# ---------------- browser test: tiny local web server that serves browser-test.html ----------------
$ServerScript = {
  param($sync, $listener, $html)
  $deadline = (Get-Date).AddMinutes(5)
  $enc = [Text.Encoding]::UTF8
  while ((Get-Date) -lt $deadline -and -not $sync.StopServer) {
    if (-not $listener.Pending()) { Start-Sleep -Milliseconds 100; continue }
    $c = $listener.AcceptTcpClient()
    try {
      $c.ReceiveTimeout = 5000; $s = $c.GetStream()
      $buf = New-Object byte[] 65536; $ms = New-Object IO.MemoryStream; $hdrEnd = -1; $len = 0
      while ($true) {
        $n = $s.Read($buf, 0, $buf.Length); if ($n -le 0) { break }
        $ms.Write($buf, 0, $n)
        $txt = [Text.Encoding]::ASCII.GetString($ms.ToArray())
        if ($hdrEnd -lt 0) { $hdrEnd = $txt.IndexOf("`r`n`r`n"); if ($hdrEnd -ge 0 -and $txt -match '(?im)^Content-Length:\s*(\d+)') { $len = [int]$Matches[1] } }
        if ($hdrEnd -ge 0 -and ($ms.Length - $hdrEnd - 4) -ge $len) { break }
      }
      $all = $ms.ToArray(); $head = [Text.Encoding]::ASCII.GetString($all, 0, [Math]::Max(0, $hdrEnd))
      $first = ($head -split "`r`n")[0]
      if ($first -match '^POST /result') {
        $sync.BrowserRaw = $enc.GetString($all, $hdrEnd + 4, $all.Length - $hdrEnd - 4)
        $resp = "HTTP/1.1 204 No Content`r`nConnection: close`r`n`r`n"; $body = @()
      } elseif ($first -match '^GET /(\?| )') {
        $body = $enc.GetBytes($html); $resp = "HTTP/1.1 200 OK`r`nContent-Type: text/html; charset=utf-8`r`nCache-Control: no-store`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n"
      } else { $body = @(); $resp = "HTTP/1.1 404 Not Found`r`nContent-Length: 0`r`nConnection: close`r`n`r`n" }
      $hb = [Text.Encoding]::ASCII.GetBytes($resp); $s.Write($hb, 0, $hb.Length)
      if ($body.Length) { $s.Write([byte[]]$body, 0, $body.Length) }
      $s.Flush()
    } catch { } finally { $c.Close() }
  }
  $listener.Stop()
}

function Start-BrowserTest($name) {
  $b = $sync.Facts.Browsers[$name]; if (-not $b) { return }
  if (-not $state.ServerPS -or $state.ServerHandle.IsCompleted) {
    if ($state.ServerPS) { $state.ServerPS.Dispose() }
    $sync.StopServer = $false
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start()
    $state.ServerPort = $l.LocalEndpoint.Port
    $html = Get-Content (Join-Path $root 'browser-test.html') -Raw -Encoding utf8
    $ps = [PowerShell]::Create(); [void]$ps.AddScript($ServerScript.ToString()).AddArgument($sync).AddArgument($l).AddArgument($html)
    $state.ServerPS = $ps; $state.ServerHandle = $ps.BeginInvoke()
  }
  $ports = @($sync.Facts.SignerPorts); if (-not $ports.Count) { $ports = 1585, 2095, 2568, 2868, 4587 }
  $url = "http://127.0.0.1:$($state.ServerPort)/?ports=$($ports -join ',')"
  $args_ = if ($name -eq 'Firefox') { @('-new-tab', $url) } else { @('--new-window', $url) }
  Start-Process $b.Path -ArgumentList $args_
  $r = [pscustomobject]@{ Group = 'Browser test'; Name = "Browser test ($name)"; Status = 'info'; Detail = "Opened $name - waiting for its result (allow up to 30 seconds)..."; Fix = $null }
  Set-BrowserCard $r
}

function Set-BrowserCard($r) {
  if ($state.BrowserCard) { [void]$ui.List.Children.Remove($state.BrowserCard) }
  if (-not $state.BrowserHeader) {
    $h = New-Object Windows.Controls.TextBlock; $h.Text = 'BROWSER TEST'; $h.FontSize = 12; $h.FontWeight = 'SemiBold'; $h.Foreground = Brush $P.Muted; $h.Margin = '2,10,0,6'
    $state.BrowserHeader = $h
  }
  if (-not $ui.List.Children.Contains($state.BrowserHeader)) { [void]$ui.List.Children.Insert(0, $state.BrowserHeader) }
  $state.BrowserCard = New-Card $r
  $i = $ui.List.Children.IndexOf($state.BrowserHeader)
  [void]$ui.List.Children.Insert($i + 1, $state.BrowserCard)
  $ui.List.Parent.ScrollToTop()
}

function Show-BrowserResult($raw) {
  try { $j = $raw | ConvertFrom-Json } catch { return }
  $res = @($j.results)
  $okP = @($res | Where-Object websocket -eq 'open')
  $halfP = @($res | Where-Object https -eq 'ok')
  $lines = ($res | ForEach-Object { "port $($_.port): " + $(if ($_.websocket -eq 'open') { 'connected' } elseif ($_.https -eq 'ok') { 'certificate accepted, test connection refused' } else { 'cannot connect' }) }) -join '; '
  if ($okP.Count) { $st = 'ok'; $d = "$($j.browser) can reach the GST signer ($lines). The GST portal should detect the DSC in this browser." }
  elseif ($halfP.Count) { $st = 'warn'; $d = "$($j.browser) accepts the signer's certificate, but the signer refused the test connection ($lines). It may only accept the GST portal - try signing on the portal." }
  elseif (-not @($sync.Facts.SignerPorts).Count) {
    $st = 'fail'; $d = "$($j.browser) found no signer to talk to, because GSTSigner is not running (or stuck) - see the GST signer section. Start it, click Check again, then run this test again."
  }
  else {
    $st = 'fail'; $port = if ($res.Count) { $res[0].port } else { 1585 }
    $d = "$($j.browser) cannot reach the signer ($lines). If the signer is running, the browser does not trust its certificate: use 'Trust it' on the Signer certificate line above, or open https://127.0.0.1:$port in this browser and click Advanced > Proceed. Then close the browser and test again."
  }
  $sync.BrowserResult = [pscustomobject]@{ Text = "[$($st.ToUpper())] $d" }
  $r = [pscustomobject]@{ Group = 'Browser test'; Name = "Browser test ($($j.browser))"; Status = $st; Detail = $d; Fix = $(if ($st -eq 'fail') { 'url' }); FixArg = "https://127.0.0.1:$(if ($res.Count) { $res[0].port } else { 1585 })"; FixText = 'Open signer page' }
  Set-BrowserCard $r
}

$ui.BtnRun.Add_Click({ Start-Checks })
$ui.BtnCopy.Add_Click({ [Windows.Clipboard]::SetText((Get-ReportText)); $ui.BtnCopy.Content = 'Copied'; $t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromSeconds(2); $t.Add_Tick({ $this.Stop(); $ui.BtnCopy.Content = 'Copy report' }.GetNewClosure()); $t.Start() })
$win.Add_ContentRendered({ $timer.Start(); Start-Checks })
$win.Add_Closed({ $sync.StopServer = $true; $timer.Stop() })
[void]$win.ShowDialog()
