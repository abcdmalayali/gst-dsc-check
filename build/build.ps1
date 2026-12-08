<#
  Builds "GST DSC Check.exe" from dsc-check.ps1 + dsc-native.cs + browser-test.html in the parent folder.
  Uses the C# compiler that comes with Windows (.NET Framework 4.x).
    powershell -ExecutionPolicy Bypass -File build\build.ps1
#>
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$here = $PSScriptRoot; $root = Split-Path $here
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw '.NET Framework 4 C# compiler (csc.exe) not found.' }

# ---- icon: teal rounded square, white USB token with a green tick (own design) ----
$ico = Join-Path $here 'app.ico'
$pngs = foreach ($s in 256, 48, 32, 16) {
  $bmp = New-Object Drawing.Bitmap($s, $s); $g = [Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'; $g.Clear([Drawing.Color]::Transparent)
  $k = $s / 256.0
  function RR($x, $y, $w, $h, $r) {
    $p = New-Object Drawing.Drawing2D.GraphicsPath; $d = [float](2 * $r)
    $p.AddArc($x, $y, $d, $d, 180, 90); $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90); $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90); $p.CloseFigure(); $p
  }
  $g.FillPath((New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb(14, 116, 144))), (RR (8 * $k) (8 * $k) (240 * $k) (240 * $k) (32 * $k)))
  # token body (vertical) + metal USB plug on top
  $g.FillRectangle((New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb(207, 236, 243))), (96 * $k), (30 * $k), (64 * $k), (52 * $k))
  $g.FillPath([Drawing.Brushes]::White, (RR (72 * $k) (74 * $k) (112 * $k) (152 * $k) (22 * $k)))
  if ($s -ge 32) {
    $g.FillRectangle((New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb(14, 116, 144))), (110 * $k), (44 * $k), (12 * $k), (12 * $k))
    $g.FillRectangle((New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb(14, 116, 144))), (134 * $k), (44 * $k), (12 * $k), (12 * $k))
  }
  # green tick badge
  $g.FillEllipse((New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb(26, 127, 55))), (128 * $k), (128 * $k), (104 * $k), (104 * $k))
  $pen = New-Object Drawing.Pen([Drawing.Color]::White, [Math]::Max(2, 16 * $k)); $pen.StartCap = 'Round'; $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
  $g.DrawLines($pen, [Drawing.PointF[]]@((New-Object Drawing.PointF((154 * $k), (182 * $k))), (New-Object Drawing.PointF((174 * $k), (202 * $k))), (New-Object Drawing.PointF((208 * $k), (160 * $k)))))
  $g.Dispose()
  $ms = New-Object IO.MemoryStream; $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
  [pscustomobject]@{ Size = $s; Bytes = $ms.ToArray() }
}
$fs = [IO.File]::Create($ico); $bw = New-Object IO.BinaryWriter($fs)
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$pngs.Count)
$off = 6 + 16 * $pngs.Count
foreach ($p in $pngs) {
  $b = if ($p.Size -ge 256) { 0 } else { $p.Size }
  $bw.Write([byte]$b); $bw.Write([byte]$b); $bw.Write([byte]0); $bw.Write([byte]0)
  $bw.Write([uint16]1); $bw.Write([uint16]32); $bw.Write([uint32]$p.Bytes.Length); $bw.Write([uint32]$off); $off += $p.Bytes.Length
}
foreach ($p in $pngs) { $bw.Write($p.Bytes) }
$bw.Close()
Copy-Item $ico (Join-Path $root 'app.ico') -Force

$out = Join-Path $root 'GST DSC Check.exe'
$res = 'dsc-check.ps1', 'browser-test.html', 'README.md', 'app.ico' | ForEach-Object { "/resource:$(Join-Path $root $_),$_" }
$sma = (Get-ChildItem (Join-Path $env:WINDIR 'Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation') -Recurse -Filter System.Management.Automation.dll | Select-Object -First 1).FullName
& $csc /nologo /target:winexe /platform:anycpu /optimize+ "/out:$out" "/win32icon:$ico" "/win32manifest:$(Join-Path $here 'app.manifest')" `
  /reference:System.Windows.Forms.dll "/reference:$sma" $res (Join-Path $here 'Launcher.cs') (Join-Path $root 'dsc-native.cs')
if ($LASTEXITCODE -ne 0) { throw "csc failed ($LASTEXITCODE)" }

$zip = Join-Path $root 'GST-DSC-Check.zip'
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path $out, (Join-Path $root 'README.md') -DestinationPath $zip
Get-Item $out, $zip | Select-Object Name, Length, LastWriteTime
