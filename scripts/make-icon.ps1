<#
.SYNOPSIS
  Draws the app icon (a magnifying glass over a radar-style network map) and writes
  assets/icon.ico (16-256 px) and assets/icon.png (256 px).

.DESCRIPTION
  The icon is code, so it can be reviewed and regenerated: no binary of unknown origin.
  Each size is drawn at 4x and downscaled; sizes up to 32 px use a simplified drawing
  that stays legible in Explorer and the taskbar.
#>
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root   = Split-Path -Parent $PSScriptRoot
$assets = Join-Path $root 'assets'
New-Item -ItemType Directory -Force $assets | Out-Null

function C([string]$hex, [int]$a = 255) {
    $v = [Convert]::ToInt32($hex.TrimStart('#'), 16)
    [Drawing.Color]::FromArgb($a, ($v -shr 16) -band 255, ($v -shr 8) -band 255, $v -band 255)
}

# Geometry on a 256-unit grid.
$cx = 102.0; $cy = 102.0; $R = 80.0

function Draw-Icon([Drawing.Graphics]$g, [bool]$simple) {
    $g.SmoothingMode = 'AntiAlias'
    $ring   = if ($simple) { 22 } else { 13 }
    $handleW = if ($simple) { 42 } else { 30 }

    # Handle (drawn first so the ring covers its end).
    $hx = $cx + $R * 0.7071; $hy = $cy + $R * 0.7071
    $pen = New-Object Drawing.Pen (C '#0f172a'), ($handleW + 8)
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
    $g.DrawLine($pen, $hx, $hy, 234, 234)
    $pen = New-Object Drawing.Pen (C '#475569'), $handleW
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
    $g.DrawLine($pen, $hx, $hy, 234, 234)
    if (-not $simple) {
        $pen = New-Object Drawing.Pen (C '#94a3b8' 160), 6
        $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
        $g.DrawLine($pen, ($hx + 10), ($hy - 4), 228, 222)
        $pen = New-Object Drawing.Pen (C '#94a3b8'), ($handleW + 10)
        $g.DrawLine($pen, $hx, $hy, ($hx + 16), ($hy + 16))   # collar
    }

    # Glass: dark radial fill, clipped content.
    $path = New-Object Drawing.Drawing2D.GraphicsPath
    $path.AddEllipse(($cx - $R), ($cy - $R), (2 * $R), (2 * $R))
    $glass = New-Object Drawing.Drawing2D.PathGradientBrush $path
    $glass.CenterColor = C '#16304d'
    $glass.SurroundColors = @(C '#070d18')
    $g.FillPath($glass, $path)

    $state = $g.Save()
    $g.SetClip($path)
    $cyan = C '#22d3ee'; $green = C '#4ade80'
    if (-not $simple) {
        $grid = New-Object Drawing.Pen (C '#22d3ee' 60), 2
        foreach ($gr in 26, 52) { $g.DrawEllipse($grid, ($cx - $gr), ($cy - $gr), (2 * $gr), (2 * $gr)) }
        $g.DrawLine($grid, ($cx - $R), $cy, ($cx + $R), $cy)
        $g.DrawLine($grid, $cx, ($cy - $R), $cx, ($cy + $R))
    }
    # Radar sweep wedge, brightest at its leading edge.
    $sweep = New-Object Drawing.Drawing2D.GraphicsPath
    $sweep.AddPie(($cx - $R), ($cy - $R), (2 * $R), (2 * $R), -100, 60)
    $g.FillPath((New-Object Drawing.SolidBrush (C '#4ade80' 55)), $sweep)
    $lead = New-Object Drawing.Pen (C '#4ade80' 200), $(if ($simple) { 6 } else { 3 })
    $g.DrawLine($lead, $cx, $cy, ($cx + $R * [Math]::Cos(-40 * [Math]::PI / 180)), ($cy + $R * [Math]::Sin(-40 * [Math]::PI / 180)))

    $nodes = @(@(-38, -26), @(-32, 36), @(40, 30), @(30, -40))
    $found = @(30, -40)
    if (-not $simple) {
        $link = New-Object Drawing.Pen (C '#67e8f9' 110), 3
        foreach ($n in $nodes) { $g.DrawLine($link, $cx, $cy, ($cx + $n[0]), ($cy + $n[1])) }
        $dot = New-Object Drawing.SolidBrush (C '#a5f3fc')
        for ($i = 0; $i -lt 3; $i++) {
            $n = $nodes[$i]
            $g.FillEllipse($dot, ($cx + $n[0] - 7), ($cy + $n[1] - 7), 14, 14)
        }
    }
    $hub = if ($simple) { 12 } else { 9 }
    $g.FillEllipse((New-Object Drawing.SolidBrush $cyan), ($cx - $hub), ($cy - $hub), (2 * $hub), (2 * $hub))
    # The device that was just found: green, with a halo.
    $fr = if ($simple) { 13 } else { 8 }
    $g.FillEllipse((New-Object Drawing.SolidBrush (C '#4ade80' 70)), ($cx + $found[0] - 2 * $fr), ($cy + $found[1] - 2 * $fr), (4 * $fr), (4 * $fr))
    $g.FillEllipse((New-Object Drawing.SolidBrush $green), ($cx + $found[0] - $fr), ($cy + $found[1] - $fr), (2 * $fr), (2 * $fr))
    $g.Restore($state)

    # Rim: dark outline for light backgrounds, metal ring, inner bevel.
    $g.DrawEllipse((New-Object Drawing.Pen (C '#0f172a'), ($ring + 6)), ($cx - $R), ($cy - $R), (2 * $R), (2 * $R))
    $g.DrawEllipse((New-Object Drawing.Pen (C '#cbd5e1'), $ring), ($cx - $R), ($cy - $R), (2 * $R), (2 * $R))
    if (-not $simple) {
        $ri = $R - $ring / 2 + 1
        $g.DrawEllipse((New-Object Drawing.Pen (C '#64748b'), 3), ($cx - $ri), ($cy - $ri), (2 * $ri), (2 * $ri))
        # Glass glint.
        $glint = New-Object Drawing.Pen (C '#ffffff' 110), 6
        $glint.StartCap = 'Round'; $glint.EndCap = 'Round'
        $rg = $R - 22
        $g.DrawArc($glint, ($cx - $rg), ($cy - $rg), (2 * $rg), (2 * $rg), 195, 50)
    }
}

# Returns a $size x $size bitmap.
function Render([int]$size) {
    $big = 1024
    $hi = New-Object Drawing.Bitmap $big, $big
    $g = [Drawing.Graphics]::FromImage($hi)
    $g.Clear([Drawing.Color]::Transparent)
    $g.ScaleTransform($big / 256.0, $big / 256.0)
    Draw-Icon $g ($size -le 32)
    $g.Dispose()
    $out = New-Object Drawing.Bitmap $size, $size
    $g = [Drawing.Graphics]::FromImage($out)
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'HighQuality'
    $g.CompositingQuality = 'HighQuality'
    $g.DrawImage($hi, 0, 0, $size, $size)
    $g.Dispose(); $hi.Dispose()
    $out
}

function To-Png([Drawing.Bitmap]$bmp) {
    $ms = New-Object IO.MemoryStream
    $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png)
    , $ms.ToArray()
}

# Classic ICO image: BITMAPINFOHEADER (double height), bottom-up 32-bit BGRA, empty AND mask.
# Used below 256 px because not every Windows component decodes PNG entries at small sizes.
function To-Dib([Drawing.Bitmap]$bmp) {
    $s = $bmp.Width
    $rect = New-Object Drawing.Rectangle 0, 0, $s, $s
    $data = $bmp.LockBits($rect, 'ReadOnly', [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $px = New-Object byte[] ($s * $s * 4)
    for ($y = 0; $y -lt $s; $y++) {
        [Runtime.InteropServices.Marshal]::Copy([IntPtr]($data.Scan0.ToInt64() + $y * $data.Stride), $px, ($s - 1 - $y) * $s * 4, $s * 4)
    }
    $bmp.UnlockBits($data)
    $maskRow = [Math]::Ceiling($s / 32) * 4
    $ms = New-Object IO.MemoryStream
    $w = New-Object IO.BinaryWriter $ms
    $w.Write([uint32]40); $w.Write([int32]$s); $w.Write([int32]($s * 2))
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]0)
    $w.Write([uint32]($px.Length + $maskRow * $s)); $w.Write([int32]0); $w.Write([int32]0)
    $w.Write([uint32]0); $w.Write([uint32]0)
    $w.Write($px)
    $w.Write((New-Object byte[] ($maskRow * $s)))
    $w.Flush()
    , $ms.ToArray()
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$pngs = foreach ($s in $sizes) {
    $bmp = Render $s
    if ($s -ge 256) { , (To-Png $bmp) } else { , (To-Dib $bmp) }
    if ($s -eq 256) { [IO.File]::WriteAllBytes((Join-Path $assets 'icon.png'), (To-Png $bmp)) }
    $bmp.Dispose()
}

# ICO container: ICONDIR, one ICONDIRENTRY per size, then the PNG images.
$ico = New-Object IO.MemoryStream
$w = New-Object IO.BinaryWriter $ico
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]; $len = $pngs[$i].Length
    $dim = if ($s -ge 256) { 0 } else { $s }
    $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$len); $w.Write([uint32]$offset)
    $offset += $len
}
foreach ($p in $pngs) { $w.Write($p) }
$w.Flush()
[IO.File]::WriteAllBytes((Join-Path $assets 'icon.ico'), $ico.ToArray())
"wrote assets/icon.ico ($($ico.Length) bytes, sizes $($sizes -join ', ')) and assets/icon.png"
