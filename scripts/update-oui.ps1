<#
.SYNOPSIS
  Regenerate data/oui.tsv from the official IEEE MA-L registry.
.DESCRIPTION
  Downloads https://standards-oui.ieee.org/oui/oui.csv over HTTPS, keeps only the 24-bit prefix and a
  shortened organisation name, strips non-printable characters and writes a sorted, tab-separated file.
  Review the git diff of data/oui.tsv before committing: it is embedded into the executable.
#>
[CmdletBinding()]
param(
    [string]$Source = 'https://standards-oui.ieee.org/oui/oui.csv',
    [string]$Out = (Join-Path $PSScriptRoot '..\data\oui.tsv')
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("oui-{0}.csv" -f [guid]::NewGuid())
try {
    Invoke-WebRequest -Uri $Source -OutFile $tmp -UseBasicParsing -UserAgent 'netscan-oui-updater'
    $rows = Import-Csv -LiteralPath $tmp
} finally {
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
}

# Corporate suffixes dropped from the end of a name (case-insensitive, repeated).
$suffix = '(?i)[\s,.]+(inc|incorporated|ltd|limited|llc|l\.l\.c|co|company|corp|corporation|gmbh|ag|kg|sa|s\.a|s\.a\.s|sas|bv|b\.v|nv|n\.v|plc|pte|pty|srl|s\.r\.l|spa|s\.p\.a|ab|oy|as|a/s|kk|k\.k|technology|technologies|tech|electronics|electronic|international|intl|trading|group|holdings|holding|industrial|industries|communications|communication|systems|system|network|networks|enterprise|enterprises|manufacturing|products|mfg|de|cv)\.?$'

function Get-ShortName([string]$name) {
    $n = ($name -creplace '[^\x20-\x7E]', '').Trim()
    $n = ($n -split ',')[0].Trim()
    $n = $n -replace '\s*\(.*?\)\s*', ' '
    for ($i = 0; $i -lt 6; $i++) {
        $next = ($n -replace $suffix, '').Trim(' ', ',', '.', '-')
        if ($next.Length -lt 2 -or $next -eq $n) { break }
        $n = $next
    }
    if ($n.Length -gt 24) { $n = $n.Substring(0, 24).TrimEnd() }
    if ($n.Length -lt 2) { $n = ($name -creplace '[^\x20-\x7E]', '').Trim() }
    return $n
}

$seen = @{}
$lines = foreach ($r in $rows) {
    $hex = ($r.Assignment -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($hex.Length -ne 6 -or $seen.ContainsKey($hex)) { continue }
    $seen[$hex] = $true
    $name = Get-ShortName $r.'Organization Name'
    if ($name) { "$hex`t$name" }
}
$sorted = $lines | Sort-Object
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Out), (($sorted -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
Write-Output ("wrote {0} prefixes to {1}" -f $sorted.Count, $Out)
