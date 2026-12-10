#Requires -Version 7.3
<#
.SYNOPSIS
    Regenerates docs/azure/diagrams/bower-azure.drawio and exports SVG + 2x PNG pages via draw.io CLI.
#>
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $here 'bower-azure.drawio'
$out = Join-Path $here 'export'

$drawio = $env:DRAWIO
if (-not $drawio) {
    foreach ($cand in @('drawio', 'draw.io', 'C:\Program Files\draw.io\draw.io.exe', '/opt/homebrew/bin/drawio')) {
        if (Get-Command $cand -ErrorAction SilentlyContinue) { $drawio = $cand; break }
    }
}
if (-not $drawio) { throw 'draw.io desktop CLI not found. Install draw.io or set DRAWIO.' }

python3 (Join-Path $here 'build_drawio.py')
New-Item -ItemType Directory -Force -Path $out | Out-Null

$names = @(
    '01-logical-architecture',
    '02-network-data-flows',
    '03-identity-access',
    '04-protected-network',
    '05-deployment-pipeline',
    '06-security-controls',
    '07-threat-model'
)

for ($i = 0; $i -lt $names.Count; $i++) {
    $page = $i + 1
    $name = $names[$i]
    & $drawio --export --format svg --page-index $page --embed-svg-images --embed-svg-fonts false --output (Join-Path $out "$name.svg") $src
    & $drawio --export --format png --page-index $page --scale 2 --border 16 --output (Join-Path $out "$name.png") $src
    Write-Host "exported page ${page}: ${name}"
}
