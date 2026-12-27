#Requires -Version 7.3
<#
.SYNOPSIS
    Post-deployment posture verification for Bower on Microsoft Azure (PowerShell 7.3+).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [string]$NamePrefix = 'bower-prod',
    [string]$Subscription = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Pin every Azure CLI call to one subscription when -Subscription is supplied.
$script:AzExecutable = (Get-Command az -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
function az {
    if ($Subscription) { & $script:AzExecutable @args --subscription $Subscription }
    else { & $script:AzExecutable @args }
}

$failures = 0
function Pass($msg) { Write-Host "[PASS] $msg" -ForegroundColor Green }
function Fail($msg) { Write-Host "[FAIL] $msg" -ForegroundColor Red; $script:failures++ }

$kv = "$(az keyvault list -g $ResourceGroupName --query '[0].name' -o tsv)".Trim()
if ($kv) {
    $p = az keyvault show -g $ResourceGroupName -n $kv --query 'properties' | ConvertFrom-Json
    if ($p.enableRbacAuthorization -and $p.enablePurgeProtection -and $p.publicNetworkAccess -eq 'Disabled') {
        Pass "Key Vault '$kv' enforces RBAC, purge protection, and publicNetworkAccess=Disabled"
    } else {
        Fail "Key Vault '$kv' posture mismatch"
    }
} else { Fail "No Key Vault found in $ResourceGroupName" }

$st = "$(az storage account list -g $ResourceGroupName --query '[0].name' -o tsv)".Trim()
if ($st) {
    $s = az storage account show -g $ResourceGroupName -n $st | ConvertFrom-Json
    if (-not $s.allowSharedKeyAccess -and -not $s.allowBlobPublicAccess -and $s.publicNetworkAccess -eq 'Disabled') {
        Pass "FileStorage '$st' disables shared keys, public blob access, and public network access"
    } else {
        Fail "FileStorage '$st' posture mismatch"
    }
} else { Fail "No Storage Account found in $ResourceGroupName" }

$cae = az containerapp env show -g $ResourceGroupName -n "cae-$NamePrefix" | ConvertFrom-Json
if ($cae.properties.vnetConfiguration.internal) {
    Pass "Container Apps Environment 'cae-$NamePrefix' is internal-only"
} else { Fail "Container Apps Environment is not internal-only" }

$mgmt = az containerapp show -g $ResourceGroupName -n bower-management-api | ConvertFrom-Json
if ($mgmt.properties.template.scale.minReplicas -eq 1 -and $mgmt.properties.template.scale.maxReplicas -eq 1) {
    Pass 'bower-management-api enforces single-writer scale (1..1)'
} else { Fail 'bower-management-api scale must be 1..1 for SQLite WAL' }

$web = az containerapp show -g $ResourceGroupName -n bower-web | ConvertFrom-Json
if (-not $web.properties.configuration.ingress.allowInsecure) {
    Pass 'bower-web enforces HTTPS-only ingress'
} else { Fail 'bower-web allows insecure HTTP ingress' }

$dcrs = @(az monitor data-collection rule list -g $ResourceGroupName | ConvertFrom-Json)
if ($dcrs.Count -ge 1) { Pass "Sentinel DCR provisioned ($($dcrs.Count) found)" } else { Fail 'No Sentinel DCR found' }

if ($failures -gt 0) { throw "Verification failed with $failures failure(s)." }
Write-Host "`nALL CHECKS PASSED." -ForegroundColor Green
