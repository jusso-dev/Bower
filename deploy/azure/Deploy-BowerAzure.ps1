#Requires -Version 7.3
<#
.SYNOPSIS
    Plan-first idempotent deployment script for Bower on Microsoft Azure (PowerShell 7.3+).
.DESCRIPTION
    Validates parameters, compiles Bicep templates, optionally builds pinned linux/amd64 images
    in Azure Container Registry using ACR Tasks BuildKit, previews changes with what-if, and
    applies only when -Apply is explicitly supplied.
.EXAMPLE
    ./deploy/azure/Deploy-BowerAzure.ps1 -ResourceGroupName rg-bower-prod -ParamsFile deploy/azure/parameters.bicepparam
.EXAMPLE
    ./deploy/azure/Deploy-BowerAzure.ps1 -ResourceGroupName rg-bower-prod -ParamsFile deploy/azure/parameters.bicepparam -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [string]$Location = 'australiaeast',
    [Parameter(Mandatory)][string]$ParamsFile,
    [string]$Subscription = '',
    [string]$AcrName = '',
    [switch]$BuildImages,
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Pin every Azure CLI call to one subscription when -Subscription is supplied.
$script:AzExecutable = (Get-Command az -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
function Invoke-Az {
    if ($Subscription) { & $script:AzExecutable @args --subscription $Subscription }
    else { & $script:AzExecutable @args }
    if ($LASTEXITCODE -ne 0) {
        throw "az $($args[0]) failed with exit code $LASTEXITCODE."
    }
}

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Resolve-Path (Join-Path $Here '../..')

if (-not (Test-Path $ParamsFile)) {
    throw "Parameter file not found: $ParamsFile"
}

$raw = (Get-Content -Path $ParamsFile | Where-Object { $_ -notmatch '^\s*//' }) -join "`n"
if ($raw -match ":latest['`"]?") {
    throw "Floating ':latest' image tag detected in $ParamsFile. Pin immutable @sha256 digests."
}

if ($raw -match '0\.0\.0\.0/0' -and $raw -notmatch 'param\s+allowInternetIngress\s*=\s*true') {
    throw "0.0.0.0/0 detected in $ParamsFile without allowInternetIngress = true."
}

if ($raw -notmatch 'param\s+allowNonAustralianRegion\s*=\s*true') {
    if ($raw -match "param\s+location\s*=\s*'([^']+)'") {
        $loc = $Matches[1].ToLowerInvariant()
        if ($loc -notin @('australiaeast', 'australiasoutheast', 'australiacentral', 'australiacentral2')) {
            throw "Region '$loc' is outside Australia. Set allowNonAustralianRegion = true only with written approval."
        }
    }
}

Write-Host '[1/4] Compiling Bicep templates and parameter file...'
Invoke-Az bicep build --file (Join-Path $Here 'main.bicep') --stdout | Out-Null
Invoke-Az bicep build --file (Join-Path $Here 'acr.bicep') --stdout | Out-Null
Invoke-Az bicep build-params --file $ParamsFile --stdout | Out-Null

if ($BuildImages) {
    if ([string]::IsNullOrWhiteSpace($AcrName)) {
        throw '-AcrName is required when -BuildImages is specified.'
    }
    $bowerVersion = (Get-Content (Join-Path $Repo 'VERSION') -Raw).Trim()
    $commitSha = (git -C $Repo rev-parse --short=7 HEAD).Trim()
    $tag = "$bowerVersion-$commitSha"
    Write-Host "[2/4] Building linux/amd64 images in ACR '$AcrName' ($tag)..."
    Invoke-Az acr run --registry $AcrName --resource-group $ResourceGroupName `
        --file (Join-Path $Here 'acr-build.yaml') --platform linux/amd64 `
        --set "TAG=$tag" --set "BOWER_VERSION=$bowerVersion" $Repo
    $server = "$(Invoke-Az acr show -g $ResourceGroupName -n $AcrName --query loginServer -o tsv)".Trim()
    foreach ($img in @('bower-collector', 'bower-management', 'bower-web')) {
        $digest = "$(Invoke-Az acr repository show --name $AcrName --image "${img}:${tag}" --query digest -o tsv)".Trim()
        Write-Host "  Pinned digest: $server/$img@$digest"
    }
}

$rgExists = Invoke-Az group exists --name $ResourceGroupName | ConvertFrom-Json
if (-not $rgExists) {
    if (-not $Apply) {
        Write-Host "Resource group '$ResourceGroupName' does not exist yet; re-run with -Apply to create it."
        return
    }
    Invoke-Az group create --name $ResourceGroupName --location $Location --tags application=bower managed-by=bicep | Out-Null
}

$deployName = "bower-azure-$(Get-Date -AsUTC -Format 'yyyyMMddHHmmss')"
Write-Host "[3/4] Running plan-only what-if preview ($deployName)..."
Invoke-Az deployment group what-if `
    --resource-group $ResourceGroupName `
    --name $deployName `
    --template-file (Join-Path $Here 'main.bicep') `
    --parameters $ParamsFile

if (-not $Apply) {
    Write-Host "`nPlan preview complete. No Azure resources were modified. Re-run with -Apply once approved."
    return
}

Write-Host "[4/4] Applying Bicep deployment '$deployName'..."
Invoke-Az deployment group create `
    --resource-group $ResourceGroupName `
    --name $deployName `
    --template-file (Join-Path $Here 'main.bicep') `
    --parameters $ParamsFile `
    --query 'properties.outputs' -o table
