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
    [string]$AcrName = '',
    [switch]$BuildImages,
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Resolve-Path (Join-Path $Here '../..')

if (-not (Test-Path $ParamsFile)) {
    throw "Parameter file not found: $ParamsFile"
}

$raw = (Get-Content -Path $ParamsFile | Where-Object { $_ -notmatch '^\s*//' }) -join "`n"
if ($raw -match ":latest['`"]?") {
    throw "Floating ':latest' image tag detected in $ParamsFile. Pin immutable @sha256 digests."
}

Write-Host '[1/4] Compiling Bicep templates and parameter file...'
az bicep build --file (Join-Path $Here 'main.bicep') --stdout | Out-Null
az bicep build --file (Join-Path $Here 'acr.bicep') --stdout | Out-Null
az bicep build-params --file $ParamsFile --stdout | Out-Null

if ($BuildImages) {
    if ([string]::IsNullOrWhiteSpace($AcrName)) {
        throw '-AcrName is required when -BuildImages is specified.'
    }
    $bowerVersion = (Get-Content (Join-Path $Repo 'VERSION') -Raw).Trim()
    $commitSha = (git -C $Repo rev-parse --short=7 HEAD).Trim()
    $tag = "$bowerVersion-$commitSha"
    Write-Host "[2/4] Building linux/amd64 images in ACR '$AcrName' ($tag)..."
    az acr run --registry $AcrName --resource-group $ResourceGroupName `
        --file (Join-Path $Here 'acr-build.yaml') --platform linux/amd64 `
        --set "TAG=$tag" --set "BOWER_VERSION=$bowerVersion" $Repo
    $server = (az acr show -g $ResourceGroupName -n $AcrName --query loginServer -o tsv).Trim()
    foreach ($img in @('bower-collector', 'bower-management', 'bower-web')) {
        $digest = (az acr repository show --name $AcrName --image "${img}:${tag}" --query digest -o tsv).Trim()
        Write-Host "  Pinned digest: $server/$img@$digest"
    }
}

$rgExists = az group exists --name $ResourceGroupName | ConvertFrom-Json
if (-not $rgExists) {
    if (-not $Apply) {
        Write-Host "Resource group '$ResourceGroupName' does not exist yet; re-run with -Apply to create it."
        return
    }
    az group create --name $ResourceGroupName --location $Location --tags application=bower managed-by=bicep | Out-Null
}

$deployName = "bower-azure-$(Get-Date -AsUTC -Format 'yyyyMMddHHmmss')"
Write-Host "[3/4] Running plan-only what-if preview ($deployName)..."
az deployment group what-if `
    --resource-group $ResourceGroupName `
    --name $deployName `
    --template-file (Join-Path $Here 'main.bicep') `
    --parameters $ParamsFile

if (-not $Apply) {
    Write-Host "`nPlan preview complete. No Azure resources were modified. Re-run with -Apply once approved."
    return
}

Write-Host "[4/4] Applying Bicep deployment '$deployName'..."
az deployment group create `
    --resource-group $ResourceGroupName `
    --name $deployName `
    --template-file (Join-Path $Here 'main.bicep') `
    --parameters $ParamsFile `
    --query 'properties.outputs' -o table
