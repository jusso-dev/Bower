#Requires -Version 7.3
<#
.SYNOPSIS
    Plan-first idempotent deployment script for Bower simplified serverless hosting on Azure (PowerShell 7.3+).
.DESCRIPTION
    Validates parameters, compiles Bicep templates, previews changes with what-if, applies only
    when -Apply is explicitly supplied, and optionally builds and ZIP-deploys Bower.Functions.Collector
    without Docker or ACR.
.EXAMPLE
    ./deploy/azure-serverless/Deploy-BowerServerless.ps1 -ResourceGroupName rg-bower-serverless -ParamsFile deploy/azure-serverless/parameters.bicepparam
.EXAMPLE
    ./deploy/azure-serverless/Deploy-BowerServerless.ps1 -ResourceGroupName rg-bower-serverless -ParamsFile deploy/azure-serverless/parameters.bicepparam -Apply -PublishFunction
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [string]$Location = 'australiaeast',
    [Parameter(Mandatory)][string]$ParamsFile,
    [switch]$Apply,
    [switch]$PublishFunction
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Resolve-Path (Join-Path $Here '../..')

if (-not (Test-Path $ParamsFile)) {
    throw "Parameter file not found: $ParamsFile"
}

$raw = (Get-Content -Path $ParamsFile | Where-Object { $_ -notmatch '^\s*//' }) -join "`n"
if ($raw -match '0\.0\.0\.0/0') {
    throw "0.0.0.0/0 is refused in $ParamsFile. Specify explicit operator IPv4 CIDRs or leave keyVaultAllowedIpCidrs empty."
}

if ($raw -notmatch 'param\s+allowNonAustralianRegions\s*=\s*true') {
    if ($raw -match "param\s+location\s*=\s*'([^']+)'") {
        $loc = $Matches[1].ToLowerInvariant()
        if ($loc -notin @('australiaeast', 'australiasoutheast')) {
            throw "Region '$loc' is outside australiaeast/australiasoutheast. Set allowNonAustralianRegions = true only with written approval."
        }
    }
}

Write-Host '[1/4] Compiling Bicep templates and parameter file...'
az bicep build --file (Join-Path $Here 'main.bicep') --stdout | Out-Null
az bicep build --file (Join-Path $Here 'modules/apim-integration.bicep') --stdout | Out-Null
az bicep build-params --file $ParamsFile --stdout | Out-Null

$rgExists = az group exists --name $ResourceGroupName | ConvertFrom-Json
if (-not $rgExists) {
    if (-not $Apply) {
        Write-Host "Resource group '$ResourceGroupName' does not exist yet; re-run with -Apply to create it."
        return
    }
    az group create --name $ResourceGroupName --location $Location --tags application=bower hosting=azure-serverless managed-by=bicep | Out-Null
}

$deployName = "bower-serverless-$(Get-Date -AsUTC -Format 'yyyyMMddHHmmss')"
Write-Host "[2/4] Running plan-only what-if preview ($deployName)..."
az deployment group what-if `
    --resource-group $ResourceGroupName `
    --name $deployName `
    --template-file (Join-Path $Here 'main.bicep') `
    --parameters $ParamsFile

if (-not $Apply) {
    Write-Host "`nPlan preview complete. No Azure resources were modified. Re-run with -Apply once approved."
    return
}

Write-Host "[3/4] Applying Bicep deployment '$deployName'..."
az deployment group create `
    --resource-group $ResourceGroupName `
    --name $deployName `
    --template-file (Join-Path $Here 'main.bicep') `
    --parameters $ParamsFile `
    --query 'properties.outputs' -o table

if ($PublishFunction) {
    $fnName = (az deployment group show -g $ResourceGroupName -n $deployName --query 'properties.outputs.functionAppName.value' -o tsv).Trim()
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("bower-fn-" + [guid]::NewGuid().ToString('N'))
    $publishDir = Join-Path $tmpDir 'publish'
    $zipPath = Join-Path $tmpDir 'bower-function.zip'
    try {
        New-Item -ItemType Directory -Path $publishDir -Force | Out-Null
        Write-Host "[4/4] Publishing Bower.Functions.Collector (Release) and deploying to '$fnName'..."
        dotnet publish (Join-Path $Repo 'src/Bower.Functions.Collector/Bower.Functions.Collector.csproj') `
            --configuration Release --output $publishDir
        Compress-Archive -Path (Join-Path $publishDir '*') -DestinationPath $zipPath -Force
        az functionapp deployment source config-zip `
            --resource-group $ResourceGroupName `
            --name $fnName `
            --src $zipPath -o none
        Write-Host "Function App package deployed to '$fnName'."
    }
    finally {
        if (Test-Path $tmpDir) { Remove-Item -Path $tmpDir -Recurse -Force }
    }
}

Write-Host "`nDeployment complete. Run ./deploy/azure-serverless/Test-BowerServerless.ps1 -ResourceGroupName $ResourceGroupName to verify posture."
