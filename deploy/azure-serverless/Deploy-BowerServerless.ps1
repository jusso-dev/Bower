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
    ./deploy/azure-serverless/Deploy-BowerServerless.ps1 -ResourceGroupName rg-bower-serverless -ParamsFile deploy/azure-serverless/parameters.bicepparam -Subscription <id-or-name> -Apply -PublishFunction
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [string]$Location = 'australiaeast',
    [Parameter(Mandatory)][string]$ParamsFile,
    [string]$Subscription = '',
    [switch]$Apply,
    [switch]$PublishFunction
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Apply -and -not $Subscription) {
    throw '-Apply requires -Subscription <id-or-name>. Refusing to deploy to the Azure CLI default subscription.'
}

# Pin every Azure CLI call to one subscription so the CLI default is never used by accident.
$script:AzExecutable = (Get-Command az -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
function az {
    if ($Subscription -and $args.Count -gt 0 -and $args[0] -ne 'bicep') { & $script:AzExecutable @args --subscription $Subscription }
    else { & $script:AzExecutable @args }
    if ($LASTEXITCODE -ne 0) {
        throw "az $($args[0]) failed with exit code $LASTEXITCODE."
    }
}

function Remove-BicepComments {
    param([Parameter(Mandatory)][string]$Text)
    $builder = [System.Text.StringBuilder]::new($Text.Length)
    $inBlock = $false
    $inString = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        $next = if ($i + 1 -lt $Text.Length) { $Text[$i + 1] } else { [char]0 }
        if ($inBlock) {
            if ($ch -eq '*' -and $next -eq '/') {
                $inBlock = $false
                [void]$builder.Append(' ')
                $i++
            }
            elseif ($ch -eq "`n") {
                [void]$builder.Append("`n")
            }
            continue
        }
        if ($inString) {
            [void]$builder.Append($ch)
            if ($ch -eq '\' -and $i + 1 -lt $Text.Length) {
                [void]$builder.Append($next)
                $i++
            }
            elseif ($ch -eq "'") {
                $inString = $false
            }
            continue
        }
        if ($ch -eq "'") {
            $inString = $true
            [void]$builder.Append($ch)
            continue
        }
        if ($ch -eq '/' -and $next -eq '/') {
            while ($i + 1 -lt $Text.Length -and $Text[$i + 1] -ne "`n") { $i++ }
            continue
        }
        if ($ch -eq '/' -and $next -eq '*') {
            $inBlock = $true
            $i++
            continue
        }
        if ($ch -ne "`r") {
            [void]$builder.Append($ch)
        }
    }
    return $builder.ToString()
}

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Resolve-Path (Join-Path $Here '../..')

if (-not (Test-Path $ParamsFile)) {
    throw "Parameter file not found: $ParamsFile"
}

$raw = Remove-BicepComments -Text (Get-Content -Path $ParamsFile -Raw)
if ($raw -match '(0\.0\.0\.0/0|::/0)') {
    throw "0.0.0.0/0 or ::/0 is refused in $ParamsFile. Specify explicit operator CIDRs or leave keyVaultAllowedIpCidrs empty."
}

if ($raw -notmatch '(?m)^\s*param\s+allowNonAustralianRegions\s*=\s*true(\s|$)') {
    if ($raw -match "(?m)^\s*param\s+location\s*=\s*'([^']+)'") {
        $loc = $Matches[1].ToLowerInvariant()
        if ($loc -notin @('australiaeast', 'australiasoutheast')) {
            throw "Region '$loc' is outside australiaeast/australiasoutheast. Set allowNonAustralianRegions = true only with written approval."
        }
    }
}

if ($raw -match '(?m)^\s*param\s+enablePrivateNetworking\s*=\s*true(\s|$)') {
    if ($raw -notmatch '(?m)^\s*param\s+enableApim\s*=\s*false(\s|$)') {
        $apimSku = if ($raw -match "(?m)^\s*param\s+apimSku\s*=\s*'([^']+)'") { $Matches[1] } else { 'BasicV2' }
        if ($apimSku -ne 'StandardV2') {
            throw "enablePrivateNetworking = true with APIM enabled requires apimSku = 'StandardV2' (got '$apimSku')."
        }
    }
    if ($raw -notmatch '(?m)^\s*param\s+enableDurableQueue\s*=\s*false(\s|$)') {
        $sbSku = if ($raw -match "(?m)^\s*param\s+serviceBusSku\s*=\s*'([^']+)'") { $Matches[1] } else { 'Standard' }
        if ($sbSku -ne 'Premium') {
            throw "enablePrivateNetworking = true with enableDurableQueue = true requires serviceBusSku = 'Premium' (got '$sbSku')."
        }
    }
}

if ($Apply -and $PublishFunction -and $raw -match '(?m)^\s*param\s+enablePrivateNetworking\s*=\s*true(\s|$)') {
    throw '-PublishFunction cannot reach a private Function App. Use deploy.sh with --package-storage, or publish from inside the VNet.'
}

Write-Host 'Target subscription:'
az account show --query '{subscription:name, id:id, tenant:tenantDefaultDomain}' -o table

Write-Host '[1/4] Compiling Bicep templates and parameter file...'
az bicep build --file (Join-Path $Here 'main.bicep') --stdout | Out-Null
az bicep build --file (Join-Path $Here 'modules/apim-integration.bicep') --stdout | Out-Null
az bicep build --file (Join-Path $Here 'modules/queue-alerts.bicep') --stdout | Out-Null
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
    $fnName = "$(az deployment group show -g $ResourceGroupName -n $deployName --query 'properties.outputs.functionAppName.value' -o tsv)".Trim()
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("bower-fn-" + [guid]::NewGuid().ToString('N'))
    $publishDir = Join-Path $tmpDir 'publish'
    $zipPath = Join-Path $tmpDir 'bower-function.zip'
    try {
        New-Item -ItemType Directory -Path $publishDir -Force | Out-Null
        Write-Host "[4/4] Publishing Bower.Functions.Collector (Release) and deploying to '$fnName'..."
        dotnet publish (Join-Path $Repo 'src/Bower.Functions.Collector/Bower.Functions.Collector.csproj') `
            --configuration Release --output $publishDir
        if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed.' }
        # Compress-Archive skips the hidden .azurefunctions folder on Linux and macOS, which breaks the package.
        [System.IO.Compression.ZipFile]::CreateFromDirectory($publishDir, $zipPath)

        # `az functionapp deployment source config-zip` ignores --subscription when it requests its token,
        # so it fails with an unexplained 403 when the CLI default is another tenant. Use a pinned token.
        $scm = "https://$fnName.scm.azurewebsites.net"
        $auth = @{ Headers = @{ Authorization = "Bearer $(az account get-access-token --query accessToken -o tsv)" }; SkipHttpErrorCheck = $true }
        $upload = Invoke-WebRequest @auth -Method Post -Uri "$scm/api/publish?RemoteBuild=false&Deployer=bower" `
            -InFile $zipPath -ContentType 'application/zip' -TimeoutSec 300
        if ($upload.StatusCode -notin 200, 202) {
            throw "Package upload returned HTTP $($upload.StatusCode). With private networking the publish endpoint is reachable only inside the VNet."
        }
        $deploymentId = ([string]$upload.Content).Trim().Trim('"')
        $state = $null
        foreach ($attempt in 1..60) {
            $state = (Invoke-RestMethod @auth -Uri "$scm/api/deployments/$deploymentId" -TimeoutSec 30).status
            if ($state -in 3, 4) { break }
            Start-Sleep -Seconds 5
        }
        if ($state -ne 4) { throw "Package deployment did not succeed (Kudu status '$state')." }

        # Instances still answer 404 for a few seconds after a publish; wait for a real healthy reply.
        $access = az functionapp show -g $ResourceGroupName -n $fnName --query 'publicNetworkAccess || properties.publicNetworkAccess' -o tsv
        if ($access -eq 'Enabled') {
            $healthy = 0
            foreach ($attempt in 1..24) {
                $probe = Invoke-WebRequest -Uri "https://$fnName.azurewebsites.net/health" -SkipHttpErrorCheck -TimeoutSec 30
                $healthy = if ($probe.StatusCode -eq 200) { $healthy + 1 } else { 0 }
                if ($healthy -ge 3) { break }
                Start-Sleep -Seconds 5
            }
            if ($healthy -lt 3) { throw '/health did not become healthy after the publish.' }
        }
        Write-Host "Function App package deployed to '$fnName'."
    }
    finally {
        if (Test-Path $tmpDir) { Remove-Item -Path $tmpDir -Recurse -Force }
    }
}

$privateHint = if ($raw -match '(?m)^\s*param\s+enablePrivateNetworking\s*=\s*true(\s|$)') { ' -Private' } else { '' }
Write-Host "`nDeployment complete. Verify the posture of this deployment with:"
Write-Host "  ./deploy/azure-serverless/Test-BowerServerless.ps1 -ResourceGroupName '$($ResourceGroupName -replace "'", "''")' -Subscription '$($Subscription -replace "'", "''")'$privateHint"
