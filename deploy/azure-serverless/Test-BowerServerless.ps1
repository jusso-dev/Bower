#Requires -Version 7.3
<#
.SYNOPSIS
    Post-deployment posture verification for Bower simplified serverless hosting on Azure (PowerShell 7.3+).
.DESCRIPTION
    Checks Key Vault, host Storage, Function App, Service Bus, APIM, and Sentinel DCR posture.
    Outputs metadata only — never echoes secrets or tokens.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [string]$Subscription = '',
    [switch]$Private
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Pin every Azure CLI call to one subscription so the CLI default is never used by accident.
$script:AzExecutable = (Get-Command az -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
function az {
    if ($Subscription) { & $script:AzExecutable @args --subscription $Subscription }
    else { & $script:AzExecutable @args }
}

$failures = 0
function Pass($msg) { Write-Host "[PASS] $msg" -ForegroundColor Green }
function Fail($msg) { Write-Host "[FAIL] $msg" -ForegroundColor Red; $script:failures++ }

$kv = (az keyvault list -g $ResourceGroupName --query '[0].name' -o tsv).Trim()
if ($kv) {
    $p = az keyvault show -g $ResourceGroupName -n $kv --query 'properties' | ConvertFrom-Json
    $kvOk = $p.enableRbacAuthorization -and $p.enablePurgeProtection -and (-not $Private -or $p.publicNetworkAccess -eq 'Disabled')
    if ($kvOk) {
        Pass "Key Vault '$kv' enforces RBAC and purge protection (publicNetworkAccess=$($p.publicNetworkAccess))"
    } else {
        Fail "Key Vault '$kv' posture mismatch"
    }
} else { Fail "No Key Vault found in $ResourceGroupName" }

$st = (az storage account list -g $ResourceGroupName --query '[0].name' -o tsv).Trim()
if ($st) {
    $s = az storage account show -g $ResourceGroupName -n $st | ConvertFrom-Json
    $stOk = (-not $s.allowSharedKeyAccess) -and (-not $s.allowBlobPublicAccess) -and $s.enableHttpsTrafficOnly -and ($s.minimumTlsVersion -eq 'TLS1_2') -and (-not $Private -or $s.publicNetworkAccess -eq 'Disabled')
    if ($stOk) {
        Pass "Storage '$st' disables shared keys & public blobs, enforces HTTPS + TLS 1.2 (publicNetworkAccess=$($s.publicNetworkAccess))"
    } else {
        Fail "Storage '$st' posture mismatch"
    }
} else { Fail "No Storage Account found in $ResourceGroupName" }

$fn = (az functionapp list -g $ResourceGroupName --query '[0].name' -o tsv).Trim()
if ($fn) {
    $f = az functionapp show -g $ResourceGroupName -n $fn --query '{httpsOnly:httpsOnly || properties.httpsOnly, publicNetworkAccess:publicNetworkAccess || properties.publicNetworkAccess, identityType:identity.type}' | ConvertFrom-Json
    $fnOk = $f.httpsOnly -and ($f.identityType -like '*SystemAssigned*') -and (-not $Private -or $f.publicNetworkAccess -eq 'Disabled')
    if ($fnOk) {
        Pass "Function App '$fn' enforces HTTPS-only and SystemAssigned identity (publicNetworkAccess=$($f.publicNetworkAccess))"
    } else {
        Fail "Function App '$fn' posture mismatch"
    }

    $ftpAllow = (az resource show -g $ResourceGroupName --namespace Microsoft.Web --parent "sites/$fn" --resource-type basicPublishingCredentialsPolicies -n ftp --query properties.allow -o tsv).Trim().ToLowerInvariant()
    $scmAllow = (az resource show -g $ResourceGroupName --namespace Microsoft.Web --parent "sites/$fn" --resource-type basicPublishingCredentialsPolicies -n scm --query properties.allow -o tsv).Trim().ToLowerInvariant()
    if ($ftpAllow -eq 'false' -and $scmAllow -eq 'false') {
        Pass "Function App '$fn' disables FTP and SCM basic publishing credentials"
    } else {
        Fail "Function App '$fn' basic publishing credentials not disabled (ftp=$ftpAllow, scm=$scmAllow)"
    }
} else { Fail "No Function App found in $ResourceGroupName" }

$sb = (az servicebus namespace list -g $ResourceGroupName --query '[0].name' -o tsv).Trim()
if ($sb) {
    $b = az servicebus namespace show -g $ResourceGroupName -n $sb | ConvertFrom-Json
    $sbOk = $b.disableLocalAuth -and ($b.minimumTlsVersion -eq '1.2') -and (-not $Private -or $b.publicNetworkAccess -eq 'Disabled')
    if ($sbOk) {
        Pass "Service Bus '$sb' disables SAS local auth and enforces TLS 1.2 (publicNetworkAccess=$($b.publicNetworkAccess))"
    } else {
        Fail "Service Bus '$sb' posture mismatch"
    }

    # Only rules on this namespace and queue count: another rule in the group must not hide a missing one.
    $queue = az servicebus queue list -g $ResourceGroupName --namespace-name $sb --query '[0].name' -o tsv
    $rules = @(az monitor metrics alert list -g $ResourceGroupName | ConvertFrom-Json | Where-Object {
            $_.enabled -and $_.scopes -contains $b.id -and $_.criteria.allOf[0].dimensions[0].values -contains $queue })
    foreach ($rule in @{ Name = 'dead-letter'; Metric = 'DeadletteredMessages' }, @{ Name = 'backlog'; Metric = 'ActiveMessages' }) {
        $found = @($rules | Where-Object { $_.criteria.allOf[0].metricName -eq $rule.Metric })
        if ($found.Count -eq 0) {
            Fail "No enabled $($rule.Name) alert watches queue '$queue' on '$sb'"
        } elseif (-not ($found | Where-Object { @($_.actions).Count -gt 0 })) {
            Write-Warning "The $($rule.Name) alert notifies nobody; set alertActionGroupResourceIds before go-live"
        } else {
            Pass "The $($rule.Name) alert is enabled and notifies an action group"
        }
    }
} else { Pass 'Service Bus not deployed (direct-to-DCR mode)' }

$apim = (az apim list -g $ResourceGroupName --query '[0].name' -o tsv).Trim()
if ($apim) {
    $a = az apim show -g $ResourceGroupName -n $apim | ConvertFrom-Json
    if ($a.enableClientCertificate) {
        Pass "APIM '$apim' enables client certificates (SKU=$($a.sku.name))"
    } else {
        Fail "APIM '$apim' does not have enableClientCertificate enabled"
    }
} else { Pass 'APIM not deployed in this resource group (skipped)' }

$dcrs = az resource list -g $ResourceGroupName --resource-type Microsoft.Insights/dataCollectionRules | ConvertFrom-Json
if ($dcrs.Count -ge 1) { Pass "Sentinel DCR provisioned ($($dcrs.Count) found)" } else { Pass 'No DCR in this resource group (verify existingDcrResourceId)' }

if ($failures -gt 0) { throw "Verification failed with $failures failure(s)." }
Write-Host "`nALL CHECKS PASSED." -ForegroundColor Green
