function Deploy-BowerAzureFunction {
    <#
    .SYNOPSIS
    Plans (default) or applies the Bower Azure Function collector from deploy/azure-function/main.bicep.

    .DESCRIPTION
    Wraps `az deployment group what-if` (default) and `az deployment group create`
    (-Apply) for the Azure Function collector that serves the /v1/events contract with
    Entra authentication and forwards to the Logs Ingestion API.

    Parameters map one-to-one to the template: location, namePrefix, dcrResourceId,
    logsIngestionEndpoint, streamName, entraTenantId, entraAudience, producerScopesJson
    (read from -ProducerScopesPath) and the optional userAssignedIdentityResourceId,
    producerClaim and privacyProfilePath. -WhatIf runs nothing. -Apply deploys only after
    ShouldProcess confirmation (ConfirmImpact High).

    .PARAMETER ResourceGroupName
    Target resource group.

    .PARAMETER Location
    Azure region identifier, for example australiaeast.

    .PARAMETER NamePrefix
    Resource name prefix (3-40 letters, digits or hyphens). Default bower.

    .PARAMETER DcrResourceId
    Resource ID of the Bower data collection rule (from Deploy-BowerSentinelResource).

    .PARAMETER LogsIngestionEndpoint
    HTTPS logs ingestion endpoint of the data collection endpoint.

    .PARAMETER StreamName
    DCR stream name. Default Custom-BowerSecurity.

    .PARAMETER EntraTenantId
    Entra tenant ID that issues tokens for callers.

    .PARAMETER EntraAudience
    Accepted token audience (application ID URI or client ID of the Function's app registration).

    .PARAMETER ProducerScopesPath
    Producer scopes JSON file (same format as the collector's BOWER_PRODUCER_SCOPES_FILE).
    Required: without scopes the Function denies every producer.

    .PARAMETER ProducerClaim
    Token claim that names the producer: oid (default) or azp.

    .PARAMETER PrivacyProfilePath
    Privacy profile path inside the published Function package (for example
    config/privacy.yaml). Omit to use the built-in default privacy profile.

    .PARAMETER UserAssignedIdentityResourceId
    Optional user-assigned managed identity resource ID for ingestion.

    .PARAMETER SubscriptionId
    Subscription to target. Defaults to the az CLI's current subscription.

    .PARAMETER DeploymentName
    Deployment name. Default bower-azure-function.

    .PARAMETER TemplatePath
    Bicep template path. Defaults to deploy/azure-function/main.bicep in this repository.

    .PARAMETER AzPath
    Path to the az executable. Defaults to az on PATH.

    .PARAMETER Apply
    Deploy instead of planning. Requires confirmation.

    .EXAMPLE
    Deploy-BowerAzureFunction -ResourceGroupName rg-bower -Location australiaeast `
        -DcrResourceId /subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-sentinel/providers/Microsoft.Insights/dataCollectionRules/bower-dcr `
        -LogsIngestionEndpoint https://bower-dce.australiaeast-1.ingest.monitor.azure.com `
        -EntraTenantId 11111111-2222-3333-4444-555555555555 -EntraAudience api://bower-function `
        -ProducerScopesPath ./producer-scopes.json

    Returns the what-if plan. Nothing is changed.

    .EXAMPLE
    Deploy-BowerAzureFunction @functionParameters -Apply -Confirm:$false

    Deploys a reviewed configuration without prompting (for approved automation).

    .OUTPUTS
    Bower.DeploymentPlan
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType('Bower.DeploymentPlan')]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[-\w\._\(\)]{1,90}\z')]
        [string] $ResourceGroupName,

        [Parameter(Mandatory)]
        [ValidateScript({ $_ -cmatch '^[a-z][a-z0-9]{1,39}\z' }, ErrorMessage = 'Use an Azure region identifier, such as australiaeast.')]
        [string] $Location,

        [ValidateScript({ $_ -cmatch '^[A-Za-z0-9][A-Za-z0-9-]{2,39}\z' }, ErrorMessage = 'Name prefix must contain 3-40 letters, digits or hyphens.')]
        [string] $NamePrefix = 'bower',

        [Parameter(Mandatory)]
        [ValidatePattern('^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/\s\x00-\x1F\x7F]+/providers/Microsoft\.Insights/dataCollectionRules/[^/\s\x00-\x1F\x7F]+\z')]
        [string] $DcrResourceId,

        [Parameter(Mandatory)]
        [ValidateScript({
                if ($_ -match '[\x00-\x1F\x7F-\x9F]') { return $false }
                $uri = $null
                [uri]::TryCreate($_, [System.UriKind]::Absolute, [ref]$uri) -and -not [string]::IsNullOrWhiteSpace($uri.Host) -and $uri.Scheme -eq 'https' -and -not $uri.UserInfo -and -not $uri.Query -and -not $uri.Fragment
            }, ErrorMessage = 'Logs ingestion endpoint must be an https URI with a host, without control characters, query or fragment.')]
        [string] $LogsIngestionEndpoint,

        [ValidatePattern('^Custom-[A-Za-z0-9_]{1,100}\z')]
        [string] $StreamName = 'Custom-BowerSecurity',

        [Parameter(Mandatory)]
        [ValidateScript({ $_ -ne [guid]::Empty }, ErrorMessage = 'Tenant ID must not be the zero GUID.')]
        [guid] $EntraTenantId,

        [Parameter(Mandatory)]
        [ValidateLength(1, 256)]
        [string] $EntraAudience,

        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf }, ErrorMessage = 'Producer scopes file was not found.')]
        [string] $ProducerScopesPath,

        [ValidateSet('oid', 'azp')]
        [string] $ProducerClaim = 'oid',

        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}\z')]
        [string] $PrivacyProfilePath,

        [ValidatePattern('^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/\s\x00-\x1F\x7F]+/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/[^/\s\x00-\x1F\x7F]+\z')]
        [string] $UserAssignedIdentityResourceId,

        [guid] $SubscriptionId,

        [ValidatePattern('^[-\w\.\(\)]{1,64}\z')]
        [string] $DeploymentName = 'bower-azure-function',

        [string] $TemplatePath,

        [string] $AzPath,

        [switch] $Apply
    )

    try {
        if (Test-BowerCliHasUnpairedSurrogate -Value $LogsIngestionEndpoint) {
            throw [System.ArgumentException]::new('Logs ingestion endpoint must not contain unpaired UTF-16 surrogates.')
        }
        if ([string]::IsNullOrWhiteSpace($EntraAudience) -or $EntraAudience -match '[\s\x00-\x1F\x7F-\x9F]' -or (Test-BowerCliHasUnpairedSurrogate -Value $EntraAudience)) {
            throw [System.ArgumentException]::new('EntraAudience must not contain whitespace, control characters or unpaired UTF-16 surrogates.')
        }
        if ($PrivacyProfilePath -and $PrivacyProfilePath -match '(^|/)\.\.?(/|$)') {
            throw [System.ArgumentException]::new('PrivacyProfilePath must not contain dot segments.')
        }
        $template = Resolve-BowerTemplatePath -Path $TemplatePath -Default 'deploy/azure-function/main.bicep'
        $resolvedScopesPath = (Resolve-Path -LiteralPath $ProducerScopesPath -ErrorAction Stop).ProviderPath
        if ([System.IO.FileInfo]::new($resolvedScopesPath).Length -gt (262144 + 3)) {
            throw [System.ArgumentException]::new('Producer scopes file exceeds the 256 KiB limit.')
        }
        $scopeBytes = [System.IO.File]::ReadAllBytes($resolvedScopesPath)
        $scopeOffset = if ($scopeBytes.Length -ge 3 -and $scopeBytes[0] -eq 0xEF -and $scopeBytes[1] -eq 0xBB -and $scopeBytes[2] -eq 0xBF) { 3 } else { 0 }
        if (($scopeBytes.Length - $scopeOffset) -gt 262144) {
            throw [System.ArgumentException]::new('Producer scopes file exceeds the 256 KiB limit.')
        }
        $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
        $scopeText = $strictUtf8.GetString($scopeBytes, $scopeOffset, $scopeBytes.Length - $scopeOffset)
        try {
            # Syntax-check and compact before it becomes an app setting; -NoEnumerate keeps
            # a one-entry array an array.
            $scopes = ConvertFrom-Json -InputObject $scopeText -Depth 16 -NoEnumerate -ErrorAction Stop
        }
        catch {
            throw [System.ArgumentException]::new('Producer scopes file is not valid JSON.')
        }
        if ($scopes -isnot [array]) {
            throw [System.ArgumentException]::new('Producer scopes file must contain a JSON array.')
        }
        $scopesJson = ConvertTo-Json -InputObject $scopes -Depth 16 -Compress
        $parameters = [ordered]@{
            location              = $Location
            namePrefix            = $NamePrefix
            dcrResourceId         = $DcrResourceId
            logsIngestionEndpoint = $LogsIngestionEndpoint
            streamName            = $StreamName
            entraTenantId         = $EntraTenantId.ToString()
            entraAudience         = $EntraAudience
            producerScopesJson    = $scopesJson
            producerClaim         = $ProducerClaim
        }
        if ($PrivacyProfilePath) {
            $parameters.privacyProfilePath = $PrivacyProfilePath
        }
        if ($UserAssignedIdentityResourceId) {
            $parameters.userAssignedIdentityResourceId = $UserAssignedIdentityResourceId
        }

        $target = "resource group '$ResourceGroupName' (Azure Function '$NamePrefix')"
        $mode = if ($Apply) {
            if ($PSCmdlet.ShouldProcess($target, 'Deploy Bower Azure Function (az deployment group create)')) { 'Apply' } else { 'Preview' }
        }
        elseif ($WhatIfPreference) {
            $null = $PSCmdlet.ShouldProcess($target, 'Plan Bower Azure Function (az deployment group what-if)')
            'Preview'
        }
        else {
            'Plan'
        }

        Invoke-BowerAzDeployment -Name 'azure-function' -TemplatePath $template -ResourceGroupName $ResourceGroupName `
            -SubscriptionId $(if ($PSBoundParameters.ContainsKey('SubscriptionId')) { $SubscriptionId.ToString() }) `
            -DeploymentName $DeploymentName -Parameters $parameters -Mode $mode -AzPath $AzPath -RemainingChecks @(
            'Review the what-if output before -Apply.',
            'Grant callers an Entra app role or token for the Function audience; never use function keys in URLs.',
            'Send a canary with Send-BowerSecurityEvent -Target AzureFunction and verify it in the workspace.'
        )
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
