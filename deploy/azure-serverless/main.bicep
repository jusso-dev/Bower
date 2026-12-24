// Simplified serverless Azure hosting stack for Bower:
//   Azure API Management + Azure Functions Collector (Flex Consumption) + Azure Service Bus
//   + Azure Key Vault + Canonical Sentinel DCE/DCR (BowerSecurity_CL).
//
// Omits Container Apps, ACR, Management Console/API, Premium NFSv3 FileStorage, and
// Application Gateway WAF v2 so teams can host durable serverless security telemetry
// collection with a single plan-first Bicep deployment and zero container builds.
//
// Plan-only by default: review with `az deployment group what-if` (or `./deploy/azure-serverless/deploy.sh`
// without `--apply`) before creating or changing Azure resources.
// See docs/azure/serverless-hosting.md and docs/deployment/azure-function.md.
targetScope = 'resourceGroup'

// ============================================================================
// Parameters
// ============================================================================

@description('Azure region for all resources. Defaults to australiaeast; non-Australian regions are refused unless allowNonAustralianRegions is true.')
param location string = 'australiaeast'

@description('Explicitly allow deployment outside australiaeast / australiasoutheast.')
param allowNonAustralianRegions bool = false

@description('Short Bower resource name prefix (lowercase letters, digits, hyphens; 3-14 chars).')
@minLength(3)
@maxLength(14)
param namePrefix string = 'bower'

@description('Environment stamp applied to Azure resource tags (for example dev, staging, prod).')
@minLength(2)
@maxLength(24)
param environmentName string = 'prod'

// --- Microsoft Entra ID & Producer Scopes ---

@description('Entra tenant (directory) ID that issues Bower.Producer tokens.')
@minLength(32)
param entraTenantId string

@description('Exact Bower Ingest API application (client) ID used as the Entra v2 token audience.')
@minLength(4)
param entraAudience string

@description('Optional Entra audience for operator DLQ inspection and replay routes. Empty reuses entraAudience.')
param operatorAudience string = ''

@description('Claim that names producers in producer scopes: oid (service principal object ID) or azp (client ID).')
@allowed([
  'oid'
  'azp'
])
param producerClaim string = 'oid'

@description('Producer scopes JSON array (same format as BOWER_PRODUCER_SCOPES_FILE). Not a secret. Empty array denies every event.')
param producerScopesJson string = '[]'

@description('Optional privacy profile path inside the deployed Function package, for example config/privacy.yaml.')
param privacyProfilePath string = ''

// --- Sentinel / Log Analytics / DCR ---

@description('Existing Log Analytics workspace name in this resource group. Leave empty to create a new workspace (ignored when existingDcrResourceId is set).')
param existingWorkspaceName string = ''

@description('Optional existing Log Analytics workspace resource ID (in another RG/subscription) for Application Insights, Key Vault, and APIM diagnostics when using existingDcrResourceId.')
param existingWorkspaceResourceId string = ''

@description('Log Analytics retention in days when creating a new workspace (minimum 90 recommended).')
@minValue(30)
@maxValue(730)
param logRetentionInDays int = 365

@description('Onboard Microsoft Sentinel (SecurityInsights) onto a newly created Log Analytics workspace.')
param enableSentinelOnboarding bool = false

@description('Optional existing Data Collection Rule resource ID. Leave empty to deploy the canonical BowerSecurity_CL table, DCE, and DCR via deploy/bicep/main.bicep.')
param existingDcrResourceId string = ''

@description('Optional existing Logs Ingestion endpoint (https://...ingest.monitor.azure.com). Required when existingDcrResourceId is set.')
param existingLogsIngestionEndpoint string = ''

@description('DCR input stream name.')
param streamName string = 'Custom-BowerSecurity'

// --- Azure Functions Collector & Durable Queue ---

@description('Enable durable Service Bus intake queue with duplicate detection, DLQ, and Table Storage identity conflict guard (enabled by default so events are not lost during Sentinel/DCR outages).')
param enableDurableQueue bool = true

@description('Service Bus SKU. Standard for simple hosting; Premium is required when enablePrivateNetworking is true.')
@allowed([
  'Standard'
  'Premium'
])
param serviceBusSku string = 'Standard'

@description('Service Bus messaging units when serviceBusSku is Premium (ignored for Standard).')
@allowed([
  1
  2
  4
  8
  16
])
param serviceBusCapacity int = 1

@description('Service Bus queue name for redacted, policy-approved events.')
@minLength(1)
@maxLength(128)
param serviceBusQueueName string = 'bower-events'

@description('Service Bus duplicate detection window (ISO 8601 duration, for example PT10M or PT1H).')
param duplicateDetectionWindow string = 'PT10M'

@description('Maximum delivery attempts before Service Bus dead-letters a retrying message.')
@minValue(1)
@maxValue(100)
param maxDeliveryCount int = 10

@description('Action group resource IDs notified when events are dead-lettered or backing up. Empty records the alerts in Azure Monitor but notifies nobody.')
param alertActionGroupResourceIds array = []

@description('Queued events above which the backlog alert fires.')
@minValue(1)
param queueBacklogAlertThreshold int = 5000

@description('Maximum on-demand Function instances (Flex Consumption).')
@minValue(1)
@maxValue(1000)
param maximumInstanceCount int = 40

@description('Function instance memory size in MB.')
@allowed([
  512
  2048
  4096
])
param instanceMemoryMB int = 2048

@description('Concurrent HTTP executions per Function instance.')
@minValue(1)
@maxValue(1000)
param httpPerInstanceConcurrency int = 16

@description('Host storage redundancy.')
@allowed([
  'Standard_LRS'
  'Standard_ZRS'
])
param storageSku string = 'Standard_ZRS'

// --- Azure API Management ---

@description('Deploy Azure API Management in front of the Function App for Pattern A (internal Entra) and Pattern B (external partner mTLS) ingest.')
param enableApim bool = true

@description('APIM SKU. BasicV2 for simple hosting; StandardV2 is required when enablePrivateNetworking is true.')
@allowed([
  'BasicV2'
  'StandardV2'
])
param apimSku string = 'BasicV2'

@description('APIM capacity units.')
@minValue(1)
@maxValue(10)
param apimCapacity int = 1

@description('Publisher display name shown in APIM metadata.')
param publisherName string = 'Bower Security Telemetry'

@description('Publisher contact email for APIM service notifications (required when enableApim is true).')
param publisherEmail string = ''

@description('Pattern A (internal) per-caller rate limit calls per renewal window.')
@minValue(1)
param internalRateLimitCalls int = 6000

@description('Pattern A (internal) rate limit renewal period in seconds.')
@minValue(1)
param internalRateLimitRenewalSeconds int = 60

@description('Pattern B external partner definitions passed through to deploy/azure-function/apim.bicep.')
param partners array = []

@description('Optional Key Vault-backed APIM Named Values ({ name, displayName, secretIdentifier }). Never pass secret values directly.')
param apimKeyVaultNamedValues array = []

// --- Azure Key Vault ---

@description('Control Key Vault public network access. Auto chooses Disabled when enablePrivateNetworking is true and Enabled otherwise.')
@allowed([
  'Auto'
  'Disabled'
  'Enabled'
])
param keyVaultPublicNetworkAccess string = 'Auto'

@description('Optional operator IPv4 CIDRs permitted to manage Key Vault secrets when public network access is Enabled (never use 0.0.0.0/0).')
param keyVaultAllowedIpCidrs array = []

// --- Optional Private Networking (Off by default for simple hosting) ---

@description('Provision a dedicated VNet, subnets, NSGs, Private DNS Zones, and Private Endpoints to disable public network access on Function App, Storage, Service Bus, and Key Vault. Requires apimSku=StandardV2 (if APIM enabled) and serviceBusSku=Premium (if durable queue enabled).')
param enablePrivateNetworking bool = false

@description('Attach the Log Analytics workspace and DCE to a new Azure Monitor Private Link Scope with a Private Endpoint in snet-pe (requires enablePrivateNetworking=true and template-managed DCR).')
param enablePrivateLinkScope bool = false

@description('Base CIDR for the optional serverless Virtual Network (used only when enablePrivateNetworking is true).')
param vnetAddressPrefix string = '10.65.0.0/16'

@description('Function App Flex Consumption VNet integration subnet CIDR (delegated to Microsoft.App/environments).')
param functionSubnetPrefix string = '10.65.0.0/24'

@description('APIM StandardV2 outbound VNet integration subnet CIDR (delegated to Microsoft.Web/serverFarms).')
param apimSubnetPrefix string = '10.65.1.0/24'

@description('Private Endpoints subnet CIDR (default-deny NSG).')
param privateEndpointsSubnetPrefix string = '10.65.2.0/24'

@description('Networks (IPv4 CIDRs) from which operators may reach the private endpoints over HTTPS, for example a peered hub, VPN or jump-host subnet. Empty refuses everything except the Function and API Management, so dead letters cannot be listed or replayed. Do not list networks that hold producers: from an allowed network a producer with a valid token can call the Function directly and skip API Management.')
param operatorSourceAddressPrefixes array = []

@description('Extra Azure resource tags merged onto all deployed resources.')
param tags object = {}

// ============================================================================
// Fail-Closed Guards & Naming
// ============================================================================

var australianRegions = [
  'australiaeast'
  'australiasoutheast'
]
var locationAllowed = allowNonAustralianRegions || contains(australianRegions, toLower(location))
var regionGuard = locationAllowed
  ? location
  : fail('Non-Australian region "${location}" is refused by default. Use australiaeast or australiasoutheast, or set allowNonAustralianRegions=true.')

var useExistingDcr = !empty(existingDcrResourceId)
var dcrParamsGuard = useExistingDcr == !empty(existingLogsIngestionEndpoint)
  ? 'ok'
  : fail('existingDcrResourceId and existingLogsIngestionEndpoint must either both be empty or both be provided.')

var apimEmailGuard = !enableApim || !empty(publisherEmail)
  ? 'ok'
  : fail('publisherEmail is required when enableApim is true.')

var privateApimGuard = !enablePrivateNetworking || !enableApim || apimSku == 'StandardV2'
  ? 'ok'
  : fail('enablePrivateNetworking=true with APIM enabled requires apimSku=StandardV2 (BasicV2 does not support outbound VNet integration).')

var privateSbGuard = !enablePrivateNetworking || !enableDurableQueue || serviceBusSku == 'Premium'
  ? 'ok'
  : fail('enablePrivateNetworking=true with enableDurableQueue=true requires serviceBusSku=Premium (Service Bus Standard does not support Private Endpoints).')

var amplsGuard = !enablePrivateLinkScope || (enablePrivateNetworking && !useExistingDcr)
  ? 'ok'
  : fail('enablePrivateLinkScope=true requires enablePrivateNetworking=true and a template-managed DCR (existingDcrResourceId empty).')

var cleanPrefix = toLower(replace(namePrefix, '_', '-'))
var shortSuffix = substring(uniqueString(resourceGroup().id, cleanPrefix), 0, 6)
var workspaceName = empty(existingWorkspaceName) ? 'law-${cleanPrefix}-${shortSuffix}' : existingWorkspaceName
var sentinelNamePrefix = '${cleanPrefix}-${shortSuffix}'
var keyVaultName = 'kv-${cleanPrefix}-${shortSuffix}'
var storageSuffix = environment().suffixes.storage

var effectiveKvPublicAccess = keyVaultPublicNetworkAccess == 'Auto'
  ? (enablePrivateNetworking ? 'Disabled' : 'Enabled')
  : keyVaultPublicNetworkAccess

var commonTags = union(tags, {
  application: 'bower'
  hosting: 'azure-serverless'
  environment: environmentName
  'managed-by': 'bicep'
})

var kvSecretsUserRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')

// ============================================================================
// 1. Log Analytics Workspace & Canonical Sentinel DCE/DCR
// ============================================================================

resource newWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (!useExistingDcr && empty(existingWorkspaceName)) {
  name: workspaceName
  location: regionGuard
  tags: commonTags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: logRetentionInDays
    features: {
      enableLogAccessUsingOnlyResourcePermissions: true
    }
    publicNetworkAccessForIngestion: enablePrivateLinkScope ? 'Disabled' : 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
  }
}

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = if (!useExistingDcr && !empty(existingWorkspaceName)) {
  name: workspaceName
}

resource sentinelOnboarding 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = if (!useExistingDcr && empty(existingWorkspaceName) && enableSentinelOnboarding) {
  name: 'default'
  scope: newWorkspace
  properties: {}
}

var effectiveWorkspaceResourceId = !empty(existingWorkspaceResourceId)
  ? existingWorkspaceResourceId
  : (!useExistingDcr ? (empty(existingWorkspaceName) ? newWorkspace!.id : existingWorkspace!.id) : '')

// ============================================================================
// 2. Optional Lean VNet, NSG, and Private DNS Zones (only when enablePrivateNetworking=true)
// ============================================================================

var operatorNetworkRules = empty(operatorSourceAddressPrefixes)
  ? []
  : [
      {
        name: 'AllowOperatorsToPrivateEndpointsHttps'
        properties: {
          priority: 130
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefixes: operatorSourceAddressPrefixes
          sourcePortRange: '*'
          destinationAddressPrefix: privateEndpointsSubnetPrefix
          destinationPortRange: '443'
        }
      }
    ]

resource nsgPrivateEndpoints 'Microsoft.Network/networkSecurityGroups@2024-05-01' = if (enablePrivateNetworking) {
  name: 'nsg-${cleanPrefix}-pe'
  location: regionGuard
  tags: commonTags
  properties: {
    securityRules: concat(operatorNetworkRules, [
      {
        name: 'AllowFunctionToPrivateEndpointsHttps'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: functionSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: privateEndpointsSubnetPrefix
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowFunctionToServiceBusAmqp'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: functionSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: privateEndpointsSubnetPrefix
          destinationPortRange: '5671-5672'
        }
      }
      {
        name: 'AllowApimToPrivateEndpointsHttps'
        properties: {
          priority: 120
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: apimSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: privateEndpointsSubnetPrefix
          destinationPortRange: '443'
        }
      }
      {
        name: 'DenyAllOtherVnetInbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: 'VirtualNetwork'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ])
  }
}

// API Management v2 refuses to join a subnet that has no network security group, and depends on Key Vault.
// https://learn.microsoft.com/azure/api-management/integrate-vnet-outbound#network-security-group
resource nsgApim 'Microsoft.Network/networkSecurityGroups@2024-05-01' = if (enablePrivateNetworking) {
  name: 'nsg-${cleanPrefix}-apim'
  location: regionGuard
  tags: commonTags
  properties: {
    securityRules: [
      {
        name: 'AllowApimToKeyVault'
        properties: {
          priority: 100
          direction: 'Outbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: 'VirtualNetwork'
          sourcePortRange: '*'
          destinationAddressPrefix: 'AzureKeyVault'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowApimToPrivateEndpoints'
        properties: {
          priority: 110
          direction: 'Outbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: apimSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: privateEndpointsSubnetPrefix
          destinationPortRange: '443'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = if (enablePrivateNetworking) {
  name: 'vnet-${cleanPrefix}-${shortSuffix}'
  location: regionGuard
  tags: commonTags
  properties: {
    addressSpace: {
      addressPrefixes: [
        vnetAddressPrefix
      ]
    }
    subnets: [
      {
        name: 'snet-func'
        properties: {
          addressPrefix: functionSubnetPrefix
          delegations: [
            {
              name: 'Microsoft.App.environments'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
        }
      }
      {
        name: 'snet-apim'
        properties: {
          addressPrefix: apimSubnetPrefix
          networkSecurityGroup: {
            id: nsgApim!.id
          }
          delegations: [
            {
              name: 'Microsoft.Web.serverFarms'
              properties: {
                serviceName: 'Microsoft.Web/serverFarms'
              }
            }
          ]
        }
      }
      {
        name: 'snet-pe'
        properties: {
          addressPrefix: privateEndpointsSubnetPrefix
          networkSecurityGroup: {
            id: nsgPrivateEndpoints!.id
          }
          privateEndpointNetworkPolicies: 'Enabled'
        }
      }
    ]
  }
}

resource siteDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (enablePrivateNetworking) {
  name: 'privatelink.azurewebsites.net'
  location: 'global'
  tags: commonTags
}

resource siteDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (enablePrivateNetworking) {
  parent: siteDnsZone
  name: 'link-${cleanPrefix}'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnet!.id
    }
    registrationEnabled: false
  }
}

resource blobDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (enablePrivateNetworking) {
  name: 'privatelink.blob.${storageSuffix}'
  location: 'global'
  tags: commonTags
}

resource blobDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (enablePrivateNetworking) {
  parent: blobDnsZone
  name: 'link-${cleanPrefix}'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnet!.id
    }
    registrationEnabled: false
  }
}

resource tableDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (enablePrivateNetworking && enableDurableQueue) {
  name: 'privatelink.table.${storageSuffix}'
  location: 'global'
  tags: commonTags
}

resource tableDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (enablePrivateNetworking && enableDurableQueue) {
  parent: tableDnsZone
  name: 'link-${cleanPrefix}'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnet!.id
    }
    registrationEnabled: false
  }
}

resource serviceBusDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (enablePrivateNetworking && enableDurableQueue) {
  name: 'privatelink.servicebus.windows.net'
  location: 'global'
  tags: commonTags
}

resource serviceBusDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (enablePrivateNetworking && enableDurableQueue) {
  parent: serviceBusDnsZone
  name: 'link-${cleanPrefix}'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnet!.id
    }
    registrationEnabled: false
  }
}

resource kvDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (enablePrivateNetworking) {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: commonTags
}

resource kvDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (enablePrivateNetworking) {
  parent: kvDnsZone
  name: 'link-${cleanPrefix}'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnet!.id
    }
    registrationEnabled: false
  }
}

// ============================================================================
// 3. Canonical Sentinel Table, DCE & DCR (Reuses ../bicep/main.bicep)
// ============================================================================

module sentinelPipeline '../bicep/main.bicep' = if (!useExistingDcr && amplsGuard == 'ok') {
  name: '${cleanPrefix}-sentinel-dcr-${shortSuffix}'
  dependsOn: [
    newWorkspace
    sentinelOnboarding
  ]
  params: {
    location: regionGuard
    workspaceName: workspaceName
    namePrefix: sentinelNamePrefix
    createIngestIdentity: false
    publicNetworkAccess: enablePrivateLinkScope ? 'Disabled' : 'Enabled'
    privateLinkScopeName: enablePrivateLinkScope ? 'ampls-${cleanPrefix}-${shortSuffix}' : ''
    privateLinkIngestionAccessMode: 'PrivateOnly'
    privateEndpointSubnetId: enablePrivateLinkScope ? vnet!.properties.subnets[2].id : ''
  }
}

var targetDcrResourceId = useExistingDcr
  ? existingDcrResourceId
  : resourceId('Microsoft.Insights/dataCollectionRules', '${sentinelNamePrefix}-dcr')

var targetLogsIngestionEndpoint = useExistingDcr
  ? existingLogsIngestionEndpoint
  : sentinelPipeline!.outputs.dataCollectionEndpoint

// ============================================================================
// 4. Azure Key Vault (RBAC-only, Purge Protection, Optional Private Endpoint)
// ============================================================================

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: regionGuard
  tags: commonTags
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: effectiveKvPublicAccess
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      ipRules: effectiveKvPublicAccess == 'Enabled'
        ? map(keyVaultAllowedIpCidrs, cidr => {
            value: cidr
          })
        : []
    }
  }
}

module kvPrivateEndpoint '../azure-function/modules/private-endpoint.bicep' = if (enablePrivateNetworking) {
  name: 'bower-kv-pe-${shortSuffix}'
  params: {
    name: 'pe-${cleanPrefix}-kv'
    connectionName: 'plsc-kv'
    location: regionGuard
    subnetId: vnet!.properties.subnets[2].id
    privateLinkServiceId: keyVault.id
    groupIds: ['vault']
    privateDnsZoneResourceId: kvDnsZone!.id
  }
  dependsOn: [
    kvDnsLink
  ]
}

resource kvDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (!empty(effectiveWorkspaceResourceId)) {
  name: 'diag-kv-to-law'
  scope: keyVault
  properties: {
    workspaceId: effectiveWorkspaceResourceId
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

// ============================================================================
// 5. Azure Functions Collector (Reuses ../azure-function/main.bicep)
// ============================================================================

module functionCollector '../azure-function/main.bicep' = if (dcrParamsGuard == 'ok' && privateSbGuard == 'ok') {
  name: '${cleanPrefix}-function-${shortSuffix}'
  params: {
    location: regionGuard
    allowNonAustralianRegions: allowNonAustralianRegions
    namePrefix: cleanPrefix
    dcrResourceId: targetDcrResourceId
    logsIngestionEndpoint: targetLogsIngestionEndpoint
    streamName: streamName
    entraTenantId: entraTenantId
    entraAudience: entraAudience
    operatorAudience: operatorAudience
    producerClaim: producerClaim
    producerScopesJson: producerScopesJson
    privacyProfilePath: privacyProfilePath
    applicationInsightsWorkspaceResourceId: effectiveWorkspaceResourceId
    enableDurableQueue: enableDurableQueue
    serviceBusSku: serviceBusSku
    serviceBusCapacity: serviceBusCapacity
    serviceBusQueueName: serviceBusQueueName
    duplicateDetectionWindow: duplicateDetectionWindow
    maxDeliveryCount: maxDeliveryCount
    enablePrivateEndpoints: enablePrivateNetworking
    vnetSubnetResourceId: enablePrivateNetworking ? vnet!.properties.subnets[0].id : ''
    privateEndpointSubnetResourceId: enablePrivateNetworking ? vnet!.properties.subnets[2].id : ''
    sitePrivateDnsZoneResourceId: enablePrivateNetworking ? siteDnsZone!.id : ''
    storageBlobPrivateDnsZoneResourceId: enablePrivateNetworking ? blobDnsZone!.id : ''
    storageTablePrivateDnsZoneResourceId: enablePrivateNetworking && enableDurableQueue ? tableDnsZone!.id : ''
    serviceBusPrivateDnsZoneResourceId: enablePrivateNetworking && enableDurableQueue ? serviceBusDnsZone!.id : ''
    maximumInstanceCount: maximumInstanceCount
    instanceMemoryMB: instanceMemoryMB
    httpPerInstanceConcurrency: httpPerInstanceConcurrency
    storageSku: storageSku
    tags: commonTags
  }
  dependsOn: [
    siteDnsLink
    blobDnsLink
    tableDnsLink
    serviceBusDnsLink
  ]
}

// Undelivered security events must never wait unseen in the dead-letter queue.
module queueAlerts './modules/queue-alerts.bicep' = if (enableDurableQueue) {
  name: '${cleanPrefix}-queue-alerts-${shortSuffix}'
  params: {
    serviceBusNamespaceName: split(functionCollector!.outputs.serviceBusNamespace, '.')[0]
    queueName: functionCollector!.outputs.serviceBusQueueName
    namePrefix: cleanPrefix
    actionGroupResourceIds: alertActionGroupResourceIds
    backlogThreshold: queueBacklogAlertThreshold
    tags: commonTags
  }
}

// Least-privilege Key Vault Secrets User for the Function App (for Key Vault references / HMAC keys).
resource kvFunctionSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(keyVault.id, '${cleanPrefix}-function', kvSecretsUserRole)
  scope: keyVault
  properties: {
    roleDefinitionId: kvSecretsUserRole
    principalId: functionCollector!.outputs.systemAssignedPrincipalId
    principalType: 'ServicePrincipal'
    description: 'Bower serverless Function App: read-only Key Vault secret access on this vault only.'
  }
}

// ============================================================================
// 6. Azure API Management Front Door (Reuses ../azure-function/apim.bicep)
// ============================================================================

module apim '../azure-function/apim.bicep' = if (enableApim && apimEmailGuard == 'ok' && privateApimGuard == 'ok') {
  name: '${cleanPrefix}-apim-${shortSuffix}'
  params: {
    location: regionGuard
    allowNonAustralianRegions: allowNonAustralianRegions
    namePrefix: cleanPrefix
    apimSku: apimSku
    apimCapacity: apimCapacity
    publisherName: publisherName
    publisherEmail: publisherEmail
    functionAppHostName: functionCollector!.outputs.functionAppHostName
    entraTenantId: entraTenantId
    entraAudience: entraAudience
    vnetSubnetResourceId: enablePrivateNetworking ? vnet!.properties.subnets[1].id : ''
    internalRateLimitCalls: internalRateLimitCalls
    internalRateLimitRenewalSeconds: internalRateLimitRenewalSeconds
    partners: partners
    tags: commonTags
  }
}

// Least-privilege Key Vault Secrets User for APIM (for Key Vault Named Values and gateway TLS certs).
resource kvApimSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableApim) {
  name: guid(keyVault.id, '${cleanPrefix}-apim', kvSecretsUserRole)
  scope: keyVault
  properties: {
    roleDefinitionId: kvSecretsUserRole
    principalId: apim!.outputs.systemAssignedPrincipalId
    principalType: 'ServicePrincipal'
    description: 'Bower serverless APIM gateway: read-only Key Vault secret access for Named Values and TLS certificates.'
  }
}

module apimIntegration './modules/apim-integration.bicep' = if (enableApim && (!empty(effectiveWorkspaceResourceId) || !empty(apimKeyVaultNamedValues))) {
  name: '${cleanPrefix}-apim-integration-${shortSuffix}'
  params: {
    apimName: apim!.outputs.apimName
    workspaceResourceId: effectiveWorkspaceResourceId
    keyVaultNamedValues: apimKeyVaultNamedValues
  }
  dependsOn: [
    kvApimSecretsUser
  ]
}

// ============================================================================
// Outputs (Metadata Only — Never Secrets)
// ============================================================================

output hostingMode string = enablePrivateNetworking ? 'serverless-private' : 'serverless-simple'
output functionAppName string = functionCollector!.outputs.functionAppName
output functionAppHostName string = functionCollector!.outputs.functionAppHostName
output functionIngestUrl string = functionCollector!.outputs.ingestUrl
output functionHealthUrl string = functionCollector!.outputs.healthUrl
output functionStatusUrl string = functionCollector!.outputs.statusUrl
output functionDeadLettersUrl string = functionCollector!.outputs.deadLettersUrl
output functionPrincipalId string = functionCollector!.outputs.systemAssignedPrincipalId
output storageAccountName string = functionCollector!.outputs.storageAccountName
output serviceBusNamespace string = functionCollector!.outputs.serviceBusNamespace
output serviceBusQueueName string = functionCollector!.outputs.serviceBusQueueName
output queueAlertRuleNames array = enableDurableQueue ? queueAlerts!.outputs.alertRuleNames : []
output keyVaultName string = keyVault.name
output keyVaultUri string = keyVault.properties.vaultUri
output apimName string = enableApim ? apim!.outputs.apimName : ''
output apimPrincipalId string = enableApim ? apim!.outputs.systemAssignedPrincipalId : ''
output apimGatewayUrl string = enableApim ? apim!.outputs.gatewayUrl : ''
output internalIngestUrl string = enableApim ? apim!.outputs.internalIngestUrl : functionCollector!.outputs.ingestUrl
output internalStatusUrl string = enableApim ? apim!.outputs.internalStatusUrl : functionCollector!.outputs.statusUrl
output partnerIngestUrl string = enableApim ? apim!.outputs.partnerIngestUrl : ''
output partnerStatusUrl string = enableApim ? apim!.outputs.partnerStatusUrl : ''
output partnerSubscriptionIds array = enableApim ? apim!.outputs.partnerSubscriptionIds : []
output dataCollectionRuleId string = targetDcrResourceId
output logsIngestionEndpoint string = targetLogsIngestionEndpoint
output workspaceResourceId string = effectiveWorkspaceResourceId
output vnetId string = enablePrivateNetworking ? vnet!.id : ''
