// Bower Azure Functions collector with optional durable Service Bus ingest (#137).
// Plan-only by default: review with `az deployment group what-if` before any apply.
// See docs/deployment/azure-function.md and docs/architecture/durable-azure-ingest-decision.md.
//
// Identity-only: no storage keys, Service Bus SAS keys, connection strings, client secrets
// or publishing credentials. The function's managed identity gets:
//   - Storage Blob Data Owner and Storage Table Data Contributor on its own storage account
//   - Azure Service Bus Data Sender and Data Receiver on the one ingest queue
//   - Monitoring Metrics Publisher on the one target DCR (and optional App Insights)
// Producers authenticate with Entra tokens carrying Bower.Producer; DLQ inspection and
// audited replay require Bower.Viewer / Bower.Operator / Bower.Administrator.
targetScope = 'resourceGroup'

@description('Azure region for all resources. Defaults to australiaeast; non-Australian regions are refused unless allowNonAustralianRegions is true.')
param location string = 'australiaeast'

@description('Explicitly allow deployment outside australiaeast / australiasoutheast.')
param allowNonAustralianRegions bool = false

@description('Bower resource name prefix (lowercase letters, digits and hyphens).')
@minLength(3)
@maxLength(20)
param namePrefix string = 'bower'

@description('Resource ID of the existing data collection rule (for example from deploy/bicep/main.bicep).')
param dcrResourceId string

@description('Logs Ingestion endpoint: the DCE (or DCR) logs ingestion URL, https://...ingest.monitor.azure.com.')
param logsIngestionEndpoint string

@description('DCR input stream name.')
param streamName string = 'Custom-BowerSecurity'

@description('Entra tenant (directory) ID that issues producer tokens.')
param entraTenantId string

@description('Exact token audience: the Bower Ingest API application (client) ID. v2 tokens carry the GUID.')
param entraAudience string

@description('Optional Entra audience for operator DLQ inspection and replay routes. Empty reuses entraAudience.')
param operatorAudience string = ''

@description('Optional user-assigned identity resource ID used for Logs Ingestion. Empty uses the system-assigned identity.')
param userAssignedIdentityResourceId string = ''

@description('Claim that names producers in producer scopes: oid (service principal object ID) or azp (client ID).')
@allowed([
  'oid'
  'azp'
])
param producerClaim string = 'oid'

@description('Producer scopes JSON array (same format as BOWER_PRODUCER_SCOPES_FILE). Not a secret. Empty denies every event.')
param producerScopesJson string = ''

@description('Optional privacy profile path inside the deployment package, for example config/privacy.yaml.')
param privacyProfilePath string = ''

@description('Optional Log Analytics workspace resource ID for Application Insights and Service Bus diagnostics. Empty disables both.')
param applicationInsightsWorkspaceResourceId string = ''

@description('Enable durable Service Bus intake queue with duplicate detection, DLQ and Table Storage identity conflict guard.')
param enableDurableQueue bool = true

@description('Service Bus SKU. Standard includes duplicate detection and DLQ; Premium is required for Private Endpoints.')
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

@description('Table name on the host storage account for durable event-identity conflict records (hashes only).')
@minLength(3)
@maxLength(63)
param identityTableName string = 'BowerEventIdentities'

@description('Disable public network access and create Private Endpoints for Function App, Storage and Service Bus (requires serviceBusSku=Premium when durable queue is enabled).')
param enablePrivateEndpoints bool = false

@description('Subnet resource ID delegated to Microsoft.App/environments or Microsoft.Web/serverFarms for Function App VNet integration (required when enablePrivateEndpoints is true).')
param vnetSubnetResourceId string = ''

@description('Subnet resource ID for Private Endpoints (required when enablePrivateEndpoints is true).')
param privateEndpointSubnetResourceId string = ''

@description('Optional Private DNS Zone resource ID for privatelink.azurewebsites.net when enablePrivateEndpoints is true.')
param sitePrivateDnsZoneResourceId string = ''

@description('Optional Private DNS Zone resource ID for privatelink.blob.core.windows.net when enablePrivateEndpoints is true.')
param storageBlobPrivateDnsZoneResourceId string = ''

@description('Optional Private DNS Zone resource ID for privatelink.table.core.windows.net when enablePrivateEndpoints and enableDurableQueue are true.')
param storageTablePrivateDnsZoneResourceId string = ''

@description('Optional Private DNS Zone resource ID for privatelink.servicebus.windows.net when enablePrivateEndpoints and enableDurableQueue are true.')
param serviceBusPrivateDnsZoneResourceId string = ''

@description('Maximum on-demand instances (Flex Consumption).')
@minValue(1)
@maxValue(1000)
param maximumInstanceCount int = 40

@description('Instance memory size in MB.')
@allowed([
  512
  2048
  4096
])
param instanceMemoryMB int = 2048

@description('Concurrent HTTP executions per instance.')
@minValue(1)
@maxValue(1000)
param httpPerInstanceConcurrency int = 16

@description('Host storage redundancy.')
@allowed([
  'Standard_LRS'
  'Standard_ZRS'
])
param storageSku string = 'Standard_ZRS'

@description('Optional resource tags applied to deployed resources.')
param tags object = {}

var australianRegions = [
  'australiaeast'
  'australiasoutheast'
]
var locationAllowed = allowNonAustralianRegions || contains(australianRegions, toLower(location))
var regionGuard = locationAllowed
  ? location
  : fail('Non-Australian region "${location}" is refused by default. Use australiaeast or australiasoutheast, or set allowNonAustralianRegions=true.')
var privateEndpointTierGuard = !enablePrivateEndpoints || !enableDurableQueue || serviceBusSku == 'Premium'
  ? serviceBusSku
  : fail('Private Endpoints for Service Bus require serviceBusSku=Premium.')
var privateEndpointSubnetsGuard = !enablePrivateEndpoints || (!empty(vnetSubnetResourceId) && !empty(privateEndpointSubnetResourceId))
  ? 'ok'
  : fail('enablePrivateEndpoints=true requires both vnetSubnetResourceId and privateEndpointSubnetResourceId.')

var suffix = uniqueString(resourceGroup().id, namePrefix)
var functionAppName = '${namePrefix}-fn-${suffix}'
var storageName = '${take(toLower(replace(namePrefix, '-', '')), 9)}fn${suffix}'
var serviceBusName = '${namePrefix}-sb-${suffix}'
var packageContainerName = 'app-package'
var useUserAssigned = !empty(userAssignedIdentityResourceId)
var enableApplicationInsights = !empty(applicationInsightsWorkspaceResourceId)
var dcrParts = split(dcrResourceId, '/')
var dcrSubscriptionId = dcrParts[2]
var dcrResourceGroup = dcrParts[4]
var dcrName = last(dcrParts)
var blobDataOwnerRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b')
var tableDataContributorRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3')
var metricsPublisherRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
var serviceBusDataSenderRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '69a216fc-b8fb-44d8-bc22-1f3c2cd27a39')
var serviceBusDataReceiverRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0')

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: regionGuard
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: storageSku
  }
  properties: {
    // Identity only: Functions host storage uses AzureWebJobsStorage__accountName,
    // and the identity conflict table uses OAuth via managed identity.
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    allowBlobPublicAccess: false
    allowCrossTenantReplication: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: enablePrivateEndpoints ? 'Disabled' : 'Enabled'
    networkAcls: {
      defaultAction: enablePrivateEndpoints ? 'Deny' : 'Allow'
      bypass: 'AzureServices'
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
}

resource packageContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: packageContainerName
  properties: {
    publicAccess: 'None'
  }
}

resource tableService 'Microsoft.Storage/storageAccounts/tableServices@2023-05-01' = if (enableDurableQueue) {
  parent: storage
  name: 'default'
}

resource identityTable 'Microsoft.Storage/storageAccounts/tableServices/tables@2023-05-01' = if (enableDurableQueue) {
  parent: tableService
  name: identityTableName
}

resource serviceBus 'Microsoft.ServiceBus/namespaces@2024-01-01' = if (enableDurableQueue) {
  name: serviceBusName
  location: regionGuard
  tags: tags
  sku: privateEndpointTierGuard == 'Premium'
    ? {
        name: 'Premium'
        tier: 'Premium'
        capacity: serviceBusCapacity
      }
    : {
        name: 'Standard'
        tier: 'Standard'
      }
  properties: {
    // Identity only: SAS keys and connection strings are disabled on the namespace.
    disableLocalAuth: true
    minimumTlsVersion: '1.2'
    publicNetworkAccess: enablePrivateEndpoints ? 'Disabled' : 'Enabled'
  }
}

resource serviceBusQueue 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' = if (enableDurableQueue) {
  parent: serviceBus
  name: serviceBusQueueName
  properties: {
    requiresDuplicateDetection: true
    duplicateDetectionHistoryTimeWindow: duplicateDetectionWindow
    deadLetteringOnMessageExpiration: true
    maxDeliveryCount: maxDeliveryCount
    lockDuration: 'PT1M'
    maxSizeInMegabytes: 1024
  }
}

resource serviceBusDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (enableDurableQueue && enableApplicationInsights) {
  name: 'bower-sb-diagnostics'
  scope: serviceBus
  properties: {
    workspaceId: applicationInsightsWorkspaceResourceId
    logs: [
      {
        category: 'OperationalLogs'
        enabled: true
      }
      {
        category: 'RuntimeAuditLogs'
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

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${namePrefix}-fn-plan-${suffix}'
  location: regionGuard
  tags: tags
  kind: 'functionapp'
  sku: {
    tier: 'FlexConsumption'
    name: 'FC1'
  }
  properties: {
    reserved: true
  }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = if (enableApplicationInsights) {
  name: '${namePrefix}-fn-ai-${suffix}'
  location: regionGuard
  tags: tags
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: applicationInsightsWorkspaceResourceId
    // Entra-only telemetry ingestion; the connection string alone cannot write.
    DisableLocalAuth: true
    IngestionMode: 'LogAnalytics'
  }
}

module dcrInfo 'modules/dcr-reader.bicep' = {
  name: 'bower-fn-dcr-reader-${suffix}'
  scope: resourceGroup(dcrSubscriptionId, dcrResourceGroup)
  params: {
    dcrName: dcrName
  }
}

var baseSettings = [
  { name: 'AzureWebJobsStorage__accountName', value: storage.name }
  // Pinned: the development authentication bypass is refused outside Development.
  { name: 'AZURE_FUNCTIONS_ENVIRONMENT', value: 'Production' }
  { name: 'FUNCTIONS_REQUEST_BODY_SIZE_LIMIT', value: '1048576' }
  { name: 'BOWER_ENTRA_TENANT_ID', value: entraTenantId }
  { name: 'BOWER_ENTRA_AUDIENCE', value: entraAudience }
  { name: 'BOWER_OPERATOR_AUDIENCE', value: operatorAudience }
  { name: 'BOWER_PRODUCER_CLAIM', value: producerClaim }
  { name: 'BOWER_PRODUCER_SCOPES_JSON', value: producerScopesJson }
  { name: 'BOWER_PRIVACY_PROFILE', value: privacyProfilePath }
  { name: 'BOWER_DCE_ENDPOINT', value: logsIngestionEndpoint }
  { name: 'BOWER_DCR_ID', value: dcrInfo.outputs.immutableId }
  { name: 'BOWER_STREAM_NAME', value: streamName }
  { name: 'BOWER_AZURE_CREDENTIAL', value: 'managed-identity' }
  { name: 'BOWER_AZURE_CLIENT_ID', value: useUserAssigned ? reference(userAssignedIdentityResourceId, '2023-01-31').clientId : '' }
  { name: 'BOWER_COLLECTOR_ID', value: functionAppName }
]

var durableQueueSettings = enableDurableQueue
  ? [
      { name: 'BOWER_SERVICEBUS_NAMESPACE', value: '${serviceBus.name}.servicebus.windows.net' }
      { name: 'BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace', value: '${serviceBus.name}.servicebus.windows.net' }
      { name: 'BOWER_SERVICEBUS_QUEUE_NAME', value: serviceBusQueueName }
      { name: 'BOWER_SERVICEBUS_TIER', value: toLower(privateEndpointTierGuard) }
      { name: 'BOWER_SERVICEBUS_MAX_DELIVERY_COUNT', value: string(maxDeliveryCount) }
      { name: 'BOWER_IDENTITY_TABLE_ENDPOINT', value: storage.properties.primaryEndpoints.table }
      { name: 'BOWER_IDENTITY_TABLE_NAME', value: identityTableName }
    ]
  : []

var insightsSettings = enableApplicationInsights
  ? [
      { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights!.properties.ConnectionString }
      { name: 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING', value: 'Authorization=AAD' }
    ]
  : []

resource site 'Microsoft.Web/sites@2024-04-01' = {
  name: functionAppName
  location: regionGuard
  tags: tags
  kind: 'functionapp,linux'
  identity: useUserAssigned
    ? {
        type: 'SystemAssigned, UserAssigned'
        userAssignedIdentities: {
          '${userAssignedIdentityResourceId}': {}
        }
      }
    : {
        type: 'SystemAssigned'
      }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    clientCertEnabled: false
    publicNetworkAccess: enablePrivateEndpoints ? 'Disabled' : 'Enabled'
    virtualNetworkSubnetId: enablePrivateEndpoints ? vnetSubnetResourceId : null
    vnetRouteAllEnabled: enablePrivateEndpoints
    siteConfig: {
      minTlsVersion: '1.2'
      scmMinTlsVersion: '1.2'
      http20Enabled: true
      appSettings: concat(baseSettings, durableQueueSettings, insightsSettings)
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${packageContainerName}'
          authentication: {
            type: 'SystemAssignedIdentity'
          }
        }
      }
      scaleAndConcurrency: {
        maximumInstanceCount: maximumInstanceCount
        instanceMemoryMB: instanceMemoryMB
        triggers: {
          http: {
            perInstanceConcurrency: httpPerInstanceConcurrency
          }
        }
      }
      runtime: {
        name: 'dotnet-isolated'
        version: '11.0'
      }
    }
  }
  dependsOn: [
    packageContainer
    identityTable
    serviceBusQueue
  ]
}

// FTP and SCM basic-auth publishing are off; deploy with Entra (az functionapp deployment / one deploy).
resource ftpPublishing 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: site
  name: 'ftp'
  properties: {
    allow: false
  }
}

resource scmPublishing 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: site
  name: 'scm'
  properties: {
    allow: false
  }
}

resource storageGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, site.id, blobDataOwnerRole)
  scope: storage
  properties: {
    roleDefinitionId: blobDataOwnerRole
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
    description: 'Bower Azure Functions collector: host and deployment package storage.'
  }
}

resource identityTableGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableDurableQueue) {
  name: guid(storage.id, site.id, tableDataContributorRole)
  scope: storage
  properties: {
    roleDefinitionId: tableDataContributorRole
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
    description: 'Bower Azure Functions collector: durable event-identity conflict table (hashes only).'
  }
}

resource serviceBusSenderGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableDurableQueue) {
  name: guid(serviceBusQueue.id, site.id, serviceBusDataSenderRole)
  scope: serviceBusQueue
  properties: {
    roleDefinitionId: serviceBusDataSenderRole
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
    description: 'Bower Azure Functions collector: intake enqueue and audited DLQ replay on this queue only.'
  }
}

resource serviceBusReceiverGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableDurableQueue) {
  name: guid(serviceBusQueue.id, site.id, serviceBusDataReceiverRole)
  scope: serviceBusQueue
  properties: {
    roleDefinitionId: serviceBusDataReceiverRole
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
    description: 'Bower Azure Functions collector: async delivery trigger and DLQ inspection on this queue only.'
  }
}

resource insightsGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableApplicationInsights) {
  name: guid(insights.id, site.id, metricsPublisherRole)
  scope: insights
  properties: {
    roleDefinitionId: metricsPublisherRole
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
    description: 'Bower Azure Functions collector: Entra-authenticated host telemetry only.'
  }
}

module dcrGrant 'modules/dcr-role.bicep' = {
  name: 'bower-fn-dcr-role-${suffix}'
  scope: resourceGroup(dcrSubscriptionId, dcrResourceGroup)
  params: {
    dcrName: dcrName
    principalId: useUserAssigned
      ? reference(userAssignedIdentityResourceId, '2023-01-31').principalId
      : site.identity.principalId
  }
}

module sitePrivateEndpoint 'modules/private-endpoint.bicep' = if (enablePrivateEndpoints && privateEndpointSubnetsGuard == 'ok') {
  name: 'bower-fn-pe-site-${suffix}'
  params: {
    name: '${functionAppName}-pe'
    connectionName: '${functionAppName}-sites'
    location: regionGuard
    subnetId: privateEndpointSubnetResourceId
    privateLinkServiceId: site.id
    groupIds: ['sites']
    privateDnsZoneResourceId: sitePrivateDnsZoneResourceId
  }
}

module storageBlobPrivateEndpoint 'modules/private-endpoint.bicep' = if (enablePrivateEndpoints && privateEndpointSubnetsGuard == 'ok') {
  name: 'bower-fn-pe-blob-${suffix}'
  params: {
    name: '${storageName}-blob-pe'
    connectionName: '${storageName}-blob'
    location: regionGuard
    subnetId: privateEndpointSubnetResourceId
    privateLinkServiceId: storage.id
    groupIds: ['blob']
    privateDnsZoneResourceId: storageBlobPrivateDnsZoneResourceId
  }
}

module storageTablePrivateEndpoint 'modules/private-endpoint.bicep' = if (enablePrivateEndpoints && enableDurableQueue && privateEndpointSubnetsGuard == 'ok') {
  name: 'bower-fn-pe-table-${suffix}'
  params: {
    name: '${storageName}-table-pe'
    connectionName: '${storageName}-table'
    location: regionGuard
    subnetId: privateEndpointSubnetResourceId
    privateLinkServiceId: storage.id
    groupIds: ['table']
    privateDnsZoneResourceId: storageTablePrivateDnsZoneResourceId
  }
}

module serviceBusPrivateEndpoint 'modules/private-endpoint.bicep' = if (enablePrivateEndpoints && enableDurableQueue && privateEndpointSubnetsGuard == 'ok') {
  name: 'bower-fn-pe-sb-${suffix}'
  params: {
    name: '${serviceBusName}-pe'
    connectionName: '${serviceBusName}-namespace'
    location: regionGuard
    subnetId: privateEndpointSubnetResourceId
    privateLinkServiceId: serviceBus.id
    groupIds: ['namespace']
    privateDnsZoneResourceId: serviceBusPrivateDnsZoneResourceId
  }
}

output functionAppName string = site.name
output functionAppHostName string = site.properties.defaultHostName
output functionAppResourceId string = site.id
output ingestUrl string = 'https://${site.properties.defaultHostName}/v1/events'
output healthUrl string = 'https://${site.properties.defaultHostName}/health'
output statusUrl string = 'https://${site.properties.defaultHostName}/v1/status'
output deadLettersUrl string = 'https://${site.properties.defaultHostName}/v1/dead-letters'
output systemAssignedPrincipalId string = site.identity.principalId
output ingestionIdentity string = useUserAssigned ? 'user-assigned' : 'system-assigned'
output storageAccountName string = storage.name
output serviceBusNamespace string = enableDurableQueue ? '${serviceBus.name}.servicebus.windows.net' : ''
output serviceBusQueueName string = enableDurableQueue ? serviceBusQueueName : ''
