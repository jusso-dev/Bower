// Companion private Azure Container Registry for pinned Bower images.
// Admin user is permanently disabled; workloads pull via User-Assigned Managed Identity (AcrPull).
targetScope = 'resourceGroup'

@description('Azure region (Australian region recommended).')
param location string = 'australiaeast'

@description('Short environment prefix (lowercase alphanumeric and hyphens).')
@minLength(3)
@maxLength(16)
param namePrefix string = 'bower-prod'

@description('ACR SKU. Use Premium when enabling Private Link, zone redundancy, or content trust.')
@allowed([
  'Basic'
  'Standard'
  'Premium'
])
param skuName string = 'Standard'

@description('Enable zone redundancy (Premium SKU in AZ-capable region only).')
param zoneRedundancy bool = false

@description('Optional Log Analytics Workspace resource ID for registry audit logs.')
param logAnalyticsWorkspaceId string = ''

@description('Extra tags applied to the registry.')
param tags object = {}

var suffix = substring(uniqueString(resourceGroup().id, namePrefix), 0, 6)
var acrName = take('cr${toLower(replace(namePrefix, '-', ''))}${suffix}', 50)

resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: acrName
  location: location
  tags: union(tags, {
    application: 'bower'
    'managed-by': 'bicep'
  })
  sku: {
    name: skuName
  }
  properties: {
    adminUserEnabled: false
    dataEndpointEnabled: skuName == 'Premium'
    networkRuleBypassOptions: 'AzureServices'
    publicNetworkAccess: 'Enabled'
    zoneRedundancy: skuName == 'Premium' && zoneRedundancy ? 'Enabled' : 'Disabled'
    policies: {
      exportPolicy: {
        status: 'disabled'
      }
      quarantinePolicy: {
        status: 'disabled'
      }
      retentionPolicy: {
        days: 30
        status: 'enabled'
      }
    }
  }
}

resource acrDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (!empty(logAnalyticsWorkspaceId)) {
  name: 'diag-acr-to-law'
  scope: acr
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      { category: 'ContainerRegistryRepositoryEvents', enabled: true }
      { category: 'ContainerRegistryLoginEvents', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}

output acrId string = acr.id
output acrName string = acr.name
output acrLoginServer string = acr.properties.loginServer
