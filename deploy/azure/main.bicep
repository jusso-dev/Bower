// Hardened Zero-Trust Azure hosting template for Bower (Management Console, Management API,
// optional durable Container Apps Collector/Relay, Sentinel DCE/DCR, Key Vault, and WAF v2).
//
// Plan-first by default: run `az deployment group what-if` (or `./deploy/azure/deploy.sh` without
// `--apply`) before creating or changing Azure resources.
//
// Architecture highlights:
// - Segmented VNet (default 10.64.0.0/16): snet-appgw (/24), snet-aca (/23), snet-pe (/24).
// - Default-deny NSGs on Application Gateway and Private Endpoints subnets.
// - Durable single-writer POSIX storage for SQLite WAL via Azure Files Premium NFSv3 over Private
//   Endpoint (minReplicas: 1, maxReplicas: 1 for bower-management-api and bower-collector).
// - Four least-privilege User-Assigned Managed Identities (acr-pull, mgmt, collector, appgw).
// - Reuses ../bicep/main.bicep so SentinelSchema.Default, BowerSecurity_CL, DCE and DCR stay identical.
// - Optional Application Gateway WAF_v2 (OWASP DRS 2.1 Prevention, TLS 1.2+, Key Vault PFX).
// - Optional Azure Monitor Private Link Scope (AMPLS) for private Logs Ingestion API delivery.
// - Australian regions enforced by default unless allowNonAustralianRegion is explicitly set.

targetScope = 'resourceGroup'

@description('Azure region for all resources. Australian regions are enforced by default.')
param location string = 'australiaeast'

@description('Explicit opt-in required to deploy outside Australian Azure regions.')
param allowNonAustralianRegion bool = false

@description('Short environment prefix used in resource names (lowercase letters, digits, hyphens).')
@minLength(3)
@maxLength(16)
param namePrefix string = 'bower-prod'

@description('Environment stamp applied to telemetry and Azure tags (for example dev, staging, prod).')
@minLength(2)
@maxLength(24)
param environmentName string = 'prod'

@description('Pinned immutable Bower Management API container image digest (@sha256:...). Never use :latest.')
@minLength(12)
param managementApiImage string

@description('Pinned immutable Bower Management Web Console container image digest (@sha256:...). Never use :latest.')
@minLength(12)
param managementWebImage string

@description('Deploy an internal durable Bower Collector / Relay inside the Container Apps Environment.')
param enableCollectorApp bool = true

@description('Pinned immutable Bower Collector container image digest (@sha256:...). Required when enableCollectorApp is true.')
param collectorImage string = ''

@description('Optional private Azure Container Registry resource ID for Managed Identity AcrPull.')
param acrResourceId string = ''

@description('Existing Log Analytics Workspace name in this resource group, or leave empty to create a new Sentinel-ready workspace.')
param existingWorkspaceName string = ''

@description('Log Analytics retention in days when creating a workspace (minimum 90; 365+ recommended for ISM).')
@minValue(30)
@maxValue(730)
param logRetentionInDays int = 365

@description('Microsoft Entra ID tenant GUID authenticating console operators and API requests.')
@minLength(32)
param entraTenantId string

@description('Microsoft Entra ID API audience (Application ID URI or client ID of the Management API registration).')
@minLength(4)
param entraApiAudience string

@description('Microsoft Entra ID SPA client ID for the Management Console (/config.js).')
@minLength(32)
param entraSpaClientId string

@description('Microsoft Entra ID API scope requested by the Management Console (for example api://<id>/access_as_user).')
@minLength(4)
param entraApiScope string

@description('Public HTTPS URL of the Bower Management Console (for example https://bower.agency.gov.au). Leave empty when using internal FQDN.')
param customDomain string = ''

@description('Keep the Container Apps Environment internal-only with no public IP (recommended; pair with Application Gateway WAF v2 or Azure Front Door Private Link).')
param internalIngressOnly bool = true

@description('Deploy Application Gateway WAF_v2 in front of the internal Management Console.')
param enableApplicationGateway bool = false

@description('Key Vault certificate versionless URI for Application Gateway TLS termination. Required when enableApplicationGateway is true.')
param tlsCertificateKeyVaultUri string = ''

@description('Explicit office, VPN, or corporate egress IPv4 CIDRs allowed to reach Application Gateway HTTPS 443.')
param allowedIngressCidrs array = []

@description('Set true only if Application Gateway must accept HTTPS 443 from the public internet.')
param allowInternetIngress bool = false

@description('Enable zone redundancy across Application Gateway, Container Apps Environment, and Premium FileStorage (requires an AZ-capable region such as australiaeast).')
param enableZoneRedundancy bool = true

@description('Attach the Log Analytics Workspace and DCE to a new Azure Monitor Private Link Scope with a Private Endpoint in snet-pe.')
param enablePrivateLinkScope bool = false

@description('Control Key Vault public network access. Keep Disabled in steady state; deployment scripts may briefly allow a single operator IP during initial secret seeding.')
@allowed([
  'Disabled'
  'Enabled'
])
param keyVaultPublicNetworkAccess string = 'Disabled'

@description('Optional single operator IPv4 CIDR permitted only when keyVaultPublicNetworkAccess is Enabled during initial seeding.')
param keyVaultAllowedIpCidr string = ''

@description('Name of the Key Vault secret holding the collector HTTP ingest bearer token. Seeded out-of-band; never passed as a Bicep parameter.')
param collectorIngestSecretName string = 'bower-collector-ingest-token'

@description('Exact producer identity scopes JSON array for the Azure Container Apps collector. Empty array denies all producers by default.')
param collectorProducerScopesJson string = '[]'

@description('Collector SQLite queue cap in bytes (keep well below the 100 GiB NFS share quota; default 10 GiB).')
@minValue(10485760)
param collectorQueueMaxBytes int = 10737418240

@description('Base CIDR for the Bower Virtual Network.')
param vnetAddressPrefix string = '10.64.0.0/16'

@description('Application Gateway subnet CIDR (/24 recommended).')
param appGatewaySubnetPrefix string = '10.64.0.0/24'

@description('Container Apps Workload Profiles delegated subnet CIDR (/23 minimum).')
param containerAppsSubnetPrefix string = '10.64.2.0/23'

@description('Private Endpoints subnet CIDR (/24 recommended).')
param privateEndpointsSubnetPrefix string = '10.64.4.0/24'

@description('Extra Azure resource tags merged onto all deployed resources.')
param tags object = {}

// Australian region guard (fail closed at deployment validation unless explicitly opted out).
var australianRegions = [
  'australiaeast'
  'australiasoutheast'
  'australiacentral'
  'australiacentral2'
]
var isAustralianRegion = contains(australianRegions, toLower(location))
var regionGuard = allowNonAustralianRegion || isAustralianRegion ? 'ok' : fail('Non-Australian region rejected by default. Pass allowNonAustralianRegion=true to override.')

var suffix = substring(uniqueString(resourceGroup().id, namePrefix), 0, 6)
var cleanPrefix = toLower(replace(namePrefix, '_', '-'))
var storageAccountName = take('st${replace(cleanPrefix, '-', '')}${suffix}', 24)
var keyVaultName = take('kv-${cleanPrefix}-${suffix}', 24)
var workspaceName = empty(existingWorkspaceName) ? 'law-${cleanPrefix}-${suffix}' : existingWorkspaceName
var dcePrefix = take('${cleanPrefix}-${suffix}', 36)
var commonTags = union(tags, {
  application: 'bower'
  environment: environmentName
  'managed-by': 'bicep'
  'data-residency-guard': regionGuard
})

var hasAcr = !empty(acrResourceId)
var acrParts = split(acrResourceId, '/')
var acrSubscriptionId = hasAcr ? acrParts[2] : subscription().subscriptionId
var acrResourceGroup = hasAcr ? acrParts[4] : resourceGroup().name
var acrName = hasAcr ? acrParts[8] : ''
var acrLoginServer = hasAcr ? '${acrName}${environment().suffixes.acrLoginServer}' : ''

var kvSecretsUserRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
var logAnalyticsReaderRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '73c42c96-874c-492b-b04d-ab87d138a893')
var redirectUri = empty(customDomain) ? '' : 'https://${customDomain}'
var allowedHosts = empty(customDomain) ? 'bower-management-api;localhost' : 'bower-management-api;${customDomain}'

// ============================================================================
// 1. User-Assigned Managed Identities (Separated by Plane)
// ============================================================================

resource idAcrPull 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${cleanPrefix}-acr-pull'
  location: location
  tags: commonTags
}

resource idManagement 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${cleanPrefix}-mgmt'
  location: location
  tags: commonTags
}

resource idCollector 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${cleanPrefix}-collector'
  location: location
  tags: commonTags
}

resource idAppGw 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (enableApplicationGateway) {
  name: 'id-${cleanPrefix}-appgw'
  location: location
  tags: commonTags
}

// ============================================================================
// 2. Log Analytics Workspace & Sentinel DCR/DCE (Reuses ../bicep/main.bicep)
// ============================================================================

resource newWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (empty(existingWorkspaceName)) {
  name: workspaceName
  location: location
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

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = if (!empty(existingWorkspaceName)) {
  name: workspaceName
}

var workspaceId = empty(existingWorkspaceName) ? newWorkspace.id : existingWorkspace.id
var workspaceCustomerId = empty(existingWorkspaceName) ? newWorkspace!.properties.customerId : existingWorkspace!.properties.customerId

// ============================================================================
// 3. Segmented Virtual Network & Default-Deny NSGs
// ============================================================================

resource nsgAppGw 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${cleanPrefix}-appgw'
  location: location
  tags: commonTags
  properties: {
    securityRules: concat(
      [
        {
          name: 'AllowGatewayManager'
          properties: {
            priority: 100
            direction: 'Inbound'
            access: 'Allow'
            protocol: 'Tcp'
            sourceAddressPrefix: 'GatewayManager'
            sourcePortRange: '*'
            destinationAddressPrefix: '*'
            destinationPortRange: '65200-65535'
          }
        }
        {
          name: 'AllowAzureLoadBalancer'
          properties: {
            priority: 110
            direction: 'Inbound'
            access: 'Allow'
            protocol: '*'
            sourceAddressPrefix: 'AzureLoadBalancer'
            sourcePortRange: '*'
            destinationAddressPrefix: '*'
            destinationPortRange: '*'
          }
        }
      ],
      allowInternetIngress
        ? [
            {
              name: 'AllowHttpsInternet'
              properties: {
                priority: 120
                direction: 'Inbound'
                access: 'Allow'
                protocol: 'Tcp'
                sourceAddressPrefix: 'Internet'
                sourcePortRange: '*'
                destinationAddressPrefix: '*'
                destinationPortRange: '443'
              }
            }
          ]
        : !empty(allowedIngressCidrs)
            ? [
                {
                  name: 'AllowHttpsApprovedCidrs'
                  properties: {
                    priority: 120
                    direction: 'Inbound'
                    access: 'Allow'
                    protocol: 'Tcp'
                    sourceAddressPrefixes: allowedIngressCidrs
                    sourcePortRange: '*'
                    destinationAddressPrefix: '*'
                    destinationPortRange: '443'
                  }
                }
              ]
            : [],
      [
        {
          name: 'DenyAllOtherInbound'
          properties: {
            priority: 4000
            direction: 'Inbound'
            access: 'Deny'
            protocol: '*'
            sourceAddressPrefix: '*'
            sourcePortRange: '*'
            destinationAddressPrefix: '*'
            destinationPortRange: '*'
          }
        }
      ]
    )
  }
}

resource nsgPrivateEndpoints 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${cleanPrefix}-pe'
  location: location
  tags: commonTags
  properties: {
    securityRules: [
      {
        name: 'AllowAcaToHttpsPrivateEndpoints'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: containerAppsSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: privateEndpointsSubnetPrefix
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowAcaToNfsStorage'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: containerAppsSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: privateEndpointsSubnetPrefix
          destinationPortRange: '2049'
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
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-${cleanPrefix}'
  location: location
  tags: commonTags
  properties: {
    addressSpace: {
      addressPrefixes: [
        vnetAddressPrefix
      ]
    }
    subnets: [
      {
        name: 'snet-appgw'
        properties: {
          addressPrefix: appGatewaySubnetPrefix
          networkSecurityGroup: {
            id: nsgAppGw.id
          }
        }
      }
      {
        name: 'snet-aca'
        properties: {
          addressPrefix: containerAppsSubnetPrefix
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
        name: 'snet-pe'
        properties: {
          addressPrefix: privateEndpointsSubnetPrefix
          networkSecurityGroup: {
            id: nsgPrivateEndpoints.id
          }
          privateEndpointNetworkPolicies: 'Enabled'
        }
      }
    ]
  }
}

// ============================================================================
// 4. Sentinel Table, DCE, DCR & Optional AMPLS (Canonical Bower Module)
// ============================================================================

module sentinelPipeline '../bicep/main.bicep' = {
  name: '${cleanPrefix}-sentinel-dcr'
  dependsOn: [
    newWorkspace
  ]
  params: {
    location: location
    workspaceName: workspaceName
    namePrefix: dcePrefix
    ingestPrincipalObjectId: idCollector.properties.principalId
    createIngestIdentity: false
    publicNetworkAccess: enablePrivateLinkScope ? 'Disabled' : 'Enabled'
    privateLinkScopeName: enablePrivateLinkScope ? 'ampls-${cleanPrefix}-${suffix}' : ''
    privateLinkIngestionAccessMode: 'PrivateOnly'
    privateEndpointSubnetId: enablePrivateLinkScope ? vnet.properties.subnets[2].id : ''
  }
}

// Grant Management API read-only Log Analytics access for Sentinel delivery proof queries.
resource mgmtWorkspaceReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(workspaceId, idManagement.id, logAnalyticsReaderRole)
  scope: resourceGroup()
  properties: {
    roleDefinitionId: logAnalyticsReaderRole
    principalId: idManagement.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Optional cross-RG / same-RG AcrPull grant for private ACR.
module acrPullGrant './modules/acr-pull-role.bicep' = if (hasAcr) {
  name: '${cleanPrefix}-acr-pull'
  scope: resourceGroup(acrSubscriptionId, acrResourceGroup)
  params: {
    acrName: acrName
    principalId: idAcrPull.properties.principalId
  }
}

// ============================================================================
// 5. Private Key Vault (RBAC-only, Purge Protection, Private Endpoint)
// ============================================================================

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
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
    publicNetworkAccess: keyVaultPublicNetworkAccess
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      ipRules: keyVaultPublicNetworkAccess == 'Enabled' && !empty(keyVaultAllowedIpCidr)
        ? [
            {
              value: keyVaultAllowedIpCidr
            }
          ]
        : []
    }
  }
}

resource kvDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: commonTags
}

resource kvDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: kvDnsZone
  name: 'link-${cleanPrefix}'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnet.id
    }
    registrationEnabled: false
  }
}

resource kvPrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: 'pe-${cleanPrefix}-kv'
  location: location
  tags: commonTags
  properties: {
    subnet: {
      id: vnet.properties.subnets[2].id
    }
    privateLinkServiceConnections: [
      {
        name: 'plsc-kv'
        properties: {
          privateLinkServiceId: keyVault.id
          groupIds: [
            'vault'
          ]
        }
      }
    ]
  }
}

resource kvDnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: kvPrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'privatelink-vaultcore'
        properties: {
          privateDnsZoneId: kvDnsZone.id
        }
      }
    ]
  }
}

resource kvMgmtSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(keyVault.id, idManagement.id, kvSecretsUserRole)
  scope: keyVault
  properties: {
    roleDefinitionId: kvSecretsUserRole
    principalId: idManagement.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource kvCollectorSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableCollectorApp) {
  name: guid(keyVault.id, idCollector.id, kvSecretsUserRole)
  scope: keyVault
  properties: {
    roleDefinitionId: kvSecretsUserRole
    principalId: idCollector.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource kvAppGwSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (enableApplicationGateway) {
  name: guid(keyVault.id, idAppGw.id, kvSecretsUserRole)
  scope: keyVault
  properties: {
    roleDefinitionId: kvSecretsUserRole
    principalId: idAppGw!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource kvDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'diag-kv-to-law'
  scope: keyVault
  properties: {
    workspaceId: workspaceId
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
// 6. Durable Single-Writer POSIX Storage (Azure Files Premium NFSv3 + PE)
// ============================================================================
// SQLite WAL (management.db & queue.db) requires POSIX advisory locks and single-writer semantics.
// NFSv3 on Premium FileStorage over a Private Endpoint satisfies durability and locking without
// exposing shared keys or SMB endpoints.

resource nfsStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  tags: commonTags
  kind: 'FileStorage'
  sku: {
    name: enableZoneRedundancy ? 'Premium_ZRS' : 'Premium_LRS'
  }
  properties: {
    // NFSv3 mounts require secure transfer off on the storage account while traffic is isolated
    // exclusively inside the private VNet subnet via Private Endpoint + NSG.
    supportsHttpsTrafficOnly: false
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    allowCrossTenantReplication: false
    minimumTlsVersion: 'TLS1_2'
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
    }
  }
}

resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2023-05-01' = {
  parent: nfsStorage
  name: 'default'
  properties: {
    shareDeleteRetentionPolicy: {
      enabled: true
      days: 14
    }
  }
}

resource mgmtNfsShare 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = {
  parent: fileService
  name: 'bower-management-data'
  properties: {
    enabledProtocols: 'NFS'
    rootSquash: 'NoRootSquash'
    shareQuota: 100
  }
}

resource collectorNfsShare 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = if (enableCollectorApp) {
  parent: fileService
  name: 'bower-collector-queue'
  properties: {
    enabledProtocols: 'NFS'
    rootSquash: 'NoRootSquash'
    shareQuota: 100
  }
}

var fileStorageSuffix = environment().suffixes.storage

resource fileDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.file.${fileStorageSuffix}'
  location: 'global'
  tags: commonTags
}

resource fileDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: fileDnsZone
  name: 'link-${cleanPrefix}'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnet.id
    }
    registrationEnabled: false
  }
}

resource filePrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: 'pe-${cleanPrefix}-file'
  location: location
  tags: commonTags
  properties: {
    subnet: {
      id: vnet.properties.subnets[2].id
    }
    privateLinkServiceConnections: [
      {
        name: 'plsc-file'
        properties: {
          privateLinkServiceId: nfsStorage.id
          groupIds: [
            'file'
          ]
        }
      }
    ]
  }
}

resource fileDnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: filePrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'privatelink-file'
        properties: {
          privateDnsZoneId: fileDnsZone.id
        }
      }
    ]
  }
}

// ============================================================================
// 7. Azure Container Apps Environment (VNet-Integrated Workload Profiles)
// ============================================================================

#disable-next-line BCP422
var workspaceSharedKey = empty(existingWorkspaceName) ? newWorkspace!.listKeys().primarySharedKey : existingWorkspace!.listKeys().primarySharedKey

resource acaEnv 'Microsoft.App/managedEnvironments@2025-01-01' = {
  name: 'cae-${cleanPrefix}'
  location: location
  tags: commonTags
  properties: {
    zoneRedundant: enableZoneRedundancy
    vnetConfiguration: {
      internal: internalIngressOnly
      infrastructureSubnetId: vnet.properties.subnets[1].id
    }
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: workspaceCustomerId
        sharedKey: workspaceSharedKey
      }
    }
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
  }
  dependsOn: [
    fileDnsZoneGroup
    kvDnsZoneGroup
  ]
}

module acaPrivateDns './modules/aca-private-dns.bicep' = if (internalIngressOnly) {
  name: '${cleanPrefix}-aca-private-dns'
  params: {
    defaultDomain: acaEnv.properties.defaultDomain
    staticIp: acaEnv.properties.staticIp
    vnetId: vnet.id
    cleanPrefix: cleanPrefix
    tags: commonTags
  }
}

resource acaMgmtStorage 'Microsoft.App/managedEnvironments/storages@2025-01-01' = {
  parent: acaEnv
  name: 'bower-mgmt-nfs'
  properties: {
    nfsAzureFile: {
      server: '${nfsStorage.name}.file.${fileStorageSuffix}'
      shareName: '/${nfsStorage.name}/${mgmtNfsShare.name}'
      accessMode: 'ReadWrite'
    }
  }
  dependsOn: [
    fileDnsZoneGroup
  ]
}

resource acaCollectorStorage 'Microsoft.App/managedEnvironments/storages@2025-01-01' = if (enableCollectorApp) {
  parent: acaEnv
  name: 'bower-collector-nfs'
  properties: {
    nfsAzureFile: {
      server: '${nfsStorage.name}.file.${fileStorageSuffix}'
      shareName: '/${nfsStorage.name}/${collectorNfsShare.name}'
      accessMode: 'ReadWrite'
    }
  }
  dependsOn: [
    fileDnsZoneGroup
  ]
}

// ============================================================================
// 8. Bower Workloads: Management API, Management Web Console & Collector
// ============================================================================

var registriesConfig = hasAcr
  ? [
      {
        server: acrLoginServer
        identity: idAcrPull.id
      }
    ]
  : []

resource managementApiApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'bower-management-api'
  location: location
  tags: commonTags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: union(
      {
        '${idManagement.id}': {}
      },
      hasAcr ? { '${idAcrPull.id}': {} } : {}
    )
  }
  properties: {
    managedEnvironmentId: acaEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      registries: registriesConfig
      ingress: {
        external: false
        targetPort: 4320
        transport: 'http'
        allowInsecure: true
      }
    }
    template: {
      containers: [
        {
          name: 'management-api'
          image: managementApiImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            { name: 'BOWER_MANAGEMENT_LISTEN_URL', value: 'http://0.0.0.0:4320' }
            { name: 'BOWER_MANAGEMENT_DB_PATH', value: '/var/lib/bower-management/management.db' }
            { name: 'Bower__Entra__TenantId', value: entraTenantId }
            { name: 'Bower__Entra__Audience', value: entraApiAudience }
            { name: 'Bower__Console__ClientId', value: entraSpaClientId }
            { name: 'Bower__Console__ApiScope', value: entraApiScope }
            { name: 'Bower__Console__RedirectUri', value: redirectUri }
            { name: 'AllowedHosts', value: allowedHosts }
            { name: 'BOWER_MANAGEMENT_TRUSTED_PROXIES', value: '${containerAppsSubnetPrefix},${appGatewaySubnetPrefix}' }
            { name: 'AZURE_CLIENT_ID', value: idManagement.properties.clientId }
          ]
          volumeMounts: [
            {
              volumeName: 'management-data'
              mountPath: '/var/lib/bower-management'
            }
          ]
          probes: [
            {
              type: 'Startup'
              httpGet: {
                path: '/health'
                port: 4320
                scheme: 'HTTP'
              }
              periodSeconds: 5
              failureThreshold: 24
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/health'
                port: 4320
                scheme: 'HTTP'
              }
              periodSeconds: 10
              failureThreshold: 3
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/health'
                port: 4320
                scheme: 'HTTP'
              }
              periodSeconds: 20
              failureThreshold: 6
            }
          ]
        }
      ]
      // Strictly single writer for SQLite WAL durability.
      scale: {
        minReplicas: 1
        maxReplicas: 1
      }
      volumes: [
        {
          name: 'management-data'
          storageName: acaMgmtStorage.name
          storageType: 'NfsAzureFile'
        }
      ]
    }
  }
  dependsOn: [
    kvMgmtSecretsUser
    acrPullGrant
  ]
}

resource managementWebApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'bower-web'
  location: location
  tags: commonTags
  identity: {
    type: hasAcr ? 'UserAssigned' : 'None'
    userAssignedIdentities: hasAcr
      ? {
          '${idAcrPull.id}': {}
        }
      : null
  }
  properties: {
    managedEnvironmentId: acaEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      registries: registriesConfig
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
        allowInsecure: false
      }
    }
    template: {
      containers: [
        {
          name: 'management-web'
          image: managementWebImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'BOWER_API_UPSTREAM', value: 'http://${managementApiApp.name}' }
            { name: 'BOWER_AUTH_MODE', value: 'entra' }
            { name: 'BOWER_ENTRA_TENANT_ID', value: entraTenantId }
            { name: 'BOWER_ENTRA_CLIENT_ID', value: entraSpaClientId }
            { name: 'BOWER_ENTRA_API_SCOPE', value: entraApiScope }
            { name: 'BOWER_ENTRA_REDIRECT_URI', value: redirectUri }
          ]
          probes: [
            {
              type: 'Readiness'
              httpGet: {
                path: '/healthz'
                port: 8080
                scheme: 'HTTP'
              }
              periodSeconds: 10
              failureThreshold: 3
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/healthz'
                port: 8080
                scheme: 'HTTP'
              }
              periodSeconds: 20
              failureThreshold: 6
            }
          ]
        }
      ]
      scale: {
        minReplicas: enableZoneRedundancy ? 2 : 1
        maxReplicas: 4
      }
    }
  }
  dependsOn: [
    acrPullGrant
  ]
}

resource collectorApp 'Microsoft.App/containerApps@2024-03-01' = if (enableCollectorApp) {
  name: 'bower-collector'
  location: location
  tags: commonTags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: union(
      {
        '${idCollector.id}': {}
      },
      hasAcr ? { '${idAcrPull.id}': {} } : {}
    )
  }
  properties: {
    managedEnvironmentId: acaEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      registries: registriesConfig
      secrets: [
        {
          name: 'ingest-token'
          keyVaultUrl: '${keyVault.properties.vaultUri}secrets/${collectorIngestSecretName}'
          identity: idCollector.id
        }
      ]
      ingress: {
        external: true
        targetPort: 4319
        transport: 'http'
        allowInsecure: false
      }
    }
    template: {
      containers: [
        {
          name: 'collector'
          image: collectorImage
          resources: {
            cpu: json('1.0')
            memory: '2Gi'
          }
          env: [
            { name: 'BOWER_LISTEN_URL', value: 'http://0.0.0.0:4319' }
            { name: 'BOWER_COLLECTOR_ID', value: '${cleanPrefix}-azure-collector-01' }
            { name: 'BOWER_ENVIRONMENT', value: environmentName }
            { name: 'BOWER_QUEUE_PATH', value: '/var/lib/bower/queue.db' }
            { name: 'BOWER_QUEUE_MAX_BYTES', value: string(collectorQueueMaxBytes) }
            { name: 'BOWER_POLICY_DIRECTORY', value: '/app/policies/default' }
            { name: 'BOWER_OUTPUT', value: 'azure-logs-ingestion' }
            { name: 'BOWER_AZURE_CREDENTIAL', value: 'managed-identity' }
            { name: 'BOWER_AZURE_CLIENT_ID', value: idCollector.properties.clientId }
            { name: 'BOWER_DCE_ENDPOINT', value: sentinelPipeline.outputs.dataCollectionEndpoint }
            { name: 'BOWER_DCR_ID', value: sentinelPipeline.outputs.dataCollectionRuleImmutableId }
            { name: 'BOWER_STREAM_NAME', value: sentinelPipeline.outputs.streamName }
            { name: 'BOWER_INGEST_TOKEN', secretRef: 'ingest-token' }
            { name: 'BOWER_PRODUCER_SCOPES_JSON', value: collectorProducerScopesJson }
          ]
          volumeMounts: [
            {
              volumeName: 'collector-queue'
              mountPath: '/var/lib/bower'
            }
          ]
          probes: [
            {
              type: 'Readiness'
              httpGet: {
                path: '/health'
                port: 4319
                scheme: 'HTTP'
              }
              periodSeconds: 10
              failureThreshold: 3
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/health/live'
                port: 4319
                scheme: 'HTTP'
              }
              initialDelaySeconds: 15
              periodSeconds: 20
              failureThreshold: 6
            }
          ]
        }
      ]
      // Strictly single writer for SQLite WAL durability.
      scale: {
        minReplicas: 1
        maxReplicas: 1
      }
      volumes: [
        {
          name: 'collector-queue'
          storageName: acaCollectorStorage.name
          storageType: 'NfsAzureFile'
        }
      ]
    }
  }
  dependsOn: [
    kvCollectorSecretsUser
    acrPullGrant
  ]
}

// ============================================================================
// 9. Optional Edge Application Gateway WAF_v2 (OWASP DRS 2.1 Prevention)
// ============================================================================

resource appGwPip 'Microsoft.Network/publicIPAddresses@2024-05-01' = if (enableApplicationGateway) {
  name: 'pip-${cleanPrefix}-appgw'
  location: location
  tags: commonTags
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  zones: enableZoneRedundancy ? ['1', '2', '3'] : []
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}

resource wafPolicy 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies@2024-05-01' = if (enableApplicationGateway) {
  name: 'waf-${cleanPrefix}'
  location: location
  tags: commonTags
  properties: {
    policySettings: {
      state: 'Enabled'
      mode: 'Prevention'
      requestBodyCheck: true
      maxRequestBodySizeInKb: 128
      fileUploadLimitInMb: 10
    }
    managedRules: {
      managedRuleSets: [
        {
          ruleSetType: 'Microsoft_DefaultRuleSet'
          ruleSetVersion: '2.1'
        }
        {
          ruleSetType: 'Microsoft_BotManagerRuleSet'
          ruleSetVersion: '1.0'
        }
      ]
    }
  }
}

resource appGw 'Microsoft.Network/applicationGateways@2024-05-01' = if (enableApplicationGateway) {
  name: 'agw-${cleanPrefix}'
  location: location
  tags: commonTags
  zones: enableZoneRedundancy ? ['1', '2', '3'] : []
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${idAppGw.id}': {}
    }
  }
  properties: {
    sku: {
      name: 'WAF_v2'
      tier: 'WAF_v2'
    }
    autoscaleConfiguration: {
      minCapacity: enableZoneRedundancy ? 2 : 1
      maxCapacity: 4
    }
    firewallPolicy: {
      id: wafPolicy.id
    }
    sslPolicy: {
      policyType: 'Predefined'
      policyName: 'AppGwSslPolicy20220101S'
    }
    sslCertificates: [
      {
        name: 'bower-tls'
        properties: {
          keyVaultSecretId: tlsCertificateKeyVaultUri
        }
      }
    ]
    gatewayIPConfigurations: [
      {
        name: 'appgw-ip-cfg'
        properties: {
          subnet: {
            id: vnet.properties.subnets[0].id
          }
        }
      }
    ]
    frontendIPConfigurations: [
      {
        name: 'frontend-public'
        properties: {
          publicIPAddress: {
            id: appGwPip.id
          }
        }
      }
    ]
    frontendPorts: [
      {
        name: 'port-443'
        properties: {
          port: 443
        }
      }
    ]
    backendAddressPools: [
      {
        name: 'pool-bower-web'
        properties: {
          backendAddresses: [
            {
              fqdn: managementWebApp.properties.configuration.ingress.fqdn
            }
          ]
        }
      }
    ]
    probes: [
      {
        name: 'probe-bower-web'
        properties: {
          protocol: 'Https'
          path: '/healthz'
          interval: 30
          timeout: 10
          unhealthyThreshold: 3
          pickHostNameFromBackendHttpSettings: true
        }
      }
    ]
    backendHttpSettingsCollection: [
      {
        name: 'bhs-bower-web'
        properties: {
          port: 443
          protocol: 'Https'
          cookieBasedAffinity: 'Disabled'
          pickHostNameFromBackendAddress: true
          requestTimeout: 30
          probe: {
            id: resourceId('Microsoft.Network/applicationGateways/probes', 'agw-${cleanPrefix}', 'probe-bower-web')
          }
        }
      }
    ]
    httpListeners: [
      {
        name: 'listener-https'
        properties: {
          frontendIPConfiguration: {
            id: resourceId('Microsoft.Network/applicationGateways/frontendIPConfigurations', 'agw-${cleanPrefix}', 'frontend-public')
          }
          frontendPort: {
            id: resourceId('Microsoft.Network/applicationGateways/frontendPorts', 'agw-${cleanPrefix}', 'port-443')
          }
          protocol: 'Https'
          sslCertificate: {
            id: resourceId('Microsoft.Network/applicationGateways/sslCertificates', 'agw-${cleanPrefix}', 'bower-tls')
          }
          hostName: empty(customDomain) ? null : customDomain
          requireServerNameIndication: !empty(customDomain)
        }
      }
    ]
    requestRoutingRules: [
      {
        name: 'rule-bower-web'
        properties: {
          ruleType: 'Basic'
          priority: 100
          httpListener: {
            id: resourceId('Microsoft.Network/applicationGateways/httpListeners', 'agw-${cleanPrefix}', 'listener-https')
          }
          backendAddressPool: {
            id: resourceId('Microsoft.Network/applicationGateways/backendAddressPools', 'agw-${cleanPrefix}', 'pool-bower-web')
          }
          backendHttpSettings: {
            id: resourceId('Microsoft.Network/applicationGateways/backendHttpSettingsCollection', 'agw-${cleanPrefix}', 'bhs-bower-web')
          }
        }
      }
    ]
  }
  dependsOn: [
    kvAppGwSecretsUser
    acaPrivateDns
  ]
}

resource appGwDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (enableApplicationGateway) {
  name: 'diag-appgw-to-law'
  scope: appGw
  properties: {
    workspaceId: workspaceId
    logs: [
      { category: 'ApplicationGatewayAccessLog', enabled: true }
      { category: 'ApplicationGatewayPerformanceLog', enabled: true }
      { category: 'ApplicationGatewayFirewallLog', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}

// ============================================================================
// Outputs (Metadata & Endpoints Only — Never Secrets)
// ============================================================================

output resourceGroupLocation string = location
output vnetId string = vnet.id
output containerAppsEnvironmentName string = acaEnv.name
output containerAppsDefaultDomain string = acaEnv.properties.defaultDomain
output managementWebFqdn string = managementWebApp.properties.configuration.ingress.fqdn
output managementApiInternalFqdn string = managementApiApp.properties.configuration.ingress.fqdn
output collectorFqdn string = enableCollectorApp ? collectorApp!.properties.configuration.ingress.fqdn : ''
output applicationGatewayPublicIp string = enableApplicationGateway ? appGwPip!.properties.ipAddress : ''
output keyVaultName string = keyVault.name
output keyVaultUri string = keyVault.properties.vaultUri
output nfsStorageAccountName string = nfsStorage.name
output workspaceName string = workspaceName
output dataCollectionEndpoint string = sentinelPipeline.outputs.dataCollectionEndpoint
output dataCollectionRuleImmutableId string = sentinelPipeline.outputs.dataCollectionRuleImmutableId
output streamName string = sentinelPipeline.outputs.streamName
output tableName string = sentinelPipeline.outputs.tableName
output privateLinkScopeId string = sentinelPipeline.outputs.privateLinkScopeId
output managementIdentityPrincipalId string = idManagement.properties.principalId
output collectorIdentityPrincipalId string = idCollector.properties.principalId
output acrPullIdentityPrincipalId string = idAcrPull.properties.principalId
