// Creates the Private DNS Zone and wildcard A record for an internal Container Apps Environment.
// Isolated into a module because Private DNS Zone resource names must be deployment-start constants.
targetScope = 'resourceGroup'

@description('Internal Container Apps Environment defaultDomain (for example <env>.australiaeast.azurecontainerapps.io).')
param defaultDomain string

@description('Static internal IPv4 address of the Container Apps Environment.')
param staticIp string

@description('Virtual Network resource ID to link to the Private DNS Zone.')
param vnetId string

@description('Short environment prefix for link naming.')
param cleanPrefix string

@description('Tags applied to the Private DNS Zone.')
param tags object = {}

resource acaEnvDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: defaultDomain
  location: 'global'
  tags: tags
}

resource acaEnvDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: acaEnvDnsZone
  name: 'link-${cleanPrefix}'
  location: 'global'
  properties: {
    virtualNetwork: {
      id: vnetId
    }
    registrationEnabled: false
  }
}

resource acaEnvWildcardRecord 'Microsoft.Network/privateDnsZones/A@2024-06-01' = {
  parent: acaEnvDnsZone
  name: '*'
  properties: {
    ttl: 300
    aRecords: [
      {
        ipv4Address: staticIp
      }
    ]
  }
}

output privateDnsZoneId string = acaEnvDnsZone.id
