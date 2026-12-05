// Generic Private Endpoint module for Bower Azure Functions collector resources
// (Function App sites, host/identity Storage blob & table, and Service Bus namespace).
targetScope = 'resourceGroup'

@description('Private endpoint resource name.')
param name string

@description('Private link service connection name.')
param connectionName string

@description('Azure region for the private endpoint.')
param location string

@description('Full resource ID of the subnet hosting the private endpoint.')
param subnetId string

@description('Target Azure resource ID (Function App, Storage Account or Service Bus namespace).')
param privateLinkServiceId string

@description('Private Link group IDs (for example sites, blob, table or namespace).')
param groupIds array

@description('Optional Private DNS Zone resource ID (for example privatelink.azurewebsites.net, privatelink.blob.core.windows.net, privatelink.table.core.windows.net or privatelink.servicebus.windows.net) to attach a Private DNS Zone Group.')
param privateDnsZoneResourceId string = ''

resource privateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: name
  location: location
  properties: {
    subnet: {
      id: subnetId
    }
    privateLinkServiceConnections: [
      {
        name: connectionName
        properties: {
          privateLinkServiceId: privateLinkServiceId
          groupIds: groupIds
        }
      }
    ]
  }
}

resource privateDnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = if (!empty(privateDnsZoneResourceId)) {
  parent: privateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'default'
        properties: {
          privateDnsZoneId: privateDnsZoneResourceId
        }
      }
    ]
  }
}

output privateEndpointId string = privateEndpoint.id
