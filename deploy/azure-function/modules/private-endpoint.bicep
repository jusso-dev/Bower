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

output privateEndpointId string = privateEndpoint.id
