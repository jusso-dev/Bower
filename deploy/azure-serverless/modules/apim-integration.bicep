// Companion module for APIM diagnostic logging and Key Vault-backed Named Values.
// Deployed after APIM's system-assigned managed identity holds Key Vault Secrets User
// on the stack's Key Vault, so Key Vault Named Values resolve without storing secrets in Bicep.
targetScope = 'resourceGroup'

@description('Name of the existing APIM service in this resource group.')
param apimName string

@description('Optional Log Analytics workspace resource ID for APIM gateway diagnostics. Empty disables diagnostics.')
param workspaceResourceId string = ''

@description('Optional Key Vault-backed APIM Named Values. Each item needs { name, displayName, secretIdentifier }.')
param keyVaultNamedValues array = []

resource apim 'Microsoft.ApiManagement/service@2024-05-01' existing = {
  name: apimName
}

resource apimDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (!empty(workspaceResourceId)) {
  name: 'diag-apim-to-law'
  scope: apim
  properties: {
    workspaceId: workspaceResourceId
    logs: [
      {
        category: 'GatewayLogs'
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

resource namedValues 'Microsoft.ApiManagement/service/namedValues@2024-05-01' = [for item in keyVaultNamedValues: {
  parent: apim
  name: item.name
  properties: {
    displayName: item.displayName
    secret: true
    keyVault: {
      secretIdentifier: item.secretIdentifier
    }
  }
}]

output namedValueNames array = [for (item, i) in keyVaultNamedValues: namedValues[i].name]
