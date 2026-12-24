// Simplified serverless hosting baseline for Bower on Microsoft Azure (Australia East).
// Deploys only: APIM Basic v2 + Azure Functions Collector (Flex Consumption) + Service Bus Standard
// + Azure Key Vault (RBAC + purge protection) + Log Analytics / Sentinel DCE & DCR (BowerSecurity_CL).
// No Container Apps, ACR, NFS, WAF, or Management Console.
//
// Copy to parameters.bicepparam (git-ignored) and fill in your Entra IDs and publisher email.
// Never commit real tenant IDs, producer scopes, or Key Vault secret values.

using './main.bicep'

param location = 'australiaeast'
param allowNonAustralianRegions = false
param namePrefix = 'bower'
param environmentName = 'prod'

// Microsoft Entra ID (Bower Ingest API app registration; see deploy/entra/ingest-api-app-manifest.json)
param entraTenantId = '00000000-0000-0000-0000-000000000000'
param entraAudience = '00000000-0000-0000-0000-000000000000'
param operatorAudience = ''
param producerClaim = 'oid'

// Default-deny until reviewed; replace with your approved producer scope tuples
param producerScopesJson = '[]'

// Log Analytics & Sentinel DCR
// Leave existingWorkspaceName empty to create a new workspace, or specify an existing workspace in this RG.
param existingWorkspaceName = ''
param logRetentionInDays = 365
param enableSentinelOnboarding = false

// Durable Service Bus queue (enabled by default so events are buffered durably before 202)
param enableDurableQueue = true
param serviceBusSku = 'Standard'

// Action groups to notify when events are dead-lettered or backing up. Empty notifies nobody: set this before go-live.
param alertActionGroupResourceIds = []

// Azure API Management front door (BasicV2 for simple hosting)
param enableApim = true
param apimSku = 'BasicV2'
param publisherName = 'Bower Security Telemetry'
param publisherEmail = 'security-ops@example.com'

// Optional Pattern B external partners (mTLS + subscription key + IP allow-list + per-partner UAMI)
param partners = []

// Optional Key Vault-backed APIM Named Values (URIs only; never store secret values here)
param apimKeyVaultNamedValues = []

// Azure Key Vault (RBAC-only; add your operator CIDR when managing secrets from a workstation)
param keyVaultPublicNetworkAccess = 'Auto'
param keyVaultAllowedIpCidrs = []

// Keep false for simple hosting (zero VNet/Private DNS overhead).
// See parameters.private.example.bicepparam for full VNet + Private Endpoint isolation.
param enablePrivateNetworking = false

param tags = {
  owner: 'security-operations'
}
