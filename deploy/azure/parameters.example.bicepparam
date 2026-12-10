// Production baseline parameter file for Bower on Microsoft Azure (Australia East).
// Copy to parameters.bicepparam (git-ignored) and populate pinned @sha256 digests and Entra IDs.
// Never commit real tenant IDs, custom internal hostnames, or Key Vault secret values.

using './main.bicep'

param location = 'australiaeast'
param allowNonAustralianRegion = false
param namePrefix = 'bower-prod'
param environmentName = 'prod'

// Pinned immutable digests resolved from ACR (never :latest)
param managementApiImage = 'crbowerprod000000.azurecr.io/bower-management@sha256:0000000000000000000000000000000000000000000000000000000000000000'
param managementWebImage = 'crbowerprod000000.azurecr.io/bower-web@sha256:0000000000000000000000000000000000000000000000000000000000000000'
param enableCollectorApp = true
param collectorImage = 'crbowerprod000000.azurecr.io/bower-collector@sha256:0000000000000000000000000000000000000000000000000000000000000000'
param acrResourceId = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-bower-prod/providers/Microsoft.ContainerRegistry/registries/crbowerprod000000'

// Sentinel / Log Analytics (leave existingWorkspaceName empty to provision a new workspace)
param existingWorkspaceName = ''
param logRetentionInDays = 365

// Microsoft Entra ID authentication (non-secret public identifiers)
param entraTenantId = '00000000-0000-0000-0000-000000000000'
param entraApiAudience = 'api://00000000-0000-0000-0000-000000000000'
param entraSpaClientId = '00000000-0000-0000-0000-000000000000'
param entraApiScope = 'api://00000000-0000-0000-0000-000000000000/access_as_user'
param customDomain = 'bower.example.gov.au'

// Zero-Trust network posture
param internalIngressOnly = true
param enableApplicationGateway = true
param tlsCertificateKeyVaultUri = 'https://kv-bower-prod-000000.vault.azure.net/secrets/bower-tls-cert'
param allowedIngressCidrs = [
  '203.0.113.0/24'
]
param allowInternetIngress = false
param enableZoneRedundancy = true
param enablePrivateLinkScope = false
param keyVaultPublicNetworkAccess = 'Disabled'

// Collector defaults (default-deny producer scopes until reviewed)
param collectorIngestSecretName = 'bower-collector-ingest-token'
param collectorProducerScopesJson = '[]'
param collectorQueueMaxBytes = 10737418240

param tags = {
  owner: 'security-operations'
  classification: 'official'
}
