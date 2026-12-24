// Private-network serverless hosting baseline for Bower on Microsoft Azure (Australia East).
// Adds a dedicated lean VNet, Private DNS Zones, and Private Endpoints on top of the simplified
// serverless stack so Function App, Storage, Service Bus, and Key Vault disable public network access.
//
// Requires apimSku = 'StandardV2' (outbound VNet integration) and serviceBusSku = 'Premium' (Private Endpoints).
// Copy to parameters.bicepparam (git-ignored) and populate your Entra IDs and publisher email.

using './main.bicep'

param location = 'australiaeast'
param allowNonAustralianRegions = false
param namePrefix = 'bower'
param environmentName = 'prod'

// Microsoft Entra ID (Bower Ingest API app registration)
param entraTenantId = '00000000-0000-0000-0000-000000000000'
param entraAudience = '00000000-0000-0000-0000-000000000000'
param operatorAudience = ''
param producerClaim = 'oid'
param producerScopesJson = '[]'

// Log Analytics & Sentinel DCR
param existingWorkspaceName = ''
param logRetentionInDays = 365
param enableSentinelOnboarding = false

// Private Endpoints require Service Bus Premium when durable queue is enabled
param enableDurableQueue = true
param serviceBusSku = 'Premium'
param serviceBusCapacity = 1

// Action groups to notify when events are dead-lettered or backing up. Empty notifies nobody: set this before go-live.
param alertActionGroupResourceIds = []

// Private Function backend requires APIM StandardV2 outbound VNet integration
param enableApim = true
param apimSku = 'StandardV2'
param publisherName = 'Bower Security Telemetry'
param publisherEmail = 'security-ops@example.com'
param partners = []
param apimKeyVaultNamedValues = []

// Key Vault defaults to publicNetworkAccess = Disabled when enablePrivateNetworking = true
param keyVaultPublicNetworkAccess = 'Auto'
param keyVaultAllowedIpCidrs = []

// Provision lean VNet (snet-func, snet-apim, snet-pe), NSG, Private DNS Zones, and Private Endpoints
param enablePrivateNetworking = true
param enablePrivateLinkScope = false

// Networks your operators connect from (peered hub, VPN or jump-host subnet). Empty means nobody can list or
// replay dead letters: set this before go-live.
param operatorSourceAddressPrefixes = []

param tags = {
  owner: 'security-operations'
  network: 'private'
}
