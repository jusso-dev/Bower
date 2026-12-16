// Azure API Management (APIM) front door for Bower.Functions.Collector.
// Plan-only by default: review with `az deployment group what-if` before any apply.
// See docs/deployment/azure-function.md.
//
// Exposes two ingest patterns over one APIM gateway:
//   - Pattern A (/v1/events, /v1/status): internal/multi-cloud producers sending Entra v2
//     tokens with the Bower.Producer app role. APIM validates the token, enforces body
//     size and per-caller rate limits, and passes Authorization straight through to the
//     Function App (which re-validates the token and producer scopes in code).
//   - Pattern B (/partner/v1/events, /partner/v1/status): external third-party partners
//     behind a per-partner APIM Product + Subscription with IP allow-list, mTLS client
//     certificate thumbprint + validity check, per-partner rate limit, header stripping,
//     and authentication-managed-identity exchanging for that partner's User-Assigned
//     Managed Identity (UAMI). Each partner UAMI oid is pinned in BOWER_PRODUCER_SCOPES_JSON.
//
// Operator dead-letter routes (/v1/dead-letters, /v1/dead-letters/replay) are intentionally
// not exposed on this producer gateway.
//
// Tier note: BasicV2 supports mTLS (enableClientCertificate), validate-azure-ad-token,
// authentication-managed-identity, ip-filter and rate-limit-by-key, but does NOT support
// outbound VNet integration. Use StandardV2 with vnetSubnetResourceId to reach a Function
// App whose publicNetworkAccess is Disabled over Private Link.
targetScope = 'resourceGroup'

@description('Azure region for APIM. Defaults to australiaeast; non-Australian regions are refused unless allowNonAustralianRegions is true.')
param location string = 'australiaeast'

@description('Explicitly allow deployment outside australiaeast / australiasoutheast.')
param allowNonAustralianRegions bool = false

@description('Bower resource name prefix (lowercase letters, digits and hyphens).')
@minLength(3)
@maxLength(20)
param namePrefix string = 'bower'

@description('APIM SKU. BasicV2 for public backend qualification/dev-test; StandardV2 when outbound VNet integration to a private Function App is required.')
@allowed([
  'BasicV2'
  'StandardV2'
])
param apimSku string = 'BasicV2'

@description('APIM capacity units.')
@minValue(1)
@maxValue(10)
param apimCapacity int = 1

@description('Publisher display name shown in APIM metadata.')
param publisherName string = 'Bower Security Telemetry'

@description('Publisher contact email for APIM service notifications.')
param publisherEmail string

@description('Default hostname of the target Bower Azure Functions collector (without scheme), e.g. bower-fn-xxxx.azurewebsites.net.')
param functionAppHostName string

@description('Entra tenant (directory) ID that issues Bower.Producer tokens.')
param entraTenantId string

@description('Exact Bower Ingest API application (client) ID used as the Entra token audience.')
param entraAudience string

@description('Optional subnet resource ID delegated to Microsoft.Web/serverFarms for outbound VNet integration (requires apimSku=StandardV2).')
param vnetSubnetResourceId string = ''

@description('Pattern A (internal) per-caller rate limit calls per renewal window.')
@minValue(1)
param internalRateLimitCalls int = 6000

@description('Pattern A (internal) rate limit renewal period in seconds.')
@minValue(1)
param internalRateLimitRenewalSeconds int = 60

@description('Pattern B external partner definitions. Each partner gets its own APIM Product, Subscription, IP allow-list, mTLS thumbprint pin, rate limit, and UAMI token exchange.')
param partners array = []

@description('Optional resource tags applied to APIM.')
param tags object = {}

var australianRegions = [
  'australiaeast'
  'australiasoutheast'
]
var locationAllowed = allowNonAustralianRegions || contains(australianRegions, toLower(location))
var regionGuard = locationAllowed
  ? location
  : fail('Non-Australian region "${location}" is refused by default. Use australiaeast or australiasoutheast, or set allowNonAustralianRegions=true.')
var vnetGuard = empty(vnetSubnetResourceId) || apimSku == 'StandardV2'
  ? 'ok'
  : fail('Outbound VNet integration requires apimSku=StandardV2; BasicV2 does not support VNet integration.')

var suffix = uniqueString(resourceGroup().id, namePrefix)
var apimName = '${namePrefix}-apim-${suffix}'
var hasPartners = !empty(partners)
var uamiMap = toObject(partners, partner => partner.uamiResourceId, partner => {})
var backendBaseUrl = 'https://${functionAppHostName}/v1'

resource apim 'Microsoft.ApiManagement/service@2024-05-01' = {
  name: apimName
  location: regionGuard
  tags: tags
  sku: {
    name: apimSku
    capacity: apimCapacity
  }
  identity: hasPartners
    ? {
        type: 'SystemAssigned, UserAssigned'
        userAssignedIdentities: uamiMap
      }
    : {
        type: 'SystemAssigned'
      }
  properties: {
    publisherName: publisherName
    publisherEmail: publisherEmail
    // Request client certificates on v2 gateways so Pattern B mTLS policies can inspect context.Request.Certificate.
    enableClientCertificate: true
    virtualNetworkType: !empty(vnetSubnetResourceId) && vnetGuard == 'ok' ? 'External' : 'None'
    virtualNetworkConfiguration: !empty(vnetSubnetResourceId) && vnetGuard == 'ok'
      ? {
          subnetResourceId: vnetSubnetResourceId
        }
      : null
  }
}

resource functionBackend 'Microsoft.ApiManagement/service/backends@2024-05-01' = {
  parent: apim
  name: 'bower-function'
  properties: {
    description: 'Bower Azure Functions collector (/v1)'
    protocol: 'http'
    url: backendBaseUrl
    tls: {
      validateCertificateChain: true
      validateCertificateName: true
    }
  }
}

// Pattern A: Internal and multi-cloud producers (Entra token pass-through).
resource internalApi 'Microsoft.ApiManagement/service/apis@2024-05-01' = {
  parent: apim
  name: 'bower-internal'
  properties: {
    displayName: 'Bower Ingest (Internal Entra Pass-Through)'
    description: 'Pattern A ingest API for internal producers authenticating with Microsoft Entra Bower.Producer tokens.'
    path: 'v1'
    protocols: [
      'https'
    ]
    serviceUrl: backendBaseUrl
    subscriptionRequired: false
  }
}

resource internalPostEvents 'Microsoft.ApiManagement/service/apis/operations@2024-05-01' = {
  parent: internalApi
  name: 'post-events'
  properties: {
    displayName: 'Ingest Security Event'
    method: 'POST'
    urlTemplate: '/events'
  }
}

resource internalGetStatus 'Microsoft.ApiManagement/service/apis/operations@2024-05-01' = {
  parent: internalApi
  name: 'get-status'
  properties: {
    displayName: 'Collector Status (Metadata Only)'
    method: 'GET'
    urlTemplate: '/status'
  }
}

var internalPolicyXml = '''
<policies>
  <inbound>
    <base />
    <choose>
      <when condition="@{
        var raw = context.Request.Headers.GetValueOrDefault(&quot;Content-Length&quot;, &quot;0&quot;);
        long len;
        return long.TryParse(raw, out len) &amp;&amp; len &gt; 1048576;
      }">
        <return-response>
          <set-status code="413" reason="Payload Too Large" />
          <set-header name="Content-Type" exists-action="override">
            <value>application/json; charset=utf-8</value>
          </set-header>
          <set-body>{"error":"payload-too-large"}</set-body>
        </return-response>
      </when>
    </choose>
    <validate-content unspecified-content-type-action="ignore" max-size="1048576" size-exceeded-action="prevent" />
    <validate-azure-ad-token tenant-id="__TENANT_ID__" header-name="Authorization" failed-validation-httpcode="401" failed-validation-error-message="Unauthorized" output-token-variable-name="bowerToken">
      <audiences>
        <audience>__AUDIENCE__</audience>
      </audiences>
      <required-claims>
        <claim name="roles" match="any">
          <value>Bower.Producer</value>
        </claim>
      </required-claims>
    </validate-azure-ad-token>
    <rate-limit-by-key calls="__CALLS__" renewal-period="__RENEWAL__" counter-key="@(((Jwt)context.Variables[&quot;bowerToken&quot;]).Claims.GetValueOrDefault(&quot;oid&quot;, context.Request.IpAddress))" remaining-calls-header-name="X-RateLimit-Remaining" retry-after-header-name="Retry-After" />
    <set-backend-service backend-id="bower-function" />
  </inbound>
  <backend>
    <base />
  </backend>
  <outbound>
    <base />
  </outbound>
  <on-error>
    <base />
  </on-error>
</policies>
'''

resource internalApiPolicy 'Microsoft.ApiManagement/service/apis/policies@2024-05-01' = {
  parent: internalApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: replace(
      replace(
        replace(
          replace(internalPolicyXml, '__TENANT_ID__', entraTenantId),
          '__AUDIENCE__',
          entraAudience
        ),
        '__CALLS__',
        string(internalRateLimitCalls)
      ),
      '__RENEWAL__',
      string(internalRateLimitRenewalSeconds)
    )
  }
  dependsOn: [
    functionBackend
  ]
}

// Pattern B: External third-party partners (mTLS + subscription key + IP filter + per-partner UAMI token exchange).
resource partnerApi 'Microsoft.ApiManagement/service/apis@2024-05-01' = {
  parent: apim
  name: 'bower-partner'
  properties: {
    displayName: 'Bower Ingest (External Partner Token Exchange)'
    description: 'Pattern B ingest API for external partners behind per-partner mTLS, IP allow-list, rate limits and UAMI token exchange.'
    path: 'partner/v1'
    protocols: [
      'https'
    ]
    serviceUrl: backendBaseUrl
    subscriptionRequired: true
  }
}

resource partnerPostEvents 'Microsoft.ApiManagement/service/apis/operations@2024-05-01' = {
  parent: partnerApi
  name: 'post-events'
  properties: {
    displayName: 'Ingest Security Event (Partner)'
    method: 'POST'
    urlTemplate: '/events'
  }
}

resource partnerGetStatus 'Microsoft.ApiManagement/service/apis/operations@2024-05-01' = {
  parent: partnerApi
  name: 'get-status'
  properties: {
    displayName: 'Collector Status (Partner Metadata Only)'
    method: 'GET'
    urlTemplate: '/status'
  }
}

resource partnerApiPolicy 'Microsoft.ApiManagement/service/apis/policies@2024-05-01' = {
  parent: partnerApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: '''
<policies>
  <inbound>
    <base />
    <choose>
      <when condition="@{
        var raw = context.Request.Headers.GetValueOrDefault(&quot;Content-Length&quot;, &quot;0&quot;);
        long len;
        return long.TryParse(raw, out len) &amp;&amp; len &gt; 1048576;
      }">
        <return-response>
          <set-status code="413" reason="Payload Too Large" />
          <set-header name="Content-Type" exists-action="override">
            <value>application/json; charset=utf-8</value>
          </set-header>
          <set-body>{"error":"payload-too-large"}</set-body>
        </return-response>
      </when>
    </choose>
    <validate-content unspecified-content-type-action="ignore" max-size="1048576" size-exceeded-action="prevent" />
    <set-backend-service backend-id="bower-function" />
  </inbound>
  <backend>
    <base />
  </backend>
  <outbound>
    <base />
  </outbound>
  <on-error>
    <base />
  </on-error>
</policies>
'''
  }
  dependsOn: [
    functionBackend
  ]
}

resource partnerProducts 'Microsoft.ApiManagement/service/products@2024-05-01' = [for partner in partners: {
  parent: apim
  name: 'partner-${partner.id}'
  properties: {
    displayName: 'Bower Partner - ${partner.displayName}'
    description: 'Dedicated APIM product for external partner ${partner.displayName}.'
    subscriptionRequired: true
    approvalRequired: false
    state: 'published'
  }
}]

resource partnerProductApis 'Microsoft.ApiManagement/service/products/apis@2024-05-01' = [for (partner, i) in partners: {
  parent: partnerProducts[i]
  name: partnerApi.name
}]

var partnerPolicyTemplate = '''
<policies>
  <inbound>
    <base />
    <ip-filter action="allow">
__IP_ENTRIES__
    </ip-filter>
    <choose>
      <when condition="@{
        var cert = context.Request.Certificate;
        var now = DateTime.UtcNow;
        return cert == null
          || now &lt; cert.NotBefore
          || now &gt; cert.NotAfter
          || !string.Equals(cert.Thumbprint, &quot;__THUMBPRINT__&quot;, StringComparison.OrdinalIgnoreCase);
      }">
        <return-response>
          <set-status code="403" reason="Invalid client certificate" />
          <set-header name="Content-Type" exists-action="override">
            <value>application/json; charset=utf-8</value>
          </set-header>
          <set-body>{"error":"invalid-client-certificate"}</set-body>
        </return-response>
      </when>
    </choose>
    <rate-limit-by-key calls="__CALLS__" renewal-period="__RENEWAL__" counter-key="@(context.Subscription.Id)" remaining-calls-header-name="X-RateLimit-Remaining" retry-after-header-name="Retry-After" />
    <set-header name="Ocp-Apim-Subscription-Key" exists-action="delete" />
    <set-query-parameter name="subscription-key" exists-action="delete" />
    <set-header name="Authorization" exists-action="delete" />
    <authentication-managed-identity resource="api://__AUDIENCE__" client-id="__UAMI_CLIENT_ID__" />
  </inbound>
  <backend>
    <base />
  </backend>
  <outbound>
    <base />
  </outbound>
  <on-error>
    <base />
  </on-error>
</policies>
'''

resource partnerProductPolicies 'Microsoft.ApiManagement/service/products/policies@2024-05-01' = [for (partner, i) in partners: {
  parent: partnerProducts[i]
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: replace(
      replace(
        replace(
          replace(
            replace(
              replace(
                partnerPolicyTemplate,
                '__IP_ENTRIES__',
                join(
                  concat(
                    map(partner.?allowedIps ?? [], ip => '      <address>${ip}</address>'),
                    map(partner.?allowedIpRanges ?? [], r => '      <address-range from="${r.from}" to="${r.to}" />')
                  ),
                  '\n'
                )
              ),
              '__THUMBPRINT__',
              toUpper(partner.certThumbprint)
            ),
            '__CALLS__',
            string(partner.?rateLimitCalls ?? 120)
          ),
          '__RENEWAL__',
          string(partner.?rateLimitRenewalSeconds ?? 60)
        ),
        '__AUDIENCE__',
        entraAudience
      ),
      '__UAMI_CLIENT_ID__',
      partner.uamiClientId
    )
  }
}]

resource partnerSubscriptions 'Microsoft.ApiManagement/service/subscriptions@2024-05-01' = [for (partner, i) in partners: {
  parent: apim
  name: 'sub-partner-${partner.id}'
  properties: {
    displayName: 'Subscription for ${partner.displayName}'
    scope: '/products/${partnerProducts[i].name}'
    state: 'active'
    allowTracing: false
  }
}]

output apimName string = apim.name
output apimResourceId string = apim.id
output systemAssignedPrincipalId string = apim.identity.principalId
output gatewayUrl string = apim.properties.gatewayUrl
output internalIngestUrl string = '${apim.properties.gatewayUrl}/v1/events'
output internalStatusUrl string = '${apim.properties.gatewayUrl}/v1/status'
output partnerIngestUrl string = '${apim.properties.gatewayUrl}/partner/v1/events'
output partnerStatusUrl string = '${apim.properties.gatewayUrl}/partner/v1/status'
output partnerSubscriptionIds array = [for (partner, i) in partners: {
  id: partner.id
  subscriptionName: partnerSubscriptions[i].name
  subscriptionResourceId: partnerSubscriptions[i].id
}]
