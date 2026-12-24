// Azure Monitor alerts for the durable Service Bus queue of the serverless stack.
// Without them, events that could not reach Sentinel wait in the dead-letter queue unseen.
// Platform metrics only: no payloads, identifiers or tokens are read.
targetScope = 'resourceGroup'

@description('Service Bus namespace name in this resource group.')
param serviceBusNamespaceName string

@description('Queue that holds redacted, policy-approved events.')
param queueName string

@description('Resource name prefix for the alert rules.')
param namePrefix string

@description('Action group resource IDs to notify. Empty still records fired alerts in Azure Monitor but notifies nobody.')
param actionGroupResourceIds array = []

@description('Queued events above which delivery is considered to be falling behind.')
@minValue(1)
param backlogThreshold int = 5000

@description('Tags applied to the alert rules.')
param tags object = {}

resource namespace 'Microsoft.ServiceBus/namespaces@2024-01-01' existing = {
  name: serviceBusNamespaceName
}

var rules = [
  {
    name: 'dead-letters'
    description: 'Security events could not be delivered to Sentinel and are held in the dead-letter queue. Fix the destination, then replay them with POST /v1/dead-letters/replay.'
    metric: 'DeadletteredMessages'
    threshold: 0
    severity: 1
    window: 'PT5M'
  }
  {
    name: 'backlog'
    description: 'Security events are queued faster than they reach Sentinel. Check DCR throttling, the ingestion endpoint and Function App errors.'
    metric: 'ActiveMessages'
    threshold: backlogThreshold
    severity: 2
    window: 'PT15M'
  }
]

resource alerts 'Microsoft.Insights/metricAlerts@2018-03-01' = [for rule in rules: {
  name: '${namePrefix}-queue-${rule.name}'
  location: 'global'
  tags: tags
  properties: {
    description: rule.description
    severity: rule.severity
    enabled: true
    scopes: [
      namespace.id
    ]
    evaluationFrequency: 'PT1M'
    windowSize: rule.window
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: rule.name
          criterionType: 'StaticThresholdCriterion'
          metricNamespace: 'Microsoft.ServiceBus/namespaces'
          metricName: rule.metric
          operator: 'GreaterThan'
          threshold: rule.threshold
          timeAggregation: 'Maximum'
          dimensions: [
            {
              name: 'EntityName'
              operator: 'Include'
              values: [
                queueName
              ]
            }
          ]
        }
      ]
    }
    autoMitigate: true
    actions: [for id in actionGroupResourceIds: {
      actionGroupId: id
    }]
  }
}]

output alertRuleNames array = [for (rule, i) in rules: alerts[i].name]
