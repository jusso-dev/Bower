# Sentinel KQL reconciliation and verification queries (#136)

Reusable, parameterized KQL queries for proving Bower's delivery, deduplication,
latency, redaction, and default-deny claims against a throwaway Microsoft Sentinel /
Log Analytics workspace (`BowerSecurity_CL`).

All queries operate on synthetic lab runs only. Never embed real workspace IDs,
credentials, personal identifiers, or raw secret canaries in committed queries.

## Common parameters

Replace each `let` parameter at the top of the query before running:

| Parameter | Type | Description |
| --- | --- | --- |
| `runId` | `string` | Unique synthetic campaign identifier stamped into `RequestCorrelationId` (prefix `<runId>:`). |
| `windowStart` | `datetime` | Inclusive UTC start of the test window (with 5-minute pre-padding). |
| `windowEnd` | `datetime` | Inclusive UTC end of the test window (after backlog drain + indexing wait). |
| `collectorId` | `string` | Optional `CollectorId` filter (leave `""` to include all collectors in the run). |
| `expectedCount` | `long` | Count of distinct admitted/acknowledged events recorded by the lab generator. |

## Queries

| File | Claim verified |
| --- | --- |
| [`event-loss-and-accounting.kql`](event-loss-and-accounting.kql) | Zero acknowledged loss: compares distinct `(CollectorId, EventId)` delivered rows against `expectedCount`. |
| [`duplicate-detection.kql`](duplicate-detection.kql) | Measures raw vs deduplicated counts per `(CollectorId, EventId)` and flags unexpected duplicates. |
| [`redaction-and-default-deny.kql`](redaction-and-default-deny.kql) | Zero raw secret patterns (JWT, AWS access key, credit-card Luhn-like shapes, Bearer tokens) and zero default-denied event types in `BowerSecurity_CL`. |
| [`delivery-latency-percentiles.kql`](delivery-latency-percentiles.kql) | Computes p50, p95, p99 and max end-to-end latency (`ingestion_time() - TimeGenerated`) overall and per `SourceAdapter` / delivery mode. |
| [`durable-azure-ingest-reconciliation.kql`](durable-azure-ingest-reconciliation.kql) | Replay-safe reconciliation for Azure Functions Service Bus durable ingest (#137), deduplicating on `(CollectorId, EventId)`. |

## Running via Azure CLI

```bash
az monitor log-analytics query \
  --workspace "$WORKSPACE_CUSTOMER_ID" \
  --analytics-query "$(cat tests/kql/event-loss-and-accounting.kql)" \
  --output json
```

Always send `Cache-Control: no-cache` when querying the Log Analytics REST API
directly and treat partial query errors as failures (fail closed).
