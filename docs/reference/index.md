# Technical reference

Use the [Guides](../guides/index.md) for a task-oriented walkthrough. Use this reference
section when you need an exact contract, CLI option, schema or design record.

## Pick what you're trying to look up

| I'm trying to… | Open this reference |
| --- | --- |
| Look up a `bower` CLI command or flag | [bower CLI reference](cli.md) *(generated from CLI help)* |
| Check environment variables or JSON configuration schemas | [Configuration and schemas](configuration.md) |
| Check collector or management HTTP endpoints | [HTTP API reference](api.md) |
| Check column names and types in `BowerSecurity_CL` | [BowerSecurity_CL columns](sentinel-table.md) |
| Look up accepted event types and required fields | [Event catalogue](../security/default-event-catalogue.md) |
| Understand how collectors, queues, heartbeats and transforms are designed | [Architecture](../architecture/overview.md) · [Collector enrolment](../architecture/collector-enrolment.md) · [Heartbeats](../architecture/heartbeat-v2.md) · [Transform design](../architecture/transform-language.md) |
| Check Azure Logs Ingestion, Entra gates or cloud permissions | [Azure ingestion API](../deployment/logs-ingestion-api.md) · [Entra ingestion plan](../deployment/entra-ingestion-plan.md) · [Cloud permissions](../deployment/cloud-permission-context.md) |
| Manage Bower from PowerShell 7.4+ | [PowerShell reference](../operations/powershell.md) |
| Review dependencies, CI or how this docs site is built | [Dependencies](../architecture/dependencies.md) · [CI](../architecture/ci.md) · [Site architecture](../architecture/documentation-site.md) · [Accessibility](accessibility.md) |

## Source code entry points

- [Configuration schemas](https://github.com/jusso-dev/Bower/tree/main/schemas): versioned JSON schemas in the repository.
- [CLI implementation](https://github.com/jusso-dev/Bower/tree/main/src/Bower.Cli): command definitions.
- [Management API](https://github.com/jusso-dev/Bower/tree/main/src/Bower.Management.Api): endpoint definitions, role enforcement and management contracts.
- [Collector API](https://github.com/jusso-dev/Bower/tree/main/src/Bower.Collector): intake and collector host implementation.
