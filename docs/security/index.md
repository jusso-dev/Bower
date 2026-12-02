# Security is part of the path

Bower's protection model is built into collection, selection, persistence and delivery.
These are product invariants, not optional dashboard settings.

- **Default deny.** Unknown event types do not pass policy evaluation.
- **Protect before storing.** Redaction happens before persistence, and failure is handled as a security failure.
- **Trust signed content.** Packs must be signed by a trusted key.
- **Keep acknowledgement state.** Events are not removed before acknowledgement.
- **Prove arrival.** Only a destination query finding the exact event counts as delivery proof.

## Pick what you're trying to review

| I'm trying to… | Open this page |
| --- | --- |
| Review data flows, trust boundaries and threat assumptions | [Threat model](threat-model.md) |
| Understand console roles, Entra app roles and four-eyes approvals | [Roles and identity](management-identity-and-rbac.md) |
| Lock down which app can send which events with per-app tokens | [Producer scopes](producer-scopes.md) |
| See which event types Bower accepts by default and in the ASVS pack | [Event catalogue](default-event-catalogue.md) · [ASVS logging pack](asvs-logging-pack.md) |
| Map Bower controls to ACSC Essential Eight, ISM or OWASP ASVS 5.0 | [ACSC and Microsoft best practices](logging-best-practices.md) · [ISM alignment](ism-alignment.md) · [Verified IDs](verified-standards.md) |
| Review built-in Australian PII and secret redaction | [Privacy & Secret Protection Engine](../privacy/privacy-secret-engine.md) · [Managed profiles](../privacy/managed-privacy-profiles.md) |
| Check what signed packs ship and what Microsoft cloud permissions are needed | [Pack catalogue](pack-runtime-catalogue.md) · [Microsoft cloud sources](microsoft-cloud-sources.md) |

## Compliance note

The [ACSC and Microsoft logging best practices](logging-best-practices.md) guide maps
Essential Eight, ISM and Microsoft Sentinel ingestion practices to concrete Bower
configurations and packs. The [ISM alignment](ism-alignment.md) document maps individual
controls and evidence. Neither is certification or a statement that a particular deployment
is compliant. Cited ASVS and ISM IDs come only from the [verified lists](verified-standards.md).
