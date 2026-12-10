# Bower on Azure — Microsoft Entra ID Authentication

Bower uses **Microsoft Entra ID** as its sole interactive identity provider in production. `Bower.Management.Api` validates Entra RS256 JWTs server-side and never maintains local operator passwords. `Bower.Management.Web` runs an unprivileged SPA configured at startup via `/config.js` using the OAuth 2.0 authorisation code flow with PKCE.

![Bower on Microsoft Azure identity and access architecture](diagrams/export/03-identity-access.png)

---

## 1. App Registrations Overview

Bower separates the browser SPA registration from the Management API registration (manifests are shipped under `deploy/entra/`):

| Registration | Manifest | Purpose | Client Secret Required? |
| --- | --- | --- | --- |
| **Bower Management API** | `deploy/entra/api-app-manifest.json` | Defines the `api://<api-app-id>` Application ID URI, the `access_as_user` delegated scope, and the 5 Bower App Roles | **No** (validates inbound JWTs via Entra JWKS) |
| **Bower Management Console (SPA)** | `deploy/entra/spa-app-manifest.json` | Public SPA client (`redirectUris` = `https://<customDomain>`) requesting `api://<api-app-id>/access_as_user` with PKCE | **No** (public PKCE client) |
| **Optional Serverless Producer / Ingest API** | `deploy/entra/ingest-api-app-manifest.json` | Used when running `deploy/azure-function/main.bicep` with `Bower.Producer` Managed Identity authentication | **No** (producers authenticate via Azure Managed Identity) |

---

## 2. Application Roles & Least-Privilege Mapping

Assign Microsoft Entra security groups (never individual accounts in production) to the five App Roles defined on the **Bower Management API** Enterprise Application:

| Entra App Role | Bower Policy | Permitted Actions | Recommended Entra Group |
| --- | --- | --- | --- |
| `Bower.Viewer` | `View` | Read fleet health, collectors, sources, privacy profiles, jobs, and audit history | `sg-bower-viewers` (SOC L1 / Auditors) |
| `Bower.Operator` | `View`, `Operate` | Draft producer scopes, configure source setups, trigger audited DLQ replay | `sg-bower-operators` (Security Engineers) |
| `Bower.Approver` | `View`, `Operate`, `Approve` | Approve or reject pending collectors, producer scopes, endpoint configs, and privacy profiles | `sg-bower-approvers` (Security Leads / Change Approvers) |
| `Bower.Administrator` | `View`, `Operate`, `Approve`, `Administer` | Issue `reload` and `rotate-credential` commands, manage offline trust keys, administer fleet settings | `sg-bower-admins` (PIM JIT eligible only) |
| `Bower.Collector` | `Collector` | Service principal role for Entra-authenticated collector heartbeats (alternative to key-bound enrolment) | Managed Identities / collector SPs |

> **Separation of duties:** Keep `sg-bower-operators` and `sg-bower-approvers` distinct so the person drafting a producer scope or source setup cannot approve their own change. Every approval and rejection is written to the durable audit log.

---

## 3. Redirect URIs, Runtime `/config.js` & Environment Mapping

Because `bower-web` renders `/config.js` at container startup (`deploy/docker/web/bower-web-entrypoint.sh`), the same immutable `@sha256` image deploys across `dev`, `staging`, and `prod` without rebuilding:

| Bicep Parameter (`deploy/azure/main.bicep`) | Container Env Var (`bower-web` / `bower-management-api`) | Example Value |
| --- | --- | --- |
| `entraTenantId` | `BOWER_ENTRA_TENANT_ID` / `Bower__Entra__TenantId` | `11111111-2222-3333-4444-555555555555` |
| `entraApiAudience` | `Bower__Entra__Audience` | `api://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee` |
| `entraSpaClientId` | `BOWER_ENTRA_CLIENT_ID` / `Bower__Console__ClientId` | `99999999-8888-7777-6666-555555555555` |
| `entraApiScope` | `BOWER_ENTRA_API_SCOPE` / `Bower__Console__ApiScope` | `api://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/access_as_user` |
| `customDomain` | `BOWER_ENTRA_REDIRECT_URI` / `Bower__Console__RedirectUri` | `https://bower.agency.gov.au` |

On the Entra SPA App Registration:
1. Under **Authentication -> Single-page application**, register the exact HTTPS redirect URI `https://<customDomain>` (no wildcard paths, no `http://` in production).
2. Under **Enterprise Applications -> Properties**, set **Assignment required?** to **Yes** so unallocated tenant users cannot acquire tokens even if they know the console URL.
3. Under **Token configuration**, verify `roles` claims are emitted in access tokens for the API registration.

---

## 4. Conditional Access & Phishing-Resistant MFA

Create a dedicated Entra Conditional Access policy targeting the **Bower Management API** and **Bower Management Console** Enterprise Applications:

- **Users:** All assigned Bower groups (exclude break-glass emergency accounts governed separately).
- **Grant controls:** Require **Authentication Strength: Phishing-resistant MFA** (FIDO2 security keys or Windows Hello for Business) AND **Require device to be marked as compliant** (Intune / Defender for Endpoint).
- **Conditions -> Locations:** Restrict to named corporate office / VPN / SASE egress IPs matching `allowedIngressCidrs`.
- **Session controls:** Sign-in frequency **4 hours** for `Bower.Approver` and `Bower.Administrator`; disable persistent browser sessions.

---

## 5. Key-Bound Collector Enrolment vs Entra Collector Auth

Edge collectors (including on-premises RHEL Podman and VMware Tanzu collectors behind a DMZ relay) normally use **key-bound enrolment** (`BOWER_MANAGEMENT_AUTH=enrolment`):

1. An administrator generates a short-lived one-time enrolment token in the console.
2. The collector calls `POST /api/collectors/enrol` (directly or through a relay management tunnel), generating an ECDSA P-256 keypair whose private key never leaves the collector host.
3. The collector enters `Pending` state until a `Bower.Approver` approves it in the console.
4. Every subsequent heartbeat, privacy-profile pull, and credential rotation authenticates with a signed key-bound assertion (`EnrolledCollector`).

See [Collector enrolment architecture](../architecture/collector-enrolment.md) and [Management identity and RBAC](../security/management-identity-and-rbac.md) for wire protocol details.
