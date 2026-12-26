# Your first verified event

**I'm trying to send a harmless test event and prove it arrived in Microsoft Sentinel.**

You do not need real customer data for this walkthrough. Bower sends a synthetic canary
through the exact same privacy, policy, queue and delivery path used for real events, then
queries Sentinel to confirm it landed.

:::tip[Just want to try Bower on your laptop first?]

If you do not have an Azure tenant, Sentinel workspace or management console deployed yet,
start with [Send high-value security logs from your app](send-app-logs.md) (5-minute local
collector + `bower tap`) or [Local development with Aspire](aspire.md). Local runs verify
schema, policy and redaction only; they never claim Sentinel delivery.

:::

## Before you begin

Ask the person managing your Azure environment for:

- A deployed [management console](../deployment/console-image.md) and at least one collector
  ([Choose a deployment](deployment.md)).
- A Microsoft Entra account with the `Bower.Administrator` role for setup changes.
- A Log Analytics workspace connected to Microsoft Sentinel, with the `BowerSecurity_CL` table
  and Data Collection Rule deployed (`deploy/bicep/main.bicep` or the Deploy to Azure button).
- An ingestion identity (Managed Identity or Entra app with `Monitoring Metrics Publisher` on
  the DCR) and a separate read-only verifier identity for querying Sentinel.

If you only have viewing access (`Bower.Viewer`), you can follow progress on the checklist
and ask an administrator to make changes. See [Roles and identity](../security/management-identity-and-rbac.md).

## 1. Open Setup in the console

Sign in to your organisation's console and choose **Setup**. In simple view, select
**Show technical pages** first. The seven-step wizard saves progress on the server, so you can
leave and come back at any time, or check progress under **Help → Setup checklist**.

![Bower setup wizard using synthetic preview data](../images/bower-management-setup.png)

## 2. Connect your identity and destination

Complete **Sign in**, **Connect Entra apps** and **Choose where events go** using the
workspace ID, table and DCR details from your administrator.

Select **Check the rule and table** to validate the destination configuration. Saving IDs
alone does not prove that events can arrive.

## 3. Approve the first collector

Open **Approvals**, verify the machine's identity, and record an approval with a reason.
Only approve a machine you recognise. Return to **Setup** to see the updated progress.

## 4. Choose a test and send it

In **Choose what the test proves**, start with the generic test event and select
**Send a test event**. Bower sends a synthetic `collector_canary` event through the normal
privacy, policy, durable queue and output path.

:::info[Prefer the command line?]

Operators with direct collector access can run the same preflight and canary verification
from the CLI:

```bash
bower doctor --policy-directory /etc/bower/policies
bower evidence run --collector-url http://127.0.0.1:4319
```

See [Prove delivery (evidence bundles)](../operations/evidence-bundles.md) for verifier
flags and bundle signature verification.

:::

## 5. Read the result

| Result | What it means | What to do |
| --- | --- | --- |
| **Verified in Sentinel** | The Sentinel query found the exact test event. | Download the evidence bundle and record the test. |
| **Simulated, not proof** | The test did not query Sentinel. | Ask your administrator to configure the read-only verifier identity, then repeat the test. |
| **Needs attention** | A configuration, delivery or verification step failed. | Follow the suggested fix shown in the wizard, or run `bower doctor`. |
| **In progress** | The test is still running (Sentinel ingestion can take a few minutes). | Keep the page open or return later; the result is saved on the server. |

Do not use a green collector heartbeat as evidence of Sentinel delivery. An evidence bundle
is signed only when your administrator has configured a signing key; otherwise, it is
unsigned. See [evidence bundles](../operations/evidence-bundles.md) for verification details.

## Next: connect a real source

- **I'm trying to send security events from a custom application:** follow
  [Send high-value security logs from your app](send-app-logs.md) and pick your stack from the
  [High-value security log examples](../developer-integration/high-value-examples.md).
- **I'm trying to onboard a host or cloud source through the console:** open
  [Sources](../operations/console-sources.md) to choose a supported source, review its
  protected preview and request approval (a different person approves the request before an
  operator applies the signed configuration).
- **I'm trying to see every setup option in detail:** read
  [Console onboarding](../operations/console-onboarding.md).
