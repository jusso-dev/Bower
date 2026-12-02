# Non-technical usability testing script (#107)

Facilitator guide for moderated 45-minute usability sessions with 5 to 8 non-technical
participants (for example IT generalists, compliance leads or small-business owners)
validating the Bower management console (`ui/Bower.Management.Web`) and the
non-technical getting-started guide (`docs/getting-started/index.md`).

## Environment setup (before each session)

- Run the synthetic preview stack only (`deploy/docker/compose.management.preview.yaml`
  with `npm run seed:preview`). **Never use real customer data, real tenant IDs or
  production workspaces.**
- Reset the preview database between participants so every session starts from the same
  clean state (one amber alert active, one signed pack available in the gallery, onboarding
  checklist reset).
- Open two browser tabs: the Bower Management Console preview URL and the Getting Started
  documentation page.
- Confirm the participant has signed the [consent form](usability-consent-form.md) before
  starting any screen or audio recording.

## Opening brief (5 minutes)

> "Thank you for helping us test Bower today. We are testing the product and documentation,
> not you — there are no wrong answers. Everything you see uses fake example data. Please
> think aloud as you work: tell me what you expect to happen before you click, and tell me
> whenever a term or button feels unclear."

## Tasks (30 minutes)

Record **start time**, **end time**, **outcome** (`pass`, `pass-with-hint`, `fail`) and
verbatim quotes in the [findings template](usability-findings-template.md). Do not guide
unless the participant is blocked for more than 2 minutes.

### Task 1: Complete first-run onboarding and send a canary proof (~8 min)

- **Prompt:** "Imagine you have just installed Bower for your organisation. Using the
  Getting Started guide and the console, finish the initial setup and confirm that a test
  event makes it all the way through."
- **Success criteria:** Participant completes the onboarding wizard steps, understands what
  the canary proof proves (and what it does not), and reaches the plain-English Home view.

### Task 2: Find out what was redacted (~6 min)

- **Prompt:** "Your privacy officer asks whether customer Tax File Numbers or email
  addresses ever leave your server. Use the console to check what Bower is protecting and
  show them proof without revealing any real personal data."
- **Success criteria:** Participant opens Privacy profiles / redacted preview, confirms
  Australian identifiers and emails are redacted before leaving the host, and notes that no
  raw sensitive values are displayed.

### Task 3: Diagnose and fix an amber alert (~8 min)

- **Prompt:** "One of the items on the Home page is showing an amber warning. Find out what
  is wrong in plain English and follow the suggested steps to fix it."
- **Success criteria:** Participant identifies the alert cause without reading CLI docs,
  locates the linked runbook or suggested fix, and describes the corrective action.

### Task 4: Install a signed pack (~8 min)

- **Prompt:** "Your team wants to start collecting Linux SSH login alerts. Find the right
  pack in the console and start the installation process."
- **Success criteria:** Participant navigates to the Pack gallery, recognises that packs
  are signed and require approval (four-eyes rule), and submits an install request.

## Debrief questions (10 minutes)

1. Which screen or instruction felt most confusing?
2. Were there any security or cloud terms (for example *DCR*, *pack*, *canary*, *HMAC*)
   that needed clearer explanation?
3. Would you feel confident handing the read-only Simple View to a business owner or
   auditor? Why or why not?
4. Did the Getting Started guide match what you saw in the console?

## Post-session checklist

- Stop recording and verify no personal data was typed into any form.
- Store recordings and notes per the retention schedule in the consent form.
- Log all findings in `docs/research/usability-<YYYY-MM-DD>.md` using the
  [findings template](usability-findings-template.md) and triage severe issues into GitHub
  issues.
