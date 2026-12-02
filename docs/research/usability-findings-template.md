# Usability findings report template (#107)

Copy this template to `docs/research/usability-<YYYY-MM-DD>.md` after completing a round
of 5 to 8 participant sessions. Never include participant names, email addresses or real
customer data.

## Round summary

- **Date range:** `YYYY-MM-DD` to `YYYY-MM-DD`
- **Round:** `1 (baseline)` / `2 (post-fix)`
- **Build / commit:** `<version / git sha>`
- **Environment:** `compose.management.preview.yaml` (synthetic data only)
- **Participants:** `<count>` non-technical participants (`P1`–`P<n>`)

## Task completion matrix

Record outcome (`pass`, `hint`, `fail`) and elapsed time (`mm:ss`).

| Participant | Task 1: Onboarding & canary | Task 2: Redaction proof | Task 3: Fix amber alert | Task 4: Install pack | Getting-started doc match |
|---|---|---|---|---|---|
| P1 | | | | | |
| P2 | | | | | |
| P3 | | | | | |
| P4 | | | | | |
| P5 | | | | | |
| **Success rate** | `0/5 (0%)` | `0/5 (0%)` | `0/5 (0%)` | `0/5 (0%)` | `0/5 (0%)` |
| **Median time** | `00:00` | `00:00` | `00:00` | `00:00` | — |

## Findings and issue triage

Severity scale:
- **S1 (Blocker):** Participant could not complete the task without facilitator intervention.
- **S2 (Major):** Completed with significant hesitation, wrong turn or misunderstanding.
- **S3 (Minor):** Cosmetic, wording or discoverability friction; completed cleanly.

| ID | Severity | Area (Console / Docs) | Observation (anonymised) | Recommended change | Linked GitHub issue |
|---|---|---|---|---|---|
| F1 | | | | | |
| F2 | | | | | |

## Glossary and terminology feedback

List terms participants asked about or misinterpreted and whether the in-app glossary
(`ui/Bower.Management.Web/src/components/glossary.json`) resolved their question.

## Recording retention sign-off

- [ ] Confirmed zero real personal data entered during sessions.
- [ ] Raw recordings scheduled for deletion on `YYYY-MM-DD` (<= 30 days after report).
