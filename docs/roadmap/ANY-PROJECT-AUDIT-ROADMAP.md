# Audits for any project: rows of the peer network (`AUDIT-SEC-10`, `11`, `12`, `18`, `22`, `ECO-REF-12`)

Requested by Pheonix on 2026-12-26. The whole plan with all rows, upstream licences and exclusions is in nexus-engine,
`docs/roadmap/ANY-PROJECT-AUDIT-PLAN.md`. This page holds the rows of this repository.

| Id | Task | Status | Done when |
|---|---|---|---|
| AUDIT-SEC-10 | One recogniser and planner (`auditplan`) for the gateway and `p2plab` | done 2026-12-26 | the catalogue is the same file as in nexus-engine, pinned by SHA-256 |
| AUDIT-SEC-11 | `POST /v1/audits/plan` | done 2026-12-26 | no step that runs the project's code is ever placed in the network |
| AUDIT-SEC-12 | The offline lab gives a first result for every kind of project, and lists open review questions | done 2026-12-26 | contracts, drivers and infrastructure files give findings |
| AUDIT-SEC-18 | Pinned scanner images that a volunteer's lab container can use | open | every read-only check of the catalogue runs with the network off, from a digest |
| AUDIT-SEC-22 | Web app: a project's audit plan as a checklist, with a button that fills in the lab request | open | a person starts a lab from the plan |
| ECO-REF-12 | Money limits per day and month per key, joined with credits, shared by all gateways | open | one key cannot spend more than its limit over two gateways |

## Interface ideas

- **Plan page.** On the left the kinds found, each with the files that show it. On the right three groups: "Can run in the
  network", "Needs your computer", "A person must judge". A finished lab ticks its rows.
- **Finding page.** The line of code, what the rule looks for, and "proven / not a problem / repair" buttons. A finding stays a
  lead until someone writes down how it was shown and what it was compared with.
- **Place of every check.** A small sign shows if a check runs on your computer, in the gateway or on a volunteer's node, because
  that decides who sees the code.

ARTEX (AGPL-3.0) stays out of this repository by the owner's decision. Decepticon and LiteLLM were read for ideas; no code of
theirs is here.
