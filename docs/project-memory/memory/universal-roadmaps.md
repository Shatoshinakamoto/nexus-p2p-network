---
name: universal-roadmaps
description: Universal roadmaps with totals in P2P-AI, P2P-AI-IDE, P2P-AI-Private (2026-12-05); owner goal map G-01..G-30
---
Thread "Finish open roadmap goals across repos", 2026-12-05. Owner asked for direct commits to main (their own words).

- Each of P2P-AI, P2P-AI-IDE, P2P-AI-Private has `docs/roadmap/UNIVERSAL-ROADMAP.md` (a `## Sources` table) +
  generated `UNIVERSAL-ROADMAP-TOTALS.txt` / `-CHECKLIST.txt` from one shared script
  `scripts/universal_roadmap_inventory.py` (same file in all three; `--check` for staleness; NOT in unit tests on
  purpose, other threads edit MASTER-TODO constantly). Add a doc = add a row to Sources, then regenerate.
- Cross-repo map of the 30 goals of the owner's 2026-12-05 mega-request: P2P-AI
  `docs/roadmap/OWNER-GOALS-2026-12-05.md` (G-01..G-30, owner repo/doc/ids/status). IDE has its own filtered copy.
- P2P-AI-Private now has `docs/ROADMAP.md` PRV-01..PRV-28.
- Security audit 2026-12-05 pages: P2P-AI docs/security/audit-2026-12-05.md, nexus docs/security/audit-2026-12-05.md,
  IDE docs/security-audit-2026-12-05.md, Private docs/security-audit-2026-12-05.md (AUD-* ids, open checklists).
- Owner decided 2026-12-05: `P2P-AI-Private-main.zip` deleted from public P2P-AI main (ab8b4063), NO history rewrite.
- RS-5 history scan: P2P-AI docs/security/history-scan-2026-12-05.md; HS-02 (throwaway fed hub key, 2026-11-10 test log) awaits owner confirmation.
- IDE clone at /home/user/P2P-AI-IDE stays dirty from CRLF; work in a fresh clone (fixed upstream by 76391f0 .gitattributes).
- Thread ownership 2026-12-05: restructure thread owns P2P-AI gateway routing NR-*; licence thread owns D29-D31; a
  NEXUS Develop tab/CLI thread owns G-18..G-22. I8a needs the gateway to report which engine served (restructure thread).


## Cross-project agent workflows and world models (2026-12-23)

Shared architecture: [NEXUS cross-project workflow and world-model research](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/research/cross-project-agent-workflows-and-world-models.md). Initial contract: [workflow-v1.schema.json](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/registry/schemas/workflow-v1.schema.json). This is a design contract and initial schema, not a completed runtime. Follow the repository-specific integration plan; preserve existing project authorization and security boundaries.


## Workflow-v1 runtime status (2026-12-23)

NEXUS now has typed Rust validation, a durable job/task/event ledger, and operator-only persisted ingress/status/event replay. The P2P Go contract validator and shared fixture tests are in progress; no worker dispatch, leases, scheduler or artifact transfer is complete. The current management token is global operator authority, not tenant authentication. Follow [WFR-1..WFR-9](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/WORKFLOW-V1-RUNTIME-PLAN.md) and keep the API unavailable to untrusted clients until principal-to-tenant binding exists.


NEXUS workflow persistence update (2026-12-23): nexus-engine added a SQLite IMMEDIATE transaction primitive that couples run-state CAS with its audit event, including stale-CAS and event-insert rollback tests. This remains NEXUS-owned persistence; the Go gateway/node still must implement authenticated task leases, dispatch, local capability/budget enforcement, and artifact transfer. Do not mark the integration complete or expose workflow dispatch based on validator parity alone.

NEXUS workflow ingress update (2026-12-23): duplicate workflow job-ID races now resolve as HTTP 409 from the authoritative SQLite uniqueness constraint; the API no longer misreports that collision as a generic persistence failure. This is operator-only NEXUS ingress, not worker dispatch or tenant authentication. P2P still needs authenticated leases, scheduler dispatch and worker-local policy enforcement.
