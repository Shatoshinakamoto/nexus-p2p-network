# P2P-AI universal roadmap

**What this is.** One entry point to every roadmap, to-do list and status table in this repository, with
generated totals, in the same spirit as nexus-engine's master roadmap (`docs/roadmap/MASTER-UNIFIED-ROADMAP.md` and
`MASTER-ROADMAP-TOTALS.txt` there). Added 2026-12-05 at the maintainer's request ("similar to how nexus-engine is
utilizing universal roadmap and totals so should the other projects").

- **Totals:** [UNIVERSAL-ROADMAP-TOTALS.txt](UNIVERSAL-ROADMAP-TOTALS.txt) (generated)
- **Every counted entry, with its source line:** [UNIVERSAL-ROADMAP-CHECKLIST.txt](UNIVERSAL-ROADMAP-CHECKLIST.txt) (generated)
- **Where each 2026-12-05 owner goal lives:** [OWNER-GOALS-2026-12-05.md](OWNER-GOALS-2026-12-05.md)
- **Generator:** `scripts/universal_roadmap_inventory.py` ([command page](../commands/universal-roadmap-inventory.md)).
  Run it after ticking anything below; `--check` fails when the totals are stale.

## How to read the totals

The census counts **source entries**: checkbox items (`[x]` done, `[~]` partial, `[ ]` open, `[-]` deferred) and rows
of tables that have a `Status` column. It does not deduplicate: one goal can appear in MASTER-TODO, NEXT_TODO and a
brainstorm page. "Done" means the document claims it; the evidence rule of [MASTER-TODO](../MASTER-TODO.md) (code,
test, archived run on a named machine) is what makes that claim trustworthy. The generated `DOCUMENTATION.md` bundle
is left out on purpose, because it repeats every page.

## Working rules (2026-12-05)

- Unstable new code goes in **opt-in files** (a feature flag, a separate module or a build tag) so one line removes it
  and a stable public release stays possible (maintainer, 2026-12-05).
- The maintainer asked for direct commits to `main` for this work instead of pull requests (2026-12-05).
- Tick an item in the same commit that ships it, then regenerate the totals.

## Sources

| Document | Category | What it plans |
|---|---|---|
| [MASTER-TODO.md](../MASTER-TODO.md) | Master to-do | Every open goal from every document, grouped in sections 1-16b |
| [DECENTRALIZED-SERVICES-PLAN.md](DECENTRALIZED-SERVICES-PLAN.md) | Decentralized services (A-10) | Peer-run versions of popular services: hosting, storage, web research, documents, canvas, media, app back ends, provider limits and money (`DSV-nn`) |
| [NEXT_TODO.md](../../NEXT_TODO.md) | Test ladder and release gates | Gates G0-G9, the evidence format |
| [REQUIREMENTS_TRACEABILITY.md](../REQUIREMENTS_TRACEABILITY.md) | Requirements | R-ids with status and evidence |
| [production-readiness.md](../production-readiness.md) | Release | Release checklist |
| [release-variants.md](../release-variants.md) | Release | Release packages and their status |
| [OWNER-GOALS-2026-12-05.md](OWNER-GOALS-2026-12-05.md) | Owner goals 2026-12-05 | One row per goal of the 2026-12-05 request |
| [POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md](POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md) | Next-gen roadmap (`P2P-NEXT-*`) | RustyFiles MCP, Loop Engineering, Dual-Ledger Crypto & Polyglot Zero-Trust Fallbacks |
| [PARTIAL-ROW-CLOSURE-2026-12-12-A.md](PARTIAL-ROW-CLOSURE-2026-12-12-A.md) | Partial-row closure | Residual items (PRC-A-nn) split out when partial rows were closed 2026-12-12 |
| [PARTIAL-ROW-CLOSURE-2026-12-12-B.md](PARTIAL-ROW-CLOSURE-2026-12-12-B.md) | Partial-row closure | Residual items (PRC-B-nn) split out when partial rows were closed 2026-12-12 |
| [PARTIAL-ROW-CLOSURE-2026-12-12-C.md](PARTIAL-ROW-CLOSURE-2026-12-12-C.md) | Partial-row closure | Residual items (PRC-C-nn) split out when partial rows were closed 2026-12-12 |
| [PARTIAL-ROW-CLOSURE-2026-12-12-D.md](PARTIAL-ROW-CLOSURE-2026-12-12-D.md) | Partial-row closure | Residual items (PRC-D-nn) split out when partial rows were closed 2026-12-12 |
| [PARTIAL-ROW-CLOSURE-2026-12-12-E.md](PARTIAL-ROW-CLOSURE-2026-12-12-E.md) | Partial-row closure | Residual items (PRC-E-nn) from the second closure pass 2026-12-12 |
| [PARTIAL-ROW-CLOSURE-2026-12-12-F.md](PARTIAL-ROW-CLOSURE-2026-12-12-F.md) | Partial-row closure | Residual items (PRC-F-nn) from the second closure pass 2026-12-12 |
| [PARTIAL-ROW-CLOSURE-2026-12-12-G.md](PARTIAL-ROW-CLOSURE-2026-12-12-G.md) | Partial-row closure | Residual items (PRC-G-nn) from the second closure pass 2026-12-12 |
| [PARTIAL-ROW-CLOSURE-2026-12-12-H.md](PARTIAL-ROW-CLOSURE-2026-12-12-H.md) | Partial-row closure | Residual items (PRC-H-nn) from the third closure pass 2026-12-12 |
| [EMBODIED-NETWORK-PLAN.md](EMBODIED-NETWORK-PLAN.md) | Embodied network | EMB-40..47 and ENW-1..16: commons, remote hands, receipt log, decentralised embodied agents |
| [PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md](PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md) | Peer sandboxes | PSB-1..19 workspaces on providers' machines, TRC-1..9 where tools run (added 2026-12-26) |
| [brainstorm/Brainstormed.md](../brainstorm/Brainstormed.md) | Brainstorm and experiments | D1-D31 ideas and the experiment queue |
| [brainstorm/01-runtime-math-and-throughput.md](../brainstorm/01-runtime-math-and-throughput.md) | Brainstorm and experiments | Runtime maths and throughput |
| [brainstorm/04-nexus-integration-and-engine-routing.md](../brainstorm/04-nexus-integration-and-engine-routing.md) | Brainstorm and experiments | NEXUS lanes and engine routing |
| [brainstorm/07-tool-only-nodes-and-sync.md](../brainstorm/07-tool-only-nodes-and-sync.md) | Brainstorm and experiments | Tool-only nodes and synchronisation |
| [brainstorm/13-barebone-sandboxed-node.md](../brainstorm/13-barebone-sandboxed-node.md) | Brainstorm and experiments | Barebone sandboxed node for low-end machines |
| [restructure/NEXUS-NODES-RESTRUCTURE.md](../restructure/NEXUS-NODES-RESTRUCTURE.md) | Restructure | NEXUS nodes restructure |
| [protocol-and-api.md](../protocol-and-api.md) | Design status | Protocol and API status tables |
| [universal-architecture.md](../universal-architecture.md) | Design status | Universal architecture status |
| [architecture.md](../architecture.md) | Design status | Architecture status table |
| [security-model.md](../security-model.md) | Security | Security model status |
| [SECURITY.md](../SECURITY.md) | Contributor template | Per-change security checklist for contributors (a template, not project tasks) |
| [security/audit-2026-12-05.md](../security/audit-2026-12-05.md) | Security | 2026-12-05 audit open findings |
| [security/history-scan-2026-12-05.md](../security/history-scan-2026-12-05.md) | Security | RS-5 full-history secret scan findings |
| [../P2P-AI-Distributed/CPP/docs/TODO.md](../../P2P-AI-Distributed/CPP/docs/TODO.md) | Distributed (sharded) runtime | C++ sharded runtime to-do |
| [../P2P-AI-Distributed/CPP/docs/THREAT-MODEL.md](../../P2P-AI-Distributed/CPP/docs/THREAT-MODEL.md) | Security | Sharded runtime threat checklist |
| [testing/two-host-tls-test-plan.md](../testing/two-host-tls-test-plan.md) | Test plans | Two-host TLS plan |
| [features/master-gateway-design.md](../features/master-gateway-design.md) | Feature designs | Master gateway design status |
| [features/universal-accounts-design.md](../features/universal-accounts-design.md) | Feature designs | Universal accounts phases |
| [features/tool-capability-plan.md](../features/tool-capability-plan.md) | Feature designs | Tool capability plan |
| [features/files-workspaces-agents-mcp-design.md](../features/files-workspaces-agents-mcp-design.md) | Feature designs | Files, workspaces, agents, MCP |
| [features/node-net-compose-desktop-design.md](../features/node-net-compose-desktop-design.md) | Feature designs | Node networking, Compose and desktop |
| [features/egress-proxy.md](../features/egress-proxy.md) | Feature designs | Egress proxy |
| [features/git-commit-tool.md](../features/git-commit-tool.md) | Feature designs | Git commit tool |
| [files/mcp-toolkits.md](../files/mcp-toolkits.md) | Feature designs | MCP toolkits |
| [features/network-selection-and-9router-plan.md](../features/network-selection-and-9router-plan.md) | Feature designs | Network, model and provider selection (NSR rows) |
| [POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md](POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md) | Feature designs | RustyFiles, loop envelope, payments, transport fallbacks |

Not counted since 2026-12-26: [history/p2p-ai-model-network/TODO.md](../history/p2p-ai-model-network/TODO.md), the to-do list of a
folder that was removed on 2026-11-12. Its 7 open rows were for code that no longer exists.

Pages that plan in prose only (for example [platform-roadmap.md](../platform-roadmap.md),
[latency-roadmap.md](../latency-roadmap.md), [gui-roadmap.md](../gui-roadmap.md) and
[language-roadmap.md](../language-roadmap.md)) have their open items copied into MASTER-TODO, which is counted.

## Feature pages without rows to count

Two of the five plans that were listed here are counted since 2026-12-26 (network selection and RustyFiles/loop/payments). The
three pages below describe a feature and have no status rows. Their open work is in the counted plans.

| Document | Scope | Current implementation signal |
|---|---|---|
| [pay-quotes.md](../features/pay-quotes.md) | Signed price quotes for paid jobs | Quote/pricing surface only; does not itself settle payment. |
| [paid-jobs.md](../features/paid-jobs.md) | x402 payment verification, settlement and receipts | Partial/opt-in; verify every chain/facilitator path and replay/refund behavior before production claims. |
| [nexus-agent-workflow-integration.md](../features/nexus-agent-workflow-integration.md) | NEXUS workflow contract at the P2P gateway/node boundary | Partial: shared strict Go validator now lives in `P2P-AI-Nodes/Go/workflowcontract` and the gateway delegates to it; common positive/negative fixtures are consumed by Rust and Go. Dispatch, signed leases and worker-local policy enforcement remain open. |
| [desktop-easy-use.md](../features/desktop-easy-use.md) | UIX-30: the desktop app offers choices instead of text boxes, a short page list and search. Row and plan: `docs/roadmap/EASY-USE-INTERFACE-PLAN.md` in nexus-engine | Built and tested 2026-12-26 in the browser and by unit tests; the file windows still need a look on a real desktop. The gateway admin and web pages are the next part of the row. |
| [ANY-PROJECT-AUDIT-ROADMAP.md](ANY-PROJECT-AUDIT-ROADMAP.md) | Audit plans for any kind of project, from web apps to kernel patches (`AUDIT-SEC-10` to `22`) | Planner, route and lab are built and tested; scanner images and the web page are open. |

## Related repositories

- nexus-engine: `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` (engine, formats, runtime, desktop).
- P2P-AI-IDE: `docs/roadmap/UNIVERSAL-ROADMAP.md` (the agentic IDE).
- The private master repository (private): `docs/roadmap/UNIVERSAL-ROADMAP.md` (master gateway, private frontend, routing studio).
