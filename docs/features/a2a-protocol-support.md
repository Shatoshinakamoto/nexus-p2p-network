# A2A protocol support: evaluation, threat model and decisions (A2A-0)

Design record for Agent2Agent (A2A) support across the NEXUS repositories. Built pieces have their own pages:
[a2a-server.md](a2a-server.md) (A2A-1, this repository's Go gateway). Evaluation document shared with the owner:
"A2A protocol support: evaluation and decisions" (Claude Doc, 2026-12-21).

Security references used below: CWE-918 (SSRF), CWE-345 and CWE-347 (authenticity), CWE-306 and CWE-639 (access),
CWE-74 (injection through card text), CWE-400 (resource use); NIST AC-3, AC-4, IA-2, SC-8, SC-13, CM-7; OWASP API
Security Top 10 API1, API7, API8; CISA Secure by Design (off by default).

## 1. Overview

The owner asked (2026-12-21) whether NEXUS should support A2A, as a configurable option next to its "traditional
format styles", what could cause trouble later, and where it fits across the repositories. The owner then chose
**"Full core opt in"**: first-class A2A support across the core, off by default, with NEXUS's own protocols staying
the default.

Facts checked against primary sources on 2026-12-21:

- Current version 1.0.0 (March 2026). Linux Foundation project, hosted by the Agentic AI Foundation (AAIF, the same
  foundation as MCP) since 2026-08-17. Apache-2.0.
- Normative source: `a2a.proto` (package `lf.a2a.v1`); bindings JSON-RPC 2.0, gRPC and HTTP+JSON.
- Agent Card at `/.well-known/agent-card.json` (older 0.x articles show `agent.json`). Optional card signatures: JWS
  over the RFC 8785 canonical card.
- Clients send `A2A-Version`; an empty value means 0.3. Version 1.0 renamed every method and enum of 0.3.

## 2. How it works (where A2A sits)

```mermaid
flowchart LR
    ext[Other vendors' agents] -- A2A 1.0 --> gw[P2P gateway A2A server, A2A-1]
    gw --> runs[Agent runs on the gateway's nodes]
    cli[NEXUS CLI / Develop, A2A-2] -- A2A 1.0, pinned card key --> remote[Allow-listed remote agents]
    ide[IDE / ADE board, A2A-3] -- dispatch --> remote
    fed[Federation card directory, A2A-4] -.-> cli
```

- **MCP** stays the way a model reaches tools; **A2A** is the way an agent reaches another agent. NEXUS's native
  protocols (node control protocol, `/v1/agents/runs`, router9 surfaces, native model formats) stay the default.
- Server side: the gateway exposes agent runs as A2A tasks (A2A-1, built).
- Client side: NEXUS calls remote A2A agents only from an allow-list, each with a pinned card key and a required
  card signature (A2A-2). Remote answers are untrusted text and go through the airlock and held-tool-call paths.
- Not a fit: node control plane, NXDB, router9, coordinator threads, ARTEX.

## 3. How it is secure (threat model and owner decisions)

| Id | Decision (owner answer 2026-12-21: "Full core opt in"; D2-D8 recommended defaults applied) |
|---|---|
| D1 | Full, first-class support, opt-in, off by default and off in Offline Mode. |
| D2 | All fitting surfaces; gateway server first, then the NEXUS client, then IDE dispatch, then the rest. |
| D3 | JSON-RPC and HTTP+JSON written by hand; no gRPC binding (no new gRPC dependency). |
| D4 | Version 1.0 only; 0.3 clients are refused rather than half served. |
| D5 | Client: allow-list of agents, pinned card key, signature required. |
| D6 | Server: signed-in accounts only; not offered on a gateway whose nodes may be strangers' (`GATEWAY_NODE_TRUST=public`). |
| D7 | No coordinator threads over A2A. |
| D8 | No payments over A2A until the native paid-jobs work (NSR-33) is reviewed for it. |

Risks the evaluation listed, and how they are handled:

| Risk | Handling |
|---|---|
| Spec churn (0.3 to 1.0 broke every name) | Pin 1.0, refuse others, keep A2A in separate files so a 2.0 is a new adapter. |
| SSRF through push notifications or file URLs | File URLs not accepted; push (opt-in `GATEWAY_A2A_PUSH`) only to operator-listed hosts with a connect-time public-address check, no proxy, no redirects; client fetches only allow-listed card URLs (CWE-918). |
| Spoofed or poisoned Agent Cards | Signed cards, pinned keys, card URL from config, card text cleaned (CWE-345, CWE-74). |
| A2A as a bypass of approvals or project roles | The server only translates to agent runs, so every native check runs (NIST AC-3). |
| Prompt injection from remote agents | Remote output is untrusted text, routed through the airlock and held tool calls. |
| Data leaving for strangers' nodes | D6 refusal on public node pools (NIST AC-4). |
| Licence | Apache-2.0 spec; no SDK vendored; ARTEX (AGPL) is never exposed over A2A. |

## 4. How to use it

Server and federation directory: see [a2a-server.md](a2a-server.md) section 4. Client: nexus-engine
`docs/commands/nexus-a2a.md`. IDE dispatch: nexus-p2p-ide `docs/features/a2a-dispatch.md`. Status in section 6.

## 5. Dependencies

None added. The gateway uses the Go standard library only. The official `a2a-go` v2 SDK was evaluated and not used
because it pulls in gRPC; the Rust crates available on 2026-12-21 were young single-author 0.x releases.

## 6. Limitations and known risks (plan status)

| Item | Repository | Status |
|---|---|---|
| A2A-0 design record and threat model | nexus-p2p-network (this page), nexus-engine | this page done |
| A2A-1 gateway A2A server (`GATEWAY_A2A`) | nexus-p2p-network | built 2026-12-21 |
| A2A-2 NEXUS client (`NEXUS_A2A_CLIENT`), `nexus a2a`, Develop › Agents entries | nexus-engine | built 2026-12-21 (terminal client, nexus-engine `0df36cbc`; desktop Develop › Agents & swarm › Outside agents built 2026-12-22, nexus-engine `67888017`; IDE adopt-from-directory built 2026-12-22, nexus-p2p-ide `6f116db`) |
| A2A-3 IDE/ADE dispatch to A2A agents | nexus-p2p-ide | built 2026-12-21 (Agent workspace "Outside agents (A2A)", nexus-p2p-ide `d91c686`) |
| A2A-4 federation card directory, TandemForge, push notifications behind the SSRF guard, optional 0.3 read | several | A2A-4a directory built 2026-12-21 (gateway `GATEWAY_A2A_DIRECTORY`, client `nexus a2a directory`/`adopt`); A2A-4b push notifications built 2026-12-21 (`GATEWAY_A2A_PUSH`, [a2a-server.md](a2a-server.md#push-notifications-a2a-4b)); A2A-4c TandemForge built 2026-12-22 (Auto Pilot "Ask an outside agent (A2A)", TandemForge `a8f51b7`, `docs/a2a-outside-agents.md`); optional 0.3 read not planned unless asked (D4) |

Side finding: MCP's 2026-07-28 revision is stateless (no `initialize`); the gateway's MCP endpoint still speaks
2025-06-18 / 2025-03-26.

## 7. Troubleshooting

See [a2a-server.md](a2a-server.md) section 7.

## 8. Test evidence

See [a2a-server.md](a2a-server.md) section 8.
