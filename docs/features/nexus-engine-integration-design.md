# Nexus Engine models in P2P-AI (design)

Status: **accepted 2026-11-23, nothing built yet**. The maintainer answered every choice the same day (section 9):
N1 "Both now, native experimental", N3/N4 "Gateway, own-machine opt-in", N5 all three sharing ways, and the
recommended answers for N2 and N6-N8. Decision record:
[ADR-033](../DECISIONS.md#adr-033--nexus-engine-models-join-p2p-ai-as-a-node-backend-tool-loops-stay-on-the-gateway-os-named-toolkits).

Requested by Pheonix on 2026-11-23 (shortened): "slowly start incorporating and supporting our newly created Nexus
Engine Models while properly including support for all of their newly added and created capabilities and the
developer APIs as well on top of the already supported Ollama models ... a backwards compatibility support built into
the Nexus Engine Model for the P2P-AI project framework ... giving access to MCP tools from Docker sandbox environments
to the Nexus Engine models directly ... so the Windows and Linux and eventually Mac (Mac volunteers only) would be able
to give access to their toolkits directly to a Nexus Engine model ... and be able to know which OS each toolkit call is
making ... when I make the call linux:filesystem it would be accessing the Linux OS's filesystem MCP toolkit ... over
some planned out proxy connection ... with support for external networks ... if users are using their own coding
agent software and are wishing to give another user's Nexus Engine model access to that coding agent software's
running MCP toolkit calls."

The bundled volunteer setup (compose files inside the binary, the app data folder, Go-only nodes) is planned in a
separate thread and is only referenced here.

## Contents

1. [Overview](#1-overview)
2. [What Nexus Engine is today](#2-what-nexus-engine-is-today)
3. [How it works: Nexus models as a node backend](#3-how-it-works-nexus-models-as-a-node-backend)
4. [The compatibility layer inside Nexus Engine](#4-the-compatibility-layer-inside-nexus-engine)
5. [Volunteer toolkits for Nexus models, named by OS](#5-volunteer-toolkits-for-nexus-models-named-by-os)
6. [Sharing a coding agent's tools with another user's model](#6-sharing-a-coding-agents-tools-with-another-users-model)
7. [How it is secure](#7-how-it-is-secure)
8. [Phases](#8-phases)
9. [Decisions for the maintainer](#9-decisions-for-the-maintainer)
10. [Dependencies](#10-dependencies)
11. [Limitations and known risks](#11-limitations-and-known-risks)
12. [How to use it](#12-how-to-use-it)
13. [Troubleshooting](#13-troubleshooting)
14. [Test evidence](#14-test-evidence)

## 1. Overview

P2P-AI nodes serve Ollama models today. Nexus Engine (repository `nexus-engine`, read at commit `be88fa4`) is the
project's own model framework. This plan adds Nexus models as a second kind of model a node can offer, without
changing how callers use the network, and plans three tool features on top:

| Goal | Short answer in this plan |
|---|---|
| 1. Nexus models beside Ollama models, with their capabilities and developer APIs | The Go node gets a **backend** setting. A node with backend `nexus-proxy` or `nexus-runtime` (both from the start; the runtime is off by default and labelled experimental until it passes the parity gate) offers Nexus models through the same gateway routes. Nexus-only features travel in an optional `nexus` object, and the developer APIs are split into three groups: inference (everyone), read-only info (everyone the key allows) and control (the node's owner, on the node's own machine only). |
| 2. Backwards compatibility built into Nexus Engine | A **P2P-AI profile** in Nexus Engine: one switch that makes `nexus-proxy` and `nexus-runtime` behave the way a P2P-AI node expects (stateless per request, the Ollama routes the node calls, tool calls in Ollama/OpenAI shape, a bearer token on non-loopback ports) plus a conformance test copied from P2P-AI. |
| 3. Volunteers' Docker sandbox toolkits for Nexus models, Windows and Linux first, macOS later | The **gateway runs the tool loop**: the model only proposes tool calls, the gateway checks them and sends them to the volunteer's node, as agent runs and MCP exec sessions do today. Works across networks because nodes already connect outward to the gateway (ADR-026). |
| 3a. The model knows which OS a call goes to | **OS-named toolkits**: a project can hold a copy on each OS at once, and each tool is listed once per OS as `linux.filesystem.read_file`, `windows.filesystem.read_file` (shown as `linux:filesystem`). The gateway routes each call to the copy on that OS and never falls back to another. |
| 4. A user shares their own coding agent's MCP tools with another user's Nexus model | A **tool share connector** in the desktop app, IDE and VS Code extension: the owner picks MCP servers and tools to share into one project, the connector holds an outbound link to the gateway, and every call that can change anything waits for the owner's approval. |

## 2. What Nexus Engine is today

From the repository's own docs (`README.md`, `docs/ROADMAP_STATUS.md`, `docs/features/nexus-proxy.md`,
`docs/features/nexus-runtime.md`, `docs/MCP-GATEWAY.md`, and `docs/reports/20261121-050658-validation-followup.md`).

### 2.1 Parts

| Part | Port (default) | What it does | Readiness for P2P-AI |
|---|---|---|---|
| `nexus-proxy` (Rust, Track 1) | `127.0.0.1:11435` | Sits in front of Ollama. Ollama routes (`/api/chat`, `/api/generate`, `/api/embed`, `/api/tags`, `/api/show`, `/api/ps`) and OpenAI routes (`/v1/chat/completions`, `/v1/models`) forward to Ollama after **context packing**: ToolCards (compact tool schemas, top-k routing), **Data Airlock** (large tool output archived to SQLite, the model sees a short map), working memory, a task graph, a read-only tool cache and failure memory. Measured in mock runs: 90-99 % fewer prompt tokens for tool schemas and data dumps. | **Usable first.** The model is still the volunteer's Ollama model, so output quality is Ollama's; Nexus adds the token savings. |
| `nexus-runtime` (Rust, Track 2) | `127.0.0.1:11436` | Runs Nexus's own `.nexus` / `.nxm` model files (converted from Ollama GGUF or SafeTensors by `nexus-ollama`), with OpenAI and Ollama chat routes and about 40 `/v1/nexus/*` routes (below). | **Not ready for strangers' work.** The latest Windows validation (2026-11-21) failed 77 of 156 real-model checks across Llama 3.2, Codestral, Qwen3-Coder and Gemma; Qwen3-Coder chat matched Ollama on six small prompts. Structured tool-call definitions are not implemented in its chat templates. GPU use is one experimental Q8 tensor. |
| `mcp-gateway` (Node) | `127.0.0.1:11436` (clashes with the runtime; one must move) | Operator-configured MCP servers (stdio or SSE only), exact `server:tool` allow-list, risk policy (`readonly` / `write` / `destructive`), schema pins, bearer token from the proxy. | Its `server:tool` IDs fit the OS naming below. It cannot speak MCP Streamable HTTP, which the P2P-AI gateway's MCP endpoint uses. |
| NexusEngineLLM Studio, Electron Command Center, Tauri app | `127.0.0.1:11438` | Local desktop control planes. | Owner-only local tools; not exposed through P2P-AI. |

### 2.2 Developer API families (Studio "Developer API Docs", 12 families)

| # | Family | Example routes (`nexus-runtime` unless noted) | P2P-AI group (section 3.4) |
|---|---|---|---|
| 1 | Elastic slicer and model carve | `POST /v1/nexus/slices/configure` | control |
| 2 | Progressive sweeps and coverage certificates | `/v1/nexus/sweeps/start`, `/step`, `/certificates` | control (start, step), info (certificates) |
| 3 | Self-growing models and dataset ledger | `/v1/nexus/datasets/append`, `/datasets/ledger`, `/growth/unlearn`, `/grow/determined-size` | control (all change the model) |
| 4 | Distributed swarm | `/v1/nexus/distributed/cluster/configure`, `/clusters`, `/nodes/register`, `/schedule`, `/prompt/execute`, `/grow` | control. Today this is an **in-process scheduler with no network transport and no authentication**; P2P-AI's split sessions (S5, `p2pshard`) are the real cross-machine path. See phase N9. |
| 5 | Cognitive Git (state versioning) | `/v1/nexus/state/fork`, `/revert`, `/diff`, `/merge`, `/commits`, `/persist` | control |
| 6 | Typed output ports | `POST /v1/nexus/ports/evaluate` | inference (per request, no stored state) |
| 7 | Capability registry | `/v1/nexus/capabilities/checklist`, `/capabilities/execute`, `/v1/nexus/dispatch` | info (checklist), control (execute, dispatch) |
| 8 | Track 1 middleware (proxy) | `/nexus/tools*`, `/nexus/airlock/*`, `/nexus/memories*`, `/nexus/graph`, `/nexus/packer/preview`, `/nexus/config*` | control. These hold **other callers' data** (memories, artifacts, task graphs) keyed by caller-chosen session ids. |
| 9 | Desktop Studio control plane | Studio routes on `:11438` | local only |
| 10 | Safeguards and model lifecycle | `/v1/nexus/safeguards*`, `/nexus/models/list`, `/inspect`, `/convert` | info (safeguards profile read, models list and inspect), control (toggle, convert) |
| 11 | Hardware tuner and runtime config | `/nexus/hardware/profile`, `/v1/nexus/auto-configure`, `/tune-for-device`, `/runtime/config*`, `/tuner/sla` | control (hardware profile is also private: section 7) |
| 12 | Quorums and MCP toolkit registry | `/v1/nexus/quorums*` | info (list), inference (evaluate), control (create, delete) |

## 3. How it works: Nexus models as a node backend

```mermaid
flowchart LR
    C[Caller: app, IDE, SDK] -->|/v1/chat/completions| G[Go gateway]
    G -->|signed job| N[Go node]
    N -->|backend ollama| O[Ollama]
    N -->|backend nexus-proxy| P[nexus-proxy, P2P-AI profile]
    P --> O
    N -->|backend nexus-runtime, later| R[nexus-runtime, P2P-AI profile]
```

### 3.1 The node's backend setting

The Go node keeps its job, heartbeat, trust and sandbox code. Only the model side changes:

| Setting | Values | Meaning |
|---|---|---|
| node config `backend` (env `P2P_NODE_BACKEND`) | `ollama` (default), `nexus-proxy`, `nexus-runtime` (experimental: off by default, needs the owner's tick; its capability record says `experimental: true`) | Where the node sends model work. `nexus-proxy` points the node's Ollama client at the proxy, which forwards to the same Ollama. |
| `backend_url` | loopback or compose service URL | Same rules as `OllamaURL` today: no remote host unless `OllamaAllowRemote` (CWE-918). |
| `backend_token_file` | owner-only file | The P2P-AI profile's bearer token (section 4). Never an env var value in logs. |

A node may run with one backend. Two backends on one machine run as two nodes (the all-in-one setup can start a second
node service under a checkbox).

### 3.2 What the gateway sees

* The capability record gains `backend` (`ollama` / `nexus-proxy` / `nexus-runtime`) and, for Nexus backends, a
  `nexus` object: `profile_version`, `engine_version`, `features` (for example `airlock`, `toolcards`, `ports`,
  `quorums`), and per model `format` (`gguf` via Ollama, `nexus`, `nxm`) and `source_digest`.
* Model names stay what the node reports. `nexus-runtime` models are listed with the prefix `nexus/` (for example
  `nexus/qwen3-coder-30b`) so a caller never gets a converted model when they asked for the Ollama one. Proxy models
  keep their Ollama names, because they are the same weights.
* A caller can ask for a backend with `"p2p": {"backend": "nexus-proxy"}` or `"backend": "any"` (default `any` for
  proxy models; `nexus/` models only go to `nexus-runtime` nodes). No eligible node gives 503 `no_eligible_node`, no
  silent fallback.
* Older gateways ignore the new fields (the record is extended, not changed), so old and new parts mix.

### 3.3 Nexus-only request options

The gateway passes an optional `nexus` object in chat requests through to Nexus backends after an allow-list check:

| Field | Allowed values | Effect |
|---|---|---|
| `nexus.mode` / `nexus.tier` | the runtime's 4 modes, `low`..`ultra` | Per-request tuning, capped by the node owner's maximum tier. |
| `nexus.ports` | a typed output-port spec (size-capped) | Verified structured output (family 6). |
| `nexus.quorum` | a quorum id from the node's list | Multi-slice voting (family 12, evaluate only). |
| `nexus.airlock` | `auto` (default) / `off` | Whether large tool output in the request is airlocked. |

Unknown fields are refused with 400 (deny by default). Ollama nodes never see the object.

### 3.4 Developer APIs through the gateway

| Group | Who | Through the gateway? | Examples |
|---|---|---|---|
| inference | any key allowed the model | yes, via the existing chat, completions and embeddings routes plus the `nexus` options | chat, ports evaluate, quorum evaluate |
| info | any key allowed the model | yes, new read-only routes `GET /v1/nexus/models/{name}` (inspect, capability checklist, quorum list, safeguards profile summary) answered from the node's cached capability record, not live from the node | model inspect, capability checklist |
| control | the node's owner | **no**. Only on the owner's machine, through the desktop app or Nexus Studio on loopback | runtime config, safeguards toggle, datasets append, growth, unlearn, state fork/merge, swarm, convert |

Why: the control routes change the model or its stored state for everybody the node serves, and the Track 1 middleware
routes return other callers' memories and artifacts (section 7, T2). A remote owner panel can be added later through
the signed admin path of the desktop app if the maintainer wants it (choice N7).

## 4. The compatibility layer inside Nexus Engine

Built in the `nexus-engine` repository, behind one switch, `--profile p2p-ai` (env `NEXUS_PROFILE=p2p-ai`), on both
`nexus-proxy` and `nexus-runtime`. Off by default, so Nexus's own users see no change.

| Item | What the profile does | Why P2P-AI needs it |
|---|---|---|
| C1 Stateless calls | Every request gets a fresh, random, server-made session id; memories, task graph, cache and failure memory are dropped when the answer ends (or kept per gateway-signed `job_id` for one agent run only). `/nexus/memories*`, `/nexus/artifacts`, `/nexus/graph` answer 404. | Remote callers must never see each other's data; today session ids are caller-chosen and artifact ids have no owner. |
| C2 Request tools as ToolCards | Tools sent in the chat request (`tools`) are compiled into ToolCards for that request only, instead of only cards from the operator's SQLite registry. | The gateway sends the tools a session may use (section 5); Nexus then gives the token savings. |
| C3 Tool calls out, not run | In the profile the proxy never executes a tool itself: tool calls go back to the caller in Ollama/OpenAI shape (`tool_calls`). `/nexus/tools/execute` and `/nexus/workflows/execute` answer 404. | The gateway owns the tool loop (choice N3). |
| C4 Ollama routes the node calls | `/api/version`, `/api/tags`, `/api/show`, `/api/ps`, `/api/chat`, `/api/generate`, `/api/embed`; `/api/pull` either passes through to Ollama (proxy) or answers 501 with a clear code (runtime); load/unload with `keep_alive` honoured or refused clearly. | The Go node's AutoLoad, model listing and digest-checked pulls. |
| C5 Bearer token | Required on every route except `/health` when the profile is on, read from a file. Binding to a non-loopback address (a compose network) is refused without it. | Today there is no authentication; loopback is not enough inside a shared compose network. |
| C6 Version handshake | `GET /nexus/p2p/profile` returns `{"profile_version": 1, "engine_version": ..., "features": [...]}`. The node refuses a profile major it does not know. | Lets each side change without breaking the other. |
| C7 Conformance test | A copy of the node-backend cases from `P2P-AI-Gateways/conformance` run against both servers in Nexus's CI-free local test lane. | The "backwards compatibility" promise is checked, not assumed. |
| C8 Limits | Request body, `max_tokens`, context and concurrent request caps the node sets. | CWE-400. |

Backwards compatibility in the other direction is covered by section 3.2: the extra fields are optional, so an old
gateway or node keeps working with a new Nexus, and Nexus with the profile off is unchanged.

## 5. Volunteer toolkits for Nexus models, named by OS

### 5.1 Who runs the tool loop (choice N3)

Recommended: **the gateway**. The model (on any node, Ollama or Nexus) only proposes tool calls. The gateway already
runs this loop for agent runs and chat completions with the `p2p` field (T3), with approvals for write and exec tools
(T4, `mcp_exec_approvals.go`). It checks the caller's key, project role, trust level and approvals for each call, and
sends the call to the volunteer's node over the node's existing outbound link.

```mermaid
sequenceDiagram
    participant U as Caller (key of user C)
    participant G as Go gateway
    participant M as Model node B (nexus-proxy)
    participant L as Volunteer A: Linux copy
    participant W as Volunteer A: Windows copy
    U->>G: chat or agent run in project P, tools: os-named toolkits
    G->>M: messages + tools (linux.filesystem.read_file, windows.filesystem.read_file, ...)
    M-->>G: tool_calls: windows.filesystem.read_file {"path": "C:/work/app.ps1"}
    G->>G: key, role, trust, approval, schema, rate limit, route by OS prefix
    G->>W: signed workspace_tool (Windows copy only)
    W-->>G: result
    G->>M: tool result (untrusted tool message, airlocked by Nexus when large)
    M-->>G: answer
    G-->>U: answer + tool log
```

The model host B never holds C's key and never reaches A. Nexus's ToolCards and Airlock still work, because the
P2P-AI profile compiles request tools (C2) and airlocks tool messages.

The alternative (N3 option B) lets the Nexus host run the loop itself through its `mcp-gateway`, connected to the
P2P-AI gateway's MCP endpoint by a small stdio bridge (`p2p-mcp-bridge`, because Nexus's gateway speaks stdio and SSE
only) with a short-lived, project-scoped account token (ADR-030). It gives Nexus's full workflow and cache features,
but the model host then holds a token that can act for the caller until it expires (confused deputy, section 7 T4).
Chosen 2026-11-23 for one case only: a person running Nexus **on their own machine** with their own token (opt-in switch, phase N7). Volunteer and other people's model hosts always go through the gateway loop.

### 5.2 The path across networks (choice N4)

Recommended: **through the gateway**. Volunteer nodes connect outward to their gateway (no port forwarding, ADR-026
relays and punch when needed), so a tool call reaches a volunteer anywhere the gateway can. Federation forwards
inference, not tool calls: tool calls always run through the project's own gateway, which holds the project, the
copies and the approvals.

A direct link between the model host and the volunteer (p2preach QUIC) would save the gateway hop, but adds a new
authenticated surface on every node. It is left as a later speed-up (phase N10), if measurements show the hop matters.
Commands reach nodes on their heartbeat today (0-5 s; instant pickup exists for agent work, #385), so the plan uses
instant pickup for tool calls too.

### 5.3 OS-named tools (Pheonix's `linux:filesystem` example)

Today a project has **one** copy on one OS, and a run's `os` field picks which (`copy_os_mismatch` otherwise). The
plan changes that:

1. **A project can hold one copy per OS at once**: `POST /v1/projects/{id}/workspace/sync` with `{"os": "linux"}` and
   again with `{"os": "windows"}` keeps both (later `macos` on a Mac volunteer). Each copy has its own node, status and
   snapshot. Writes on one copy do not change the other: syncing between them is an explicit tool
   (`workspace_sync_from`), never automatic, so the model sees which files live where.
2. **Every tool is listed once per OS that has it**, with the OS as the first part of the name:

   | Wire name (MCP and chat `tools`) | Shown as | Goes to |
   |---|---|---|
   | `linux.filesystem.read_file` | `linux:filesystem` read_file | the Linux copy's fs-workspace toolkit |
   | `windows.filesystem.read_file` | `windows:filesystem` read_file | the Windows copy's fs-workspace toolkit |
   | `windows.os.event_log_tail` | `windows:os` event_log_tail | Windows-only tool, listed only under `windows` |
   | `linux.browser.web_browse` | `linux:browser` web_browse | the Playwright browser beside the Linux copy |
   | `gateway.context.search` | `gateway:context` search | gateway-kind tools have no OS |

   The wire name uses dots because many MCP clients and model tool parsers refuse `:` in tool names; Nexus's own
   `server:tool` ids map one to one (`linux.filesystem` is the Nexus server name). Toolkit names stay the registry
   names from ADR-019 (`fs-workspace` is shown as `filesystem` through an alias table so the names match Pheonix's
   example and the public MCP filesystem server).
3. **Each tool's description starts with its OS** (`[Windows 11, PowerShell 5.1, paths like C:\work]`), and the
   system line of a run lists the copies (`linux: Debian 12, /work`; `windows: Windows 11, C:\work`), so small models
   pick correctly. The `os_baseline` label for macOS stays until a real Mac copy exists.
4. **Routing is strict**: the gateway reads the prefix, sends the call to the node holding that OS's copy, and answers
   a tool error `copy_os_unavailable` when that copy is offline. It never sends a `windows.` call to Linux.
5. **Old names keep working** for projects with one copy: `read_file` without a prefix goes to the only copy, as
   today. With two copies, an unprefixed call is a tool error `os_prefix_required` that lists the choices, so the model
   corrects itself.

### 5.4 macOS (Mac volunteers only)

A macOS copy can only run on a Mac. Options for the sandbox, decided when this phase starts (choice N8):

| Option | Isolation | Cost |
|---|---|---|
| A. A macOS VM per volunteer (Apple Virtualization framework, for example via Tart), toolkits inside | strong (separate kernel) | 2 VM limit per Mac by Apple's licence; large image |
| B. Native runner as a separate low-rights macOS user with `sandbox-exec` profiles | medium; `sandbox-exec` is deprecated by Apple | small, fast |
| C. Keep the labelled Linux baseline only | none needed | not real macOS |

Recommended: A, with C as today's fallback.

## 6. Sharing a coding agent's tools with another user's model

Two different wishes hide in this request; the plan handles both.

### 6.1 Mode 1: the agent uses a Nexus model as its model (tools stay at home)

A coding agent (P2P-AI IDE, the VS Code extension, or any OpenAI-compatible agent) points at the gateway and picks a
Nexus model. The model returns `tool_calls`; the agent runs its own MCP tools on its own machine as it does with any
provider. Nothing new is needed in P2P-AI. It needs C3 (tool calls in standard shape) from the Nexus profile, and for
`nexus/` models, tool-call templates in `nexus-runtime`, which do not exist yet.

### 6.2 Mode 2: share my agent's tools into a project (choice N5)

The person (owner A) wants **another user's** model (or that user's agent run) to call the MCP servers A's coding agent
has. Recommended design: a **tool share connector**.

```mermaid
sequenceDiagram
    participant A as Owner A: desktop app / IDE / VS Code ext (connector)
    participant S as A's MCP servers (stdio, local)
    participant G as Go gateway
    participant R as User C's run with a Nexus model
    A->>G: outbound link (A's account token), share list for project P
    G->>G: toolkit kind "peer", tools named peer-a.git.status ...
    R->>G: tool_call peer-a.git.status
    G->>A: call over the link (signed, with the caller and arguments)
    A->>A: readonly and on A's auto list? else ask A (approve / deny)
    A->>S: tools/call
    S-->>A: result
    A-->>G: result (size-capped, secrets redacted)
    G-->>R: untrusted tool message
```

* **New toolkit kind `peer`** beside host, sandbox and gateway (ADR-019). Tools are named
  `<share name>.<server>.<tool>` (for example `pheonix-laptop.git.status`), so they never clash with OS-named
  volunteer toolkits.
* **The owner picks** servers and single tools; read-only by default. Each shared tool keeps the risk class the owner
  sets (`readonly` / `write` / `destructive`), Nexus-style; the server's own annotations never raise permissions.
* **Approvals on the owner's side**: write and destructive calls (and readonly calls not on the owner's auto list)
  pop up in A's app with the caller, the project and the exact arguments (SHA-256 pinned, as `mcp_exec_approvals`).
  The share stops when A closes the app, presses Stop, or the time limit ends (default 2 hours).
* **Outbound only**: the connector connects to the gateway like a node, so it works from behind NAT and across
  networks, with ADR-026 relays when needed.
* **Who may call**: only members of the project A shared into, at the trust level A sets.

Answered 2026-11-23 (N5): **all three** ways are planned. Mode 1 (the agent uses a Nexus model, tools stay at home),
Mode 2 (this connector, phase N6) and Mode 3 below (phase N11).

### 6.3 Mode 3: direct pairing between two people's apps (no gateway)

Two apps pair once by scanning or pasting a one-time code (an Ed25519 key exchange shown as a short safety number
both people compare). After that the sharer's connector and the other person's app talk over a p2preach link (ADR-026:
LAN, punch, or a relay that only sees encrypted bytes), with mutual TLS pinned to the paired keys. The rules of Mode 2
stay: picked tools only, read-only default, the owner approves the rest, time limit and Stop. Without a gateway there
is no project, trust level or gateway audit, so both apps keep their own audit log, and pairing can be removed from
either side at any time. It is built after Mode 2 so both share the same approval and naming code.

## 7. How it is secure

### 7.1 Trust boundaries

1. Caller to gateway (keys, accounts, project roles): unchanged.
2. Gateway to model node, node to Nexus backend: the node's job signature is unchanged; the node to Nexus hop gains
   the profile token (C5) inside the compose network.
3. Model output to the gateway's tool loop: **model output is untrusted**; a tool call is a request, not an order.
4. Gateway to volunteer copies: signed workspace tool commands, unchanged.
5. Gateway to the tool share connector, connector to the owner's local MCP servers: new.
6. Tool results back to the model: untrusted tool messages, never system messages (existing rule).

### 7.2 Threats (STRIDE) and controls

| # | Threat | Control | References |
|---|---|---|---|
| T1 | A Nexus backend without authentication reached by another container on the compose network (spoofing, elevation) | Profile token on every route; refuse non-loopback binding without it; Nexus on an internal network with no published port | CWE-306, NIST IA-3, SC-7 |
| T2 | One caller reads another's memories, airlock artifacts or task graph (information disclosure) | Stateless profile (C1); memory and artifact routes off; no `/nexus/*` stored-data route through the gateway | CWE-639, CWE-359, ASVS V8, NIST AC-4 |
| T3 | A remote caller changes the model for everyone (safeguards off, dataset append, unlearn, growth) (tampering) | Control routes never pass the gateway (3.4); per-request `nexus` options allow-listed and capped by the owner | CWE-862, CWE-284, NIST AC-3, AC-6 |
| T4 | The model host acts for the caller beyond the request (confused deputy) | Gateway runs the loop (N3 A): the host never holds caller credentials. N3 B only on the caller's own machine with a 5-minute, one-gateway, one-project token | CWE-441, NIST AC-6(10) |
| T5 | Prompt injection in tool output (web pages, files) makes the model call harmful tools | Tool messages stay untrusted; write and exec calls still need approval; argument schemas checked; Airlock reduces raw injected text | OWASP LLM01, CWE-74 |
| T6 | A call meant for Linux runs on Windows (or the reverse), for example a delete with different path rules | Strict OS-prefix routing, no fallback, `copy_os_unavailable`; each copy has its own approvals with the OS shown | CWE-706, CWE-20 |
| T7 | Shared coding-agent tools run with the owner's full user rights (Mode 2 and Mode 3) | Owner picks tools, read-only default, owner approval for anything else, time-limited share with Stop, optional running of shared stdio servers under the sandbox runner, no environment or credential forwarding, MCP server-initiated requests (sampling, elicitation) refused | CWE-250, CWE-269, NIST AC-6, CM-7 |
| T8 | A malicious caller floods a shared connector or a volunteer's copies | Gateway rate limits per key and project, one call per copy at a time, connector concurrency 1 by default, body and result caps | CWE-400, CWE-770, NIST SC-5 |
| T9 | A poisoned `.nexus` model file from someone else | Volunteers convert from their own Ollama blobs; `.nexus` files from others are not pulled in this plan; digests recorded in the capability record | CWE-502, CWE-494, SLSA |
| T10 | Hardware and device facts leak through the info routes | Info routes answer from the capability record the node already shares; `/nexus/hardware/profile` stays local | CWE-200 |
| T11 | Missing record of who called which tool | Gateway audit lines per tool call: caller key id, project, OS, tool, argument hash, approval id, result size; connector keeps the same on A's machine | NIST AU-2, AU-3, AU-12 |
| T12 | A quality claim the model cannot meet (native runtime) | `nexus-runtime` backend is off by default and labelled experimental (capability record, catalog, desktop) until the parity gate (phase N8) passes; until then it serves only the owner's own and same-gateway keys that ask for `nexus/` models, never public-network or master work | NIST SA-11 |

This design does not by itself make anything compliant with these standards; that needs an assessment.

## 8. Phases

Each phase is its own PR (or PR pair across repositories), tested locally only (cloud container and the Windows PC; no
GitHub Actions runs), with HistoryTest evidence. Releases stay paused.

| Phase | What | Repository | Depends on |
|---|---|---|---|
| N0 | This design and ADR-033 | P2P-AI | (this PR) |
| N1 | P2P-AI profile C1-C8 in `nexus-proxy` and `nexus-runtime`; move the `mcp-gateway` default port off 11436 | nexus-engine | N3 decision |
| N2 | Go node `backend` setting (`nexus-proxy` and experimental `nexus-runtime`), capability record `backend` + `nexus` + `experimental`, gateway backend selection, `nexus` options allow-list; volunteer compose profile `nexus` and two desktop checkboxes (off, with hover hints; the runtime one says experimental) | P2P-AI | N1, the bundled-setup thread's compose layout |
| N3 | Info routes `GET /v1/nexus/models/{name}`; docs in `docs/api/` | P2P-AI | N2 |
| N4 | Gateway tool loop with Nexus models end to end (T3 inline tools and agent runs on a `nexus-proxy` node, approvals unchanged); token savings measured against plain Ollama on the same model (short CPU rounds, same model as earlier rounds) | P2P-AI | N2 |
| N5 | Multiple copies per project (one per OS), OS-named tools, strict routing, alias table, `os_prefix_required` | P2P-AI | can start in parallel with N1 |
| N6 | Tool share connector (Mode 2): `peer` toolkit kind on the gateway, connector in the desktop app core (Rust), then IDE and VS Code extension | P2P-AI, P2P-AI-IDE | N5 naming, N5 decision |
| N7 | `p2p-mcp-bridge` (stdio to Streamable HTTP, Go) for a person's own Nexus host (N3 own-machine opt-in, chosen 2026-11-23); a desktop switch "Let my own Nexus call project tools directly" (off), token from the person's account, never shared with other nodes | P2P-AI | N2 |
| N8 | `nexus-runtime` tool-call templates, parity gate against Ollama on the same source model (tokens, answers, tool calls); passing it lifts the experimental label and lets the runtime take public-network and master work | nexus-engine, P2P-AI | Nexus Track 2 progress |
| N9 | Research: map Nexus's distributed swarm onto P2P-AI split sessions (S5) instead of its in-process scheduler | both | N8 |
| N11 | Direct pairing for tool shares (Mode 3, section 6.3): one-time pairing code, safety number, p2preach link with pinned mutual TLS, local audit on both apps | P2P-AI, P2P-AI-IDE | N6 |
| N10 | macOS copies on Mac volunteers (N8 choice); optional direct model-host to volunteer link if the gateway hop is measured as too slow | P2P-AI | N5 |

## 9. Decisions for the maintainer

Asked and answered 2026-11-23 on decision cards in the planning thread. N2, N6, N7 and N8 took the recommended answer ("Go with recommendations").

| | Question | Recommended | Alternatives |
|---|---|---|---|
| N1 | Which Nexus part comes first | Recommended: `nexus-proxy` first, `nexus-runtime` later. **Answered 2026-11-23: both now, native runtime experimental** (off by default, labelled, refused for public-network and master work until the parity gate passes) | Runtime only |
| N2 | How a node uses Nexus | **The existing Go node with a `backend` setting; Nexus gets the P2P-AI profile** | Nexus becomes its own node that speaks the node protocol |
| N3 | Who runs the tool loop | Recommended: the gateway. **Answered 2026-11-23: the gateway by default; a person running Nexus on their own machine may opt in to let it call tools itself** (phase N7, `p2p-mcp-bridge`, their own 5-minute project token, approvals still at the gateway) | The Nexus host for everyone |
| N4 | Path from a Nexus model to volunteer toolkits | **Through the gateway** (outbound node links, works across networks); answered with N3 on the same card | Direct peer link; gateway now, direct link later |
| N5 | Sharing a coding agent's tools | Recommended: tool share connector. **Answered 2026-11-23: all three** (Mode 1 model as provider, Mode 2 connector, Mode 3 direct pairing) | |
| N6 | OS naming on the wire | **`linux.filesystem.read_file`, shown as `linux:filesystem`** | Literal `linux:filesystem:read_file` (breaks some clients); one tool with an `os` argument |
| N7 | Nexus developer APIs through the gateway | **Inference + read-only info for callers; control only on the owner's machine** | Also a remote owner panel through the signed admin path; inference only |
| N8 | macOS sandbox (when that phase starts) | **macOS VM per volunteer; Linux baseline meanwhile** | Native low-rights user with `sandbox-exec`; baseline only |

## 10. Dependencies

No new third-party dependency is added by this design. Later phases reuse what each repository already pins: the Go
gateway and node (Go toolchain go1.27.4 per `go.mod`), Nexus Engine's Rust workspace (`axum`, `tokio`, `reqwest`) and
its Node `@modelcontextprotocol/sdk` gateway. Each phase that touches a dependency checks it with `govulncheck`,
`cargo audit` and `npm audit` on the PC (the cloud container cannot reach vuln.go.dev or OSV), and records the result
in its PR. CVE check status for this design: not applicable (documentation only).

## 11. Limitations and known risks

* `nexus-runtime` output does not yet match Ollama for most tested models; until N8 passes, "Nexus models" in P2P-AI
  means Ollama models with Nexus's context packing, not Nexus's own weights.
* Token savings come from mock measurements in Nexus's repository; N4 must measure them on real models before they
  are shown to volunteers as a benefit.
* Two copies per project double disk use on the volunteers and can drift; the model must sync them on purpose.
* The tool share connector lets other people trigger programs on the owner's computer. Approvals and the read-only
  default lower the risk; they do not remove it.
* Nexus's distributed swarm is not a network feature today; nothing in this plan depends on it.

## 12. How to use it

Nothing to use yet. After N2, a volunteer will tick "Use Nexus Engine context packing (experimental)" in the desktop
app or run the setup with the `nexus` option (exact flag set with the bundled-setup thread), and callers pick models as
before, optionally with `"p2p": {"backend": "nexus-proxy"}`.

## 13. Troubleshooting

Planned error codes, so later docs stay consistent:

| Code | Meaning | Fix |
|---|---|---|
| `no_eligible_node` (503) | No online node offers the model with the asked backend | Use `"backend": "any"` or wait for a Nexus node |
| `nexus_option_refused` (400) | A `nexus` field is unknown or above the node owner's cap | Remove the field or lower the tier |
| `nexus_profile_mismatch` (node log) | The Nexus server's profile major is unknown to the node | Update Nexus Engine or the node |
| `copy_os_unavailable` (tool error) | The copy for that OS prefix is offline | Sync a copy on that OS or use another prefix |
| `os_prefix_required` (tool error) | The project has copies on two OSes and the tool name has no prefix | Call `linux.` or `windows.` tools |
| `share_closed` (tool error) | The owner stopped the tool share or its time ran out | Ask the owner to share again |

## 14. Test evidence

Design only. Docs checks: [2026-11-23_093802Z_docs_1b683da](../../HistoryTest/runs/2026-11-23_093802Z_docs_1b683da/RUN.md) (pass; two earlier runs of the same
checks are kept, one fail from a gap already on main and one invalid). Each build phase adds its own runs.
