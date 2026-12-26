# Nodes serving several gateways, and Dev-Orchestrators (plan)

Status: **accepted 2026-12-01; M0, M1a, and M1b built & verified 2026-12-01–2026-12-02; M1c–M12 planned.** The maintainer answered every choice (section 8): O1 05:47Z (mode of
the Go gateway), O2 05:47Z (under 30B / 30B-600B / 600B+), O3 05:48Z (main first by default), O4 05:48Z (a multi-OS
tool node fills a place in each OS), O5 05:48Z (signed-in account, one each, leases, standby list). Pheonix added Part F (the Dev-Orchestrator inside
the P2P-AI IDE with the owner's own sandbox OSes) at 05:50Z; O6 answered 05:53Z (own sandboxes are extra, outside the caps), O7 05:54Z (the IDE bundles the Go gateway as a
sidecar with the shared desktop core crate). Pheonix added at 06:22Z the swarm-slot rule (section 4.2), Part G (two
routing setups at once: 9router-style over Ollama nodes with a local decision model, Nexus routing over Nexus nodes)
and Part H (Codex sandboxes for Linux and macOS on nodes, and Codex sandboxes in the IDE); O9 answered 06:34Z (a swarm entry node takes one slot); O8 06:35Z (pjev-2b after a licence check, plus optional size variants), O10 06:35Z (both: own pinned helpers by default, an installed Codex CLI as an opt-in). All choices are
answered. Decision
record: [ADR-039](../DECISIONS.md) (accepted). This plan **extends** ADR-037 (desktop setup, auto-join with the
certificate pin in the signed advert, node roles `models | tools | both`, `offers.sandbox`), ADR-026 (STUN, rendezvous
and relay) and ADR-038 (Nexus as the network's runtime: Nexus proxy and native backends, stage worker, swarm protocol).
It does not redo them.

Requested by Pheonix on 2026-12-01 (shortened):

1. A node can supply **several gateways at once**, without overload, with a queue: either the **main gateway** (the
   one it auto-joined) has priority and the others are queued and served when the main one is not active, or all of
   them are served **in parallel** from one queue.
2. A new role, the **Dev-Orchestrator**, for personal developers who want to use the network without running a
   public gateway. It advertises itself, reaches nodes through the existing STUN / rendezvous style of P2P-AI, and
   nodes **opt in** to help it.
3. A Dev-Orchestrator gets a **well-rounded set** of nodes through auto-join slots, capped at:

   | Class | Nexus | Ollama |
   |---|---|---|
   | Big (600B+ models, Nexus dynamic sliced swarms) | 10 | 5 |
   | Medium | 20 | 10 |
   | Small | 40 | 20 |
   | Sandbox / toolkit nodes | about 12 in total, about 3 each for Linux, Windows, macOS and universal | |

   Some tool nodes offer more than one OS (for example Linux and Windows).
4. The same multi-upstream choice for nodes applies to Dev-Orchestrators: one node can help several, with "main first"
   or "all in parallel".

## Contents

1. [What exists today (checked 2026-12-01)](#1-what-exists-today-checked-2026-12-01)
2. [Part A: one node, several upstreams](#2-part-a-one-node-several-upstreams)
3. [Part B: the Dev-Orchestrator role](#3-part-b-the-dev-orchestrator-role)
4. [Part C: slots and classes](#4-part-c-slots-and-classes)
5. [Part D: setup, desktop app and adverts](#5-part-d-setup-desktop-app-and-adverts)
5a. [Part F: the Dev-Orchestrator inside the P2P-AI IDE](#5a-part-f-the-dev-orchestrator-inside-the-p2p-ai-ide)
5b. [Part G: two routing setups at once](#5b-part-g-two-routing-setups-at-once)
5c. [Part H: Codex sandboxes on nodes and in the IDE](#5c-part-h-codex-sandboxes-on-nodes-and-in-the-ide)
6. [How it is secure](#6-how-it-is-secure)
7. [Phases](#7-phases)
8. [Decisions for the maintainer](#8-decisions-for-the-maintainer)
9. [Dependencies, limitations, troubleshooting, test evidence](#9-dependencies-limitations-troubleshooting-test-evidence)

## 1. What exists today (checked 2026-12-01)

Checked on P2P-AI `main` e655253f (ADR-037 P4 merged).

| Piece | Today | Where |
|---|---|---|
| Node to gateway link | A Go node dials **one** gateway (`gateway_url`, `gateway_id`, or one pick from `discovery: auto`), says hello, signs in and keeps an event stream open; jobs arrive on that stream. The node never listens for clients. | `P2P-AI-Nodes/Go/internal/node/node.go`, `config.go` |
| Capacity on the node | One executor: `max_concurrent_jobs` (default 2) and `rate_limit_per_min` (60); a job over the limit is refused with `resource_exhausted` at once. There is **no queue** on the node. | `executor.go` `Admit` |
| Capacity on the gateway | Heartbeats carry busy state (busy-heartbeat fix, PRs 592/605/622); a refused job counts as a busy refusal and the gateway tries another node. | `P2P-AI-Gateways/Go/internal/gateway/core.go` |
| Owner first | Federation and the master hub already keep the owner's own work first with `GATEWAY_FEDERATION_MAX_CONCURRENT` (half of it at most for one hub user). | `federation_member.go`, `master.go` |
| Auto-join (P4) | A node with `discovery: auto` picks **one** gateway at setup from signed adverts, trusts it by `tls_pin_sha256`, and the container relay stays locked to that one gateway. "Find again" re-picks. | ADR-037 decision 2 |
| Node roles (P3) | `--node-role models | tools | both`; tool nodes advertise `offers.sandbox`; sandbox OS kinds are Linux, Windows, macOS and universal (ADR-035, ADR-036). | ADR-037 decision 1 |
| Model facts | The `model_info` command returns allow-listed metadata (family, parameter size, quantization) from the node's backend. | `model_info.go` |
| Reaching nodes behind NAT | p2preach: LAN, port forward, router mapping, STUN hole punching over QUIC, relay; rendezvous on directories and hubs; public STUN on by default (ADR-037 P1). | ADR-026 |
| Nexus | Backend `ollama | nexus-proxy | nexus-runtime` in the capability record, `stage_engines`, and later the gateway-signed swarm grant (ADR-038, E4, E10). | ADR-038 |

So the two missing pieces are: a node can only hold **one** upstream, and there is no role between "use someone's
gateway with a key" and "run a full public gateway".

## 2. Part A: one node, several upstreams

An **upstream** is a gateway or a Dev-Orchestrator that a node serves. Today a node has one; this part lets it have up
to `max_upstreams` (default 4, at most 8).

```mermaid
flowchart LR
  subgraph Node["Go node (one process)"]
    S1["session: main gateway"] --> Q
    S2["session: gateway 2"] --> Q
    S3["session: Dev-Orchestrator"] --> Q
    Q["upstream scheduler<br/>(main-first or parallel)"] --> E["executor<br/>max_concurrent_jobs"]
    E --> B["Ollama / Nexus / sandbox"]
  end
  G1["main gateway"] <--> S1
  G2["gateway 2"] <--> S2
  O["Dev-Orchestrator"] <--> S3
```

### 2.1 How it works

* **One session per upstream.** The node keeps today's hello, sign-in and event stream once per upstream, each with its
  own pinned TLS identity, its own trust level and, by default, **its own node key** (so two upstreams cannot tell they
  share a computer unless the owner allows it).
* **One executor, one limit.** All sessions feed one scheduler in front of the existing executor. The total never goes
  above `max_concurrent_jobs` and the rate limit; adding upstreams never adds capacity.
* **A small, bounded queue.** Each upstream gets a queue of at most `queue_depth` jobs (default 2) that may wait at
  most `queue_wait_s` (default 20 s). A job that would go past either is refused with `resource_exhausted` at once, so
  the upstream sends it elsewhere instead of waiting (today's behaviour). Jobs already running are **never stopped** to
  make room.
* **Honest heartbeats.** Each session's heartbeat reports what that upstream can send now (`available_slots`,
  `queued`, `standby: true|false`), so a gateway does not count a node that is busy for someone else.

### 2.2 The two modes (Pheonix's request; default main first, choice O3 answered 2026-12-01)

| Mode | What happens | When it fits |
|---|---|---|
| **Main first** (`upstream_mode: main-first`) | The main upstream (the one picked at auto-join, or the first one in the list) always comes first. Others are **standby**: their jobs run only while the main one has nothing queued **and** has sent nothing for `main_idle_s` (default 30 s), or while the main one is offline. One slot can be kept free for the main one (`reserve_for_main`, default 1 when `max_concurrent_jobs` is 2 or more). When main work arrives, it goes to the head of the queue; standby jobs already running finish. | A volunteer who joined one gateway and wants to help others only with spare time. |
| **Parallel** (`upstream_mode: parallel`) | All upstreams share the slots by weighted round robin (`weight`, default 1 each). No upstream can hold more than `ceil(max_concurrent_jobs × weight / total weight)` slots while others have work waiting. | A dedicated server that wants to be fully used. |

An ordered list sets the order for main-first (first = main, others in order) and weights for parallel. Both modes keep
model loads in check: the node prefers jobs for models that are **already loaded**, and only loads a new model for a
standby upstream when the main one has been idle for `main_idle_s` (stops two gateways from making Ollama swap big
models back and forth; CWE-400).

### 2.3 Keeping upstreams apart

* **Work copies and sandboxes** are kept per upstream (folder per upstream id). Files, shells, previews and caches from
  one upstream are never visible to another.
* **Trust** is per upstream: a node may be `private` for its owner's gateway and `public` for a Dev-Orchestrator, and
  every job runs at the trust level of the upstream that sent it.
* **Logs and activity** tag each job with the upstream id (not with prompts).
* **Container nodes** (relay-only network, ADR-037 P4): the relay today is locked to one gateway. With several
  upstreams it is locked to the **exact list** the owner picked, each with its pin; it still never opens a general
  route to the internet.

## 3. Part B: the Dev-Orchestrator role

A **Dev-Orchestrator** is a personal developer's own hub: it gathers a well-rounded set of nodes through auto-join
slots and serves **only its owner** (their IDE, TandemForge, scripts, agents). It is not a public gateway: it has no
public client keys, no federation and no public listing for clients.

```mermaid
sequenceDiagram
  participant D as Dev-Orchestrator (developer's PC)
  participant R as Directory / rendezvous (ADR-026)
  participant N as Node (opted in)
  D->>R: signed advert: role dev-orchestrator, open slots, tls pin, reach info
  N->>R: list adverts (opt-in "help Dev-Orchestrators")
  N->>N: verify signature, pin, pick one with an open slot it fits
  N->>D: connect (LAN, STUN hole punch over QUIC, or relay)
  D->>N: measure class (model_info + short check), grant a slot lease
  N-->>D: heartbeats while the lease lasts
  D->>N: jobs (owner's own work only)
```

### 3.1 How it is built (choice O1, answered 2026-12-01: gateway mode)

Chosen: a **mode of the Go gateway** (`GATEWAY_ROLE=dev-orchestrator`, `setup.sh --role dev-orchestrator`, the
desktop app's Node / Gateway switch gets a third choice). It reuses everything that already passed PC runs: node
sign-in, signed commands, tool loops, sandbox routing, model routing, p2preach for NAT. What changes in that mode:

* only the owner's own keys (and the IDE / TandemForge account sign-in of ADR-030 for the same owner) are accepted;
  `GATEWAY_FEDERATION`, the master hub and public client access are off and cannot be switched on;
* `GATEWAY_NODE_OPEN_ENROLLMENT` is replaced by **slot enrollment** (section 4): a node is let in only into a free slot
  of the class it was measured in;
* it advertises with `role: "dev-orchestrator"` and its open slots (section 5.3), and reaches nodes through p2preach
  (public STUN by default, relay when hole punching fails), so it works on a home PC with no port forwarding.

### 3.2 What a Dev-Orchestrator may use nodes for

The same work types and rules as a gateway at `public` trust: chat and completions, embeddings, tool calls in the
node's sandbox, split sessions and (once ADR-038 E4/E10 are built) Nexus stage and swarm sessions. It never gets more
than a public gateway would: no owner-only control APIs on nodes, no shell outside the sandbox, the node's own
`allowed_models`, toolkits and limits always apply.

## 4. Part C: slots and classes

### 4.1 Classes (choice O2, answered 2026-12-01: under 30B / 30B-600B / 600B+)

Chosen boundaries, by the **total** parameter count of the biggest model the node serves (MoE counts all
experts, because that is what memory has to hold):

| Class | Rule |
|---|---|
| **Big** | 600B parameters or more on one node, **or** a node that offers Nexus stage or swarm work (`stage_engines` has `nexus` / `nexus-swarm`) with enough free memory for a big-model slice |
| **Medium** | 30B to under 600B |
| **Small** | under 30B |
| **Tools** | role `tools` or `both` with `offers.sandbox`; counted by sandbox OS |

**Nexus or Ollama** comes from the node's `model_engine` capability field (ADR-038 phase E1, named `backend` in the
ADR-038 plan): `nexus-proxy` and `nexus-runtime` count as Nexus,
`ollama` as Ollama. A node in role `both` can take one model slot **and** one tools slot.

**The class is measured, not believed.** The Dev-Orchestrator asks `model_info` for the model's parameter size and
digest, checks that the digest is one the node really lists, and runs a short check prompt with a time limit. A node
that claims 600B but answers like a 7B, or whose digest does not match, is refused and its node key is blocked for that
Dev-Orchestrator (CWE-345).

### 4.2 Slot caps (defaults are Pheonix's numbers)

| Slot pool | Default cap | Setting |
|---|---|---|
| Big Nexus (600B+ or sliced swarm members) | 10 | `ORCH_SLOTS_BIG_NEXUS` |
| Big Ollama (600B+) | 5 | `ORCH_SLOTS_BIG_OLLAMA` |
| Medium Nexus | 20 | `ORCH_SLOTS_MEDIUM_NEXUS` |
| Medium Ollama | 10 | `ORCH_SLOTS_MEDIUM_OLLAMA` |
| Small Nexus | 40 | `ORCH_SLOTS_SMALL_NEXUS` |
| Small Ollama | 20 | `ORCH_SLOTS_SMALL_OLLAMA` |
| Tools | 12 in total, 3 kept for each of Linux, Windows, macOS, universal | `ORCH_SLOTS_TOOLS`, `ORCH_SLOTS_TOOLS_PER_OS` |

* Caps can be **lowered**, never raised above these numbers (someone who wants more runs a public gateway). The
  maximum is 117 model slots and 12 tools slots.
* **Swarm slots (Pheonix, 2026-12-01 06:22Z; counting choice O9 answered 06:34Z: entry node = one slot).** In each Nexus pool (big 10, medium 20, small 40), **up to half**
  (5, 10, 20) may be held by **swarm entry nodes**: a Nexus node that has a dynamic sliced model swarm fully connected
  behind it (its swarm peers and their model set, joined through Nexus's own peering). The other half are single Nexus
  nodes. A swarm entry node counts **one slot**; the Dev-Orchestrator talks only to the entry node, and the swarm behind
  it is Nexus's own business (Nexus's internal peering, model sharing and its own STUN use are planned in the Nexus
  plan thread, separate from P2P-AI network traffic). The entry node reports its swarm in its capability record under `nexus.swarm` (the Nexus
  thread's field, ADR-038 E10/E11) so
  the slot board can show it, and its class is measured on the swarm's model like any other node. Until ADR-038 E4 /
  E10 and the Nexus peering work exist, Nexus slots hold single nodes only.
* **Tools slots and several OSes (choice O4, answered 2026-12-01: a place in each OS).** The 12 tools places are 3
  per OS (Linux, Windows, macOS, universal). A node that offers Linux and Windows fills **one place in each** OS it
  offers, so one machine can cover several OSes and the pool may hold fewer than 12 machines. The node's own
  `max_concurrent_jobs` still covers all its places together (two places never double its capacity), and the slot
  board shows places and machines separately. When an OS's 3 places are full, a node offering it takes only its other
  OSes' places; a node with no free place for any of its OSes goes to standby.
* **Slots are leases.** A slot is held while the node heartbeats; a slot with **no work for 30 minutes** while other
  nodes wait for it, or with no heartbeat for 2 minutes, is released and the node is told so. This stops a quiet
  Dev-Orchestrator from holding many nodes for nothing.
* **Standby list (choice O5, answered 2026-12-01).** A node that joins in main-first mode as a standby (its main upstream is elsewhere) is
  put on a **standby list** (up to the same cap per pool) and does not use a slot. It is promoted when a slot frees,
  and the Dev-Orchestrator can send it overflow work while it is free. This keeps caps meaning "nodes I can count on".

## 5. Part D: setup, desktop app and adverts

### 5.1 Node side

| Setting | Values | Default |
|---|---|---|
| `upstreams` (config list) | up to 8 entries: `{kind: gateway | dev-orchestrator, url/advert, pin, trust, weight}` | the one gateway from setup |
| `upstream_mode` | `main-first`, `parallel` | `main-first` (choice O3) |
| `max_upstreams` | 1-8 | 4 |
| `queue_depth`, `queue_wait_s`, `main_idle_s`, `reserve_for_main` | small integers | 2, 20, 30, 1 |
| `help_dev_orchestrators` | `off`, `ask`, `auto` | `off` (opt-in) |
| `separate_node_keys` | true / false | true |

`setup.sh` gains `--also-join auto|<file>` (repeatable), `--upstream-mode main-first|parallel` and
`--help-dev-orchestrators off|ask|auto`. The desktop app's node page gets an **Upstreams** list: the main one on top,
drag to reorder, a mode switch, each upstream's state (working, standby, queued, offline) and a "Find another" button.

### 5.2 Dev-Orchestrator side

`setup.sh --role dev-orchestrator` plus `--slots small-nexus=40,...` (only lower), and a desktop page with the slot
board: each pool's filled / cap, the 3-per-OS view for tools, standby list, and who was refused and why.

### 5.3 Advert fields

A Dev-Orchestrator's signed advert adds `role: "dev-orchestrator"` and `open_slots: {big_nexus, big_ollama,
medium_nexus, medium_ollama, small_nexus, small_ollama, tools: {linux, windows, mac, universal}}` (counts only, no
node names). Gateways' adverts are unchanged. **Every strict advert parser must accept the two new fields before any
Dev-Orchestrator advertises**: the Go gateway and node, and the IDE, TandemForge and Nexus parsers (same catch-up as
ADR-038 E0b for `offers` and `tls_pin_sha256`). Non-Go nodes get only that minimal parser edit (ADR-034, Go-only rule).

## 5a. Part F: the Dev-Orchestrator inside the P2P-AI IDE

Added by Pheonix on 2026-12-01 05:50Z (shortened): build the Dev-Orchestrator **into the P2P-AI IDE**, and let the
IDE user **supply their own sandbox container OSes with bundled toolkits**, using the configurable sandbox options the
P2P-AI desktop setup app already has.

### 5a.1 What exists today (IDE `main`, checked 2026-12-01)

* The IDE is a **client** of gateways (Gateways view, keys in the keychain, account sign-in, public gateway list from
  signed adverts). It runs no gateway or node.
* It has two **local runners** for Run and test and chat runs: the local OS sandbox (`core/src/localbox.rs`, Linux
  namespaces + Landlock + seccomp, Windows AppContainer) and a local Docker/Podman container runner
  (`core/src/container.rs`, pinned UBI 9 images). Both are no-network, throw-away, for this computer only.
* The P2P-AI desktop setup app already configures the sandboxes the Dev-Orchestrator would use: `--gateway-sandbox
  local` (a tools node inside the gateway process), `--linux` image kinds with their toolkits (`base`, `dev-core-*`,
  `dev-web`, `dev-data`, `dev-systems`, `desktop-commander`, `dev-all`), `--universal` (universal-lite Debian 12 image
  with pinned tools), `--windows` / `--windows-auto` (Windows VM) and `--windows-jobs codex-elevated` (Codex sandbox),
  `--engine auto|docker|podman`, `--web` and `--browser`.

### 5a.2 How it works

```mermaid
flowchart LR
  subgraph IDE["P2P-AI IDE (Tauri)"]
    UI["Dev-Orchestrator page<br/>(slot board, my sandboxes)"] --> Core["shared P2P-AI desktop core crate<br/>(options allow-list, argv builder)"]
    Core --> GW["Go gateway sidecar<br/>GATEWAY_ROLE=dev-orchestrator<br/>GATEWAY_SANDBOX=local"]
  end
  GW --> L["Linux runner container<br/>(chosen image kind + toolkits)"]
  GW --> U["universal container"]
  GW --> W["Windows VM or Codex sandbox"]
  GW <--> N["volunteer nodes in slots<br/>(p2preach: STUN, hole punch, relay)"]
  Chat["IDE chat / agent runs / Run and test"] --> GW
```

* **One switch in the IDE:** "Be a Dev-Orchestrator" starts the Go gateway in dev-orchestrator mode as a **sidecar**
  (argument arrays only, owner-only secrets folder, loopback admin port), the same pattern ADR-038 X3 chose for NEXUS
  Desktop. No Rust re-implementation of the gateway (ADR-031 Go-only gateway). The IDE adds it to its Gateways view as
  the active gateway, signed in with the owner's own key.
* **My sandboxes:** the IDE shows the desktop setup app's sandbox options through the **shared desktop core crate and
  setup pages** (one allow-list, one argument builder, so the IDE and the desktop app never drift): which Linux image
  kind (and so which toolkits), universal on/off, Windows VM or Codex, engine, web mode and browser. These run as the
  gateway's own tools node (`GATEWAY_SANDBOX=local`) plus its runner containers, at `private` trust, for the owner only.
* **macOS:** there is no macOS container. A macOS "own sandbox" needs the IDE running on a Mac with a host-OS sandbox,
  which P2P-AI does not have yet (the IDE's local runner also lists macOS as unavailable). Until then macOS places come
  only from volunteer nodes; this is marked as a later phase, not promised.
* **Where tools run:** the owner picks with the existing `--tool-host` setting: `gateway` (own sandboxes only), `any`
  (own first, then slot nodes), or `tools-node`. Own sandboxes are always tried first for the owner's private work,
  because files then never leave the computer.
* **Run and test:** the IDE's two local runners stay as they are. Run and test gains a third choice, "My
  Dev-Orchestrator", which sends the run to the gateway sidecar so it can use the Windows or universal sandboxes too.
* **Own sandboxes are extra (choice O6, answered 2026-12-01):** they never take any of the 12 tools places, which stay
  for volunteer nodes. **The IDE bundles the gateway (choice O7, answered
  2026-12-01):** the Go gateway binary ships in the IDE installers as a sidecar, with the shared desktop core crate and
  sandbox setup pages; one install, no P2P-AI desktop app needed.

### 5a.3 Security of Part F

| Threat | Control | Reference |
|---|---|---|
| Sidecar started with attacker-controlled arguments | Argument arrays from the shared allow-list only, never a shell string; paths chosen in a picker | CWE-78, CWE-88, NIST SI-10 |
| Gateway secrets readable by IDE extensions (Node extension host) | Secrets folder owner-only; never in the environment passed to the extension host (`node_host::ENV_ALLOW` unchanged) | CWE-522, NIST SC-28 |
| Admin port reachable from the network | Loopback only, owner key; the node-facing port is the only outside port, behind p2preach | NIST SC-7, AC-3 |
| Volunteer work landing in the owner's own sandboxes | Own sandboxes are the gateway's private tools node; volunteer nodes never get tool calls into them, and slot nodes never see own-sandbox files | NIST AC-4, CWE-200 |
| Own sandbox escapes | Same hardening as the desktop app (no network unless `--web`, read-only root, no capabilities, own UID; Codex/VM rules of ADR-036) | CIS Docker 5.x, NIST SC-39 |

## 5b. Part G: two routing setups at once

Added by Pheonix on 2026-12-01 06:22Z (shortened): the IDE's Dev-Orchestrator gets routing configuration like
**9router**, by default a 9router-style built-in setup that uses a **locally running Jev-style decision model** for
smart routing, plus **Nexus's own routing** (including passing **mid-prompt** injections to Nexus models that can take
them). Two routing setups run **at the same time**: 9router-style over the **Ollama** nodes, Nexus routing over the
**Nexus** nodes.

### 5b.1 What exists today (checked 2026-12-01)

| Piece | Today |
|---|---|
| Go gateway routing | `GATEWAY_ROUTING_MODE=climb|tiered` (trust tiers), model and capability matching; no combos, fallback chains or token savers. |
| 9Router (github.com/decolua/9Router, MIT, Node.js) | A local OpenAI-compatible proxy: **combos** (ordered model lists, fall to the next on quota or error), subscription/cheap/free tiers, round robin over accounts, **RTK** (compresses tool output such as diffs, grep, ls), Caveman/Ponytail output savers. |
| Nexus routing | NEXUS Desktop's "Router" page (9router-style, **experimental**: combos kept in the browser only, token-saver preview); `nexus-packer` RTK skill deduplication; `nexus-cli tools route`; the middleware spec names Jev/Clef/Liquid d1 as decision engines (spec, not built). |
| Nexus mid-prompt injection | **Built** (MPI plan): `/api/chat` with `"nexus_inject": true`, then `POST /api/nexus/sessions/{id}/inject`. `native` on the Nexus runtime (enters at the next step), `restart` on Ollama (re-prompt, labelled). |
| Jev | TypeSafe's Jev is a **closed commercial** system. Jev-style typed decision models answer typed questions in one forward pass with a probability per option, no generated text. The only open weights found: **pjev-2b** (LoRA on MiniCPM5-2B, from the paper "Our Own Jev"); its licence is **not stated** and a GGUF/Ollama build is not confirmed. |

### 5b.2 How it works

```mermaid
flowchart LR
  P["owner's prompt<br/>(IDE chat, agent run, API)"] --> D{"decision model<br/>(local, one pass)"}
  D -->|ollama pool| R1["Routing setup 1: 9router-style<br/>combos, fallback, tiers, RTK"]
  D -->|nexus pool| R2["Routing setup 2: Nexus<br/>Nexus combos, tool route, mid-prompt"]
  R1 --> O["Ollama nodes in slots"]
  R2 --> N["Nexus nodes and swarm entry nodes"]
```

* **Two setups, one gateway.** The Dev-Orchestrator holds two routing setups side by side: `routing.ollama` (applies
  only to nodes with `model_engine: ollama`) and `routing.nexus` (only to `nexus-proxy` / `nexus-runtime` nodes and swarm
  entry nodes). A combo in one setup can never name a node of the other pool; a third, small **pool picker** rule
  decides which setup a request goes to (by model, by the decision model's answer, or "Nexus first, then Ollama").
* **9router-style setup (default).** Built **in Go inside the gateway** (ADR-031 Go-only gateway; 9Router is credited,
  not copied): combos with ordered fallback (next model on refusal, timeout or no capacity, never after the first
  token), tiers (own nodes, slot nodes, standby nodes), per-combo request and token budgets, RTK-style tool-output
  compression and skill-block deduplication before the prompt leaves the owner's computer.
* **Smart routing with a local decision model.** The gateway asks a small typed-decision model, running on the
  owner's own computer, typed questions such as "which combo: coding / reasoning / chat / vision", "small, medium or
  big class", "needs tools: yes/no". It reads the probabilities; under the confidence line (default 0.9) it falls back
  to the plain combo rules. Prompts sent to it never leave the computer.
* **Decision model sizes (choice O8, answered 2026-12-01 06:35Z).** Default: **pjev-2b**, after its licence is
  checked; plain combo rules until it is installed or if the licence does not allow use. **Optional size variants**
  (smaller and larger Jev-style models, as open weights appear; today only the 2B is open) are listed in the IDE's
  Routing page and the installer but are **not installed unless the owner picks them**; each installed size can be
  **removed** again (files deleted, the router falls back to the next installed size, then to rules). Downloads are
  pinned by SHA-256 and checked before use; no model is fetched without the owner's click.
* **Nexus setup.** The gateway passes Nexus-only request fields (`nexus_inject`, Nexus combo names, tool-route hints)
  **only** to nodes that advertise the matching Nexus feature, and relays mid-prompt injections: the IDE calls the
  gateway's inject route with the session id, the gateway sends a signed `inject` command over the node link to the
  node serving that stream, and the node passes it to its local Nexus proxy. Ollama nodes never get `nexus_inject`;
  for them the existing `restart` mode is used only if the owner allows it, and it is labelled.
* **IDE pages.** "Routing" in the Dev-Orchestrator section: two tabs (Ollama, Nexus) with combo editors, the pool
  picker, the decision model's status and a dry-run box ("where would this prompt go and why"). Settings are saved in
  the gateway's config file (owner-only), not in browser storage.

### 5b.3 Security of Part G

| Threat | Control | Reference |
|---|---|---|
| A combo or rule sends a prompt to a node below its trust level | Routing only chooses among nodes the trust rules already allow; it can narrow, never widen | NIST AC-4 |
| Injection relay used to write into someone else's stream | 128-bit session capability bound to the owner key and the node serving it, signed `inject` command, same caps as Nexus (size, count, restarts) | CWE-639, CWE-400 |
| Decision model output steering requests | Only option probabilities are read (no generated text, no tool calls); unknown option or low confidence falls back to rules | CWE-20, ASVS V5 |
| Prompts leaking through the router | The decision model and RTK run on the owner's computer; nothing goes to a cloud router | CWE-200 |
| Runaway agent loops burning node time | Per-combo request and token budgets, plus the existing per-key limits | NIST SC-5, CWE-770 |

## 5c. Part H: Codex sandboxes on nodes and in the IDE

Added by Pheonix on 2026-12-01 06:22Z (shortened): the IDE should use Codex's open-source sandboxes (Linux, Windows,
macOS) and talk to nodes that offer Codex sandboxes; P2P-AI nodes should add Codex's Linux and macOS sandboxes beside
the Codex Windows sandbox already supported (ADR-036).

### 5c.1 What Codex actually ships (checked 2026-12-01)

Source: openai/codex (Rust, Apache-2.0); a third-party description of its sandboxing
(mintlify.com/openai/codex/architecture/sandboxing) and our own ADR-036 work on tag `rust-v0.172.0`.

| OS | Mechanism | Standalone program? |
|---|---|---|
| Windows | Restricted tokens, process isolation (`codex-windows-sandbox`); **already used** by our helper `p2p-winbox-codex.exe` (ADR-036) | Our own pinned helper |
| Linux | Landlock + mount namespaces, or vendored **bubblewrap** behind a feature switch; seccomp network filter after `no_new_privs`; `--unshare-net` when the network is off | **Yes**: crate `codex-linux-sandbox` builds a `codex-linux-sandbox` executable |
| macOS | **Seatbelt** through `/usr/bin/sandbox-exec` with profiles made at run time | **No** standalone program; only `codex sandbox macos` inside the full CLI |

All modes keep `.git` read-only; Codex also strips `LD_PRELOAD` / `DYLD_*` and turns off core dumps and ptrace.
Apple marks `sandbox-exec` as deprecated, though Codex and others still rely on it; that is a known risk.

### 5c.2 How it works

* **Both ways (choice O10, answered 2026-12-01 06:35Z: "A and B").** Default: extend the ADR-036 approach: a helper built from Codex's
  crates at a pinned tag, with our own lockfile, for Linux (`p2p-codexbox-linux`, wrapping `codex-linux-sandbox`) and
  macOS (`p2p-codexbox-macos`, our small program around Codex's Seatbelt policy code). The Go node runs it with
  argument arrays, like the Windows helper. **Also supported, opt-in:** an installed Codex CLI (`codex sandbox linux`,
  `codex sandbox macos`) chosen in settings as `codex_source: helper | installed`. The installed CLI is found by an
  absolute path the owner picks (never a PATH lookup), its version is shown and checked against a tested range, it
  must pass the same startup self-test, and it is labelled "your Codex install (not pinned)" because it changes on
  its own schedule. If it fails the check, the pinned helper is used, or the backend is not offered.
* **Go node backends.** New host-OS backends `codex-linux` and `codex-macos` beside `codex-elevated` /
  `codex-restricted`. Same rules as ADR-036: host-OS sandboxes are weaker than a container or VM, so they are off
  unless the owner turns them on, never get gateway code in restricted mode, network off unless `--web`, and the
  gateway's flow settings can refuse them. **macOS gets its first real sandbox**, which also unblocks phase M8 (a
  macOS own sandbox in the IDE) and lets macOS nodes fill the macOS tools places.
* **Advert.** `offers.sandbox` gains `backends: ["codex-linux", "codex-macos", "codex-elevated", "vm", "container",
  ...]` and `os: [...]` so the Dev-Orchestrator and the IDE can see Codex-backed tool nodes (parser catch-up in M0).
* **IDE, local.** Run and test gains "Codex sandbox on this computer" (Linux, Windows or macOS, whichever this
  computer is), using the same pinned helper shipped in the IDE installer. The existing local OS sandbox and container
  runners stay.
* **IDE, remote.** Through the Dev-Orchestrator (or any gateway), Run and test and agent runs can ask for "a node
  with a Codex sandbox on OS X"; the gateway routes the tool call to a node whose advert lists that backend, at the
  run's trust level.

### 5c.3 Security of Part H

| Threat | Control | Reference |
|---|---|---|
| Weaker isolation than containers | Off by default, owner opt-in per backend, flow settings can refuse host-OS backends, network off, `.git` read-only | NIST SC-39, AC-6 |
| Supply chain of the Codex crates | Pinned tag and commit, own `Cargo.lock`, unchanged copies with a header, OSV scan per bump (as ADR-036) | NIST SSDF PS.3, SR-3 |
| Deprecated `sandbox-exec` on macOS | Labelled experimental; a startup self-test must confirm a write outside the project and a network connect are refused, else the backend is not offered | CWE-693 |
| Fake `backends` claims in adverts | The gateway probes the backend once after attach (a confined test run) before routing to it | CWE-345 |

## 6. How it is secure

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| A node overloaded by several upstreams (DoS) | One executor limit for all; bounded per-upstream queue with a wait limit; refuse at once when full; model-load guard | NIST SC-5, CWE-400, CWE-770 |
| One upstream reads another's files or prompts (information disclosure) | Per-upstream work copies, sandboxes and caches; per-upstream trust; logs carry ids, not prompts | NIST AC-4, SC-4, CWE-200 |
| Upstreams link a volunteer's activity across gateways (privacy) | Separate node key per upstream by default | NIST AC-21, CWE-359 |
| Fake Dev-Orchestrator adverts (spoofing) | Signed adverts, TLS pin inside the signed advert, the same verifier as P4; directories rate-limit and verify before listing | NIST SC-23, IA-3, CWE-345 |
| Fake node class claims (a 7B node grabs a 600B slot) | Class measured from `model_info`, digest check and a timed check prompt; failures block that node key | CWE-345, NIST SI-10 |
| Slot hogging by a Dev-Orchestrator (keeps many nodes idle) | Hard caps that can only go down; lease release after 30 min idle while others wait; one Dev-Orchestrator per account in the directories (choice O5); nodes opt in and cap their own upstreams | NIST AC-6, SC-5, CWE-770 |
| Slot hogging by nodes (join, sit, never answer) | Heartbeat lease, busy refusals counted; a node that refuses most work is moved to standby | CWE-400 |
| Many Dev-Orchestrators from one person (Sybil) | Directory listing needs a signed-in account (ADR-030) and is rate-limited per account and per IP; nodes can require "account-verified only" | NIST IA-2, AC-7 |
| A Dev-Orchestrator used as a hidden public gateway (abuse of volunteers) | Owner-only keys enforced in the mode, federation and public client access cannot be switched on, per-owner rate limits; nodes see `role` and can refuse | NIST AC-3, AC-6 |
| Relay of a container node used to reach the internet | Relay allows only the owner's exact upstream list, each pinned | NIST SC-7, CWE-918 |
| Malformed advert fields crash old parsers | Parsers accept the fields first (phase M0), strict shapes and size caps | CWE-20 |

Writing to these standards does not by itself make a deployment compliant; formal compliance needs an assessment.

## 7. Phases

| Phase | What | Repos | Needs |
|---|---|---|---|
| M0 | Spec: advert `role`, `open_slots`, `offers.sandbox_os` (strict shapes, shared vectors); parser catch-up in the reference, Go gateway (hub choice skips dev-orchestrators), Go node (auto-join skips them), deprecated nodes (minimal), IDE, TandemForge, Nexus. Capability and heartbeat fields (`available_slots`, `queued`, `standby`, `sandbox_backends`) are specified with the phase that uses them (M1, M11). **Built 2026-12-01** (P2P-AI, then IDE/TF/Nexus PRs) | P2P-AI, IDE, TF, nexus-engine | O1-O5 |
| M1 | Go node: several sessions, upstream scheduler (main-first and parallel), bounded queues, model-load guard, per-upstream copies, keys and trust. Split: **M1a** scheduler, config keys, executor wiring, heartbeat `available_slots` / `queued` / `standby` (**built 2026-12-01**, [multi-upstream-nodes.md](multi-upstream-nodes.md)); **M1b** one session per upstream (own key, pin, trust and work copies; `upstreams`, `help_dev_orchestrators`; **built 2026-12-02**); **M1c** setup flags `--also-join` (join files checked by `p2pnode --join-check`, or `auto`), `--upstream-mode`, `--help-dev-orchestrators`, `upstreams_file`, overlay `compose.upstreams.yml` (**built 2026-12-02**, EXPERIMENTAL) | P2P-AI | M0 |
| M2 | Go gateway: reads `available_slots` / `standby`, does not count standby nodes as capacity; relay with an exact pinned list. **Built 2026-12-06** (`upstream_load.go`, [multi-upstream-nodes.md](multi-upstream-nodes.md)); the exact pinned relay list shipped with M1c (`P2P_RELAY_TARGETS`) | P2P-AI | M1 |
| M3 | Dev-Orchestrator mode in the Go gateway: owner-only, slot pools, class measurement, leases, standby list, advert, p2preach reach. Split: **M3a** role, lock-down, lower-only caps (`GATEWAY_ORCH_SLOTS_*`), advert `role` / `open_slots` (**built 2026-12-06**, [dev-orchestrator.md](dev-orchestrator.md)); **M3b** slot enrollment by claimed class and engine, tools places per OS, refusals; **M3c** class measurement (`model_info`, digest, timed check prompt, key block on mismatch); **M3d** leases (2 min heartbeat, 30 min idle while others wait), standby list and promotion (**M3b-M3d built 2026-12-06**; the p2preach reach defaults move to the M4 setup) | P2P-AI | M2 |
| M4 | Setup and desktop: `--also-join`, `--upstream-mode`, `--help-dev-orchestrators`, `--role dev-orchestrator`, Upstreams page, slot board (**built 2026-12-07**: `--role dev-orchestrator` / `--dev-orchestrator`, `--slots`, join-file `role` and slot invitations, `--also-join` for Dev-Orchestrators, desktop switch, slot board and Upstreams panel, node status `upstreams`; reach is role gateway's: public STUN by default, `--relay` / `--rendezvous` behind NAT; [dev-orchestrator.md](dev-orchestrator.md) section 2.6) | P2P-AI | M3 |
| M5 | Directory and master listing of Dev-Orchestrators with account and rate limits (**built 2026-12-07**: the per-person caps came with NR-16/NR-17; M5 adds that a Dev-Orchestrator advert needs a signed-in operator (`DIRECTORY_ORCH_WITHOUT_OPERATOR`, default refuse), the `operator_verified` list on `GET /v1/adverts`, the node pick `p2pnode --join-pick-orch` and `setup.sh --also-join auto-orch`; same change in the master registry; [dev-orchestrator.md](dev-orchestrator.md) section 2.7) | P2P-AI, the private master repository | M3 |
| M6 | Big Nexus slots hold swarms (with ADR-038 E4 / E10) (**built 2026-12-07**: swarm half of each Nexus pool, advert `swarm_*` counts and board; E10 grants (PR 701) take only slot nodes holding a measured swarm place; [dev-orchestrator.md](dev-orchestrator.md) section 2.11) | P2P-AI, nexus-engine | ADR-038 E4, E10 |
| M7 | IDE: Dev-Orchestrator switch, Go gateway sidecar, shared core crate and sandbox setup pages, "My sandboxes", slot board, Run and test "My Dev-Orchestrator" | P2P-AI-IDE, P2P-AI | M3, M4, O6, O7 (shares the core crate work of ADR-038 E6) |
| M8 | macOS own sandbox in the IDE (through the Codex macOS backend of M11) | P2P-AI-IDE | M11 |
| M9 | Routing: two setups in the Go gateway (`routing.ollama` 9router-style combos, fallback, tiers, RTK; `routing.nexus` with Nexus fields and the mid-prompt relay), IDE Routing pages and dry-run. **Gateway + Go node built 2026-12-07** ([routing setup](gateway-routing-setup.md)); IDE pages wait for M7 | P2P-AI, P2P-AI-IDE | M3, M7 |
| M10 | Smart routing with the local decision model (choice O8), confidence fallback. **Gateway built 2026-12-07** (`picker.mode: decision`) | P2P-AI, P2P-AI-IDE | M9, O8 |
| M11 | Codex Linux and macOS helpers (choice O10), Go node backends `codex-linux` / `codex-macos`, advert `backends`, gateway probe. **Linux built 2026-12-07** ([codex-linux-sandbox.md](codex-linux-sandbox.md)); codex-macos waits for a Mac; installed-CLI opt-in (`P2P_SANDBOX_CODEX_CLI`) **built 2026-12-12** | P2P-AI | M0, O10 |
| M12 | IDE: "Codex sandbox on this computer" runner, and Run and test / agent runs on nodes with a chosen Codex backend | P2P-AI-IDE | M7, M11 |

Tests run only on Pheonix's PC (no GitHub Actions), short rounds: two loopback gateways and one node (main-first,
parallel, overload with queue full, main offline, model-load guard), a Dev-Orchestrator with fake class claims and a
full tools pool, and the relay list. Records go to `HistoryTest/`. PRs merge in PR-number order.

## 8. Decisions for the maintainer

| # | Question | Recommended | Other options |
|---|---|---|---|
| O1 | How should the Dev-Orchestrator be built? | **Answered 2026-12-01 05:47Z:** a mode of the Go gateway (owner-only, slot enrollment), reusing what already passed PC runs | A separate small Go program |
| O2 | Where are the model class lines? | **Answered 2026-12-01 05:47Z:** small under 30B, medium 30B to under 600B, big 600B+ or Nexus stage/swarm nodes | Small up to 14B, medium 14B-200B, big over 200B |
| O3 | Default for nodes with several upstreams? | **Answered 2026-12-01 05:48Z:** main first, others on standby (both modes available) | Parallel by default |
| O4 | How does a Linux + Windows tool node count? | **Answered 2026-12-01 05:48Z:** it fills a place in each OS it offers (node capacity counted once) | One slot, counted toward the OS that needs it |
| O6 | Do the owner's own sandboxes in the IDE take tools places? | **Answered 2026-12-01 05:53Z:** outside the caps: own sandboxes are extra and private; the 12 places stay for volunteer nodes | Own sandboxes fill their OS's places first, so fewer volunteers are taken |
| O7 | How does the IDE carry the Dev-Orchestrator? | **Answered 2026-12-01 05:54Z:** bundle the Go gateway as a sidecar plus the shared desktop core crate and sandbox pages (one install) | The IDE drives the P2P-AI desktop app when it is installed (two apps) |
| O8 | Which local model does smart routing use? | **Answered 2026-12-01 06:35Z:** pjev-2b, plus optional size variants installed only on request and removable; (open Jev-style 2B) after a licence check, run locally; plain combo rules until it is installed or if the licence fails | A small general model (for example qwen2.5 1.5B) asked to classify; or no default model, the owner picks one |
| O9 | How does a swarm count in the Nexus slots? | **Answered 2026-12-01 06:34Z:** the swarm's entry node takes one slot; up to half of each Nexus pool may be swarm entry nodes | Every swarm member takes its own slot |
| O10 | How do nodes and the IDE get Codex's Linux and macOS sandboxes? | **Answered 2026-12-01 06:35Z: both.** Our own pinned helpers built from Codex's crates (as for Windows, ADR-036) | Use an installed Codex CLI (`codex sandbox linux/macos`), which changes every week |
| O5 | Who can advertise a Dev-Orchestrator? | **Answered 2026-12-01 05:48Z:** signed-in account (ADR-030), one per account, standby nodes on a separate list, idle slots released after 30 min | Anyone with a signing key |

## 9. Dependencies, limitations, troubleshooting, test evidence

* **Dependencies:** none new in this docs change. Planned (to be pinned and OSV-checked when built): Codex crates at
  a pinned tag (Apache-2.0) for M11; the decision model's weights (licence to be checked, O8) for M10. 9Router (MIT) is
  credited as the inspiration for Part G; no code is copied.
  Everything else uses the Go standard library and code already in the repository (p2preach,
  the advert verifier, the executor). CVE check: not applicable for this docs-only change.
* **Limitations:** big Nexus swarms wait for ADR-038 E4 / E10; a node's measured class can change when its owner
  removes a model (it is re-measured at each lease renewal); a node on standby gives no promise of speed.
* **Troubleshooting (planned):** "standby" on the Upstreams page means the main upstream is busy or recently active;
  `resource_exhausted` from a node with several upstreams means its queue was full; "class refused" on the slot board
  means the measured model did not match the claim.
* **Test evidence:**
  * **M0** (advert schema, shared vectors, parser catch-up): cloud [protocol `2026-12-01_082827Z_protocol_ec1fbbb`](../../HistoryTest/runs/2026-12-01_082827Z_protocol_ec1fbbb/RUN.md) (111/111 pass), [gateway `2026-12-01_082909Z_gateway_ec1fbbb`](../../HistoryTest/runs/2026-12-01_082909Z_gateway_ec1fbbb/RUN.md), [node-go `2026-12-01_083153Z_node-go_ec1fbbb`](../../HistoryTest/runs/2026-12-01_083153Z_node-go_ec1fbbb/RUN.md), and Windows PC `local-ci` [`2026-12-01_152405Z_local-ci_08dd58a`](../../HistoryTest/runs/2026-12-01_152405Z_local-ci_08dd58a/RUN.md) (4/4 pass).
  * **M1a** (node upstream scheduler, bounded queues, model-load guard, heartbeat fields): cloud [`2026-12-02_000001Z_node-go_4a9ddce`](../../HistoryTest/runs/2026-12-02_000001Z_node-go_4a9ddce/RUN.md) (33 pass) and [`2026-12-02_000005Z_node-go_4a9ddce`](../../HistoryTest/runs/2026-12-02_000005Z_node-go_4a9ddce/RUN.md) (12 packages pass); Windows PC `local-ci` [`2026-12-02_000904Z_local-ci_0ffec26`](../../HistoryTest/runs/2026-12-02_000904Z_local-ci_0ffec26/RUN.md) + rerun [`2026-12-02_001430Z_local-ci_0ffec26`](../../HistoryTest/runs/2026-12-02_001430Z_local-ci_0ffec26/RUN.md) (all 4 PC checks pass).
  * **M1b** (one session per upstream, per-upstream keys/pins/trust/work copies, `help_dev_orchestrators`): cloud [`2026-12-02_005232Z_node-go_75c3a9e`](../../HistoryTest/runs/2026-12-02_005232Z_node-go_75c3a9e/RUN.md) (63/63 pass, `-race -count=3`), [`2026-12-02_005234Z_node-go_75c3a9e`](../../HistoryTest/runs/2026-12-02_005234Z_node-go_75c3a9e/RUN.md) (12 packages pass, `go vet` clean), and post-merge full suite [`2026-12-02_033436Z_node-go_3452118`](../../HistoryTest/runs/2026-12-02_033436Z_node-go_3452118/RUN.md). Further PC runs for M1c–M12 will be linked here as they happen.
