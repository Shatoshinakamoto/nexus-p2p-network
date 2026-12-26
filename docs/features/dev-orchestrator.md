# Dev-Orchestrator mode of the Go gateway

ADR-039 phase M3 ([plan](multi-upstream-dev-orchestrators-plan.md), Part B and C). **M3a built 2026-12-06** (the
mode, its lock-down, the slot caps and the advert). **M3b-M3d built 2026-12-06** (slot enrollment, class measurement,
leases and the standby list). **M4 built 2026-12-07** (`setup.sh --role dev-orchestrator`, `--slots`, slot
invitations, the desktop switch, slot board and Upstreams list; section 2.6). Status: **EXPERIMENTAL**.

## 1. Overview

A **Dev-Orchestrator** is one developer's own hub. It gathers nodes that opted in to help Dev-Orchestrators into
capped slot pools and serves only its owner (their IDE, TandemForge, scripts and agents). It is the Go gateway with
`GATEWAY_ROLE=dev-orchestrator`, so node sign-in, signed commands, routing, tool loops and p2preach all work as on a
gateway. What changes is who may use it, how nodes get in, and how many it may hold.

## 2. How it works

### 2.1 The mode and its lock-down (M3a)

- **Role switch.** `GATEWAY_ROLE` is `gateway` (default) or `dev-orchestrator`. Any other value stops the start.
- **Lock-down at start.** In this mode the gateway refuses to start when any of these is set, because each would let
  other people use the hub:

  | Setting | Must be |
  |---|---|
  | `GATEWAY_FEDERATION` | `off` (no federation member) |
  | `GATEWAY_FEDERATION_HUB` | `off` (no federation hub) |
  | `GATEWAY_MASTER` | `off` (not shared with the master gateway) |
  | `GATEWAY_DISCOVERY_HUB_URL` | empty (no hub offered in the advert) |
  | `GATEWAY_DISCOVERY_CLIENT_ACCESS` | `off` (no public client access) |
  | `GATEWAY_NODE_OPEN_ENROLLMENT` | `false` (nodes come in through slots, not open enrollment) |
  | `GATEWAY_DISCOVERY_ENROLLMENT` | not `open` |

- **Slot caps.** Eight `GATEWAY_ORCH_SLOTS_*` settings cap the pools at Pheonix's numbers (section 4.2 of the plan).
  They can only be **lowered**.
- **Advert.** With `GATEWAY_DISCOVERY_ADVERTISE=on`, the signed advert adds `role: "dev-orchestrator"` and
  `open_slots`: the places still free per pool, swarm entry places and tools places per OS. Every strict advert parser
  already accepts these fields (ADR-039 M0). A plain gateway's advert is unchanged. Go nodes only consider a
  Dev-Orchestrator when their owner set `help_dev_orchestrators` (M1b).

### 2.2 Slot enrollment (M3b)

Two kinds of node attach to a Dev-Orchestrator:

- **Owner nodes** present the enrollment token, as on any gateway. They are outside the slots and are not counted,
  like the owner's own sandboxes (choice O6).
- **Slot nodes** sign in **without** the token. Their `hello` is admitted while the tokenless sessions stay under
  twice the sum of all places (every place plus a full standby list), and the per-address and per-range daily limits
  of open enrollment still apply. A slot node is always at **public** trust.

**Nobody configures a class.** A Go node reads each loaded model's parameter count from its own backend (`/api/show`,
cached by digest; `P2P-AI-Nodes/Go/internal/node/model_class.go`) and reports it as `params_b` on every `loaded` entry,
plus `model_class: {model, params_b, class}` in its capabilities. It logs its class once whenever it changes
(`node: model class medium (qwen2.5:32b, 32.8B parameters), measured from the backend`). The heartbeat uses the cache
only, so a slow backend never delays it.

When a slot node sends its capabilities, the gateway reads its **claim**:

| Claim | Read from |
|---|---|
| Model | The biggest model the node lists that the operator catalog allows, by the size the node reports (`params_b`), else the size in its name (`qwen3:235b` = 235B) |
| Class | big = 600B or more, medium = 30B to under 600B, small = under 30B (choice O2); a model with neither size counts as small until measured |
| Engine | `model_engine` `nexus-proxy` or `nexus-runtime` = Nexus, anything else = Ollama |
| Tools OS | The sandbox runner's OS: `linux`, `windows`, `darwin` = `mac`, or `universal` for the universal sandbox |

The node then gets a place in its model pool (`<class>_<engine>`) and one tools place for each OS it offers (choice
O4), while they are free. The tools places are capped per OS (`TOOLS_PER_OS`) and in total (`TOOLS`). A node in role
`both` can hold a model place and tools places. With no free place it goes to the **standby list** of its pool (up to
the pool's cap); with no room there, its capabilities get `503 no free slot for this node's class` (retry after 300 s)
and its session ends. A node with no catalog model and no sandbox gets `403`.

A standby node keeps **no tool record** (no sandbox, web or compose runner, no workspace record), so no code is sent
to it. Its model work is **overflow only**: the scheduler ranks it after every slot holder.

### 2.3 Class measurement (M3c)

A model place is not used until the class is measured. Once the node is routed, the gateway (at most 4 at a time):

1. sends a signed `model_info` command for the digest the node lists and reads the parameter count
   (`general.parameter_count`, else `details.parameter_size`);
2. for an Ollama node, checks that the memory it reports (all GPU memory plus RAM) can hold the model at 4 bits
   (0.5 GB per billion parameters); Nexus nodes may slice a model over a swarm and are not held to this;
3. sends a short check prompt ("Reply with the single word: ready") that must answer within 120 seconds.

| Outcome | What happens |
|---|---|
| Passed, same class | The model place is used; the node gets model work |
| Passed, bigger class than claimed | The node moves to the bigger pool (or its standby list, or is refused when both are full) |
| Smaller class than claimed | Session ended, key **blocked** until the gateway restarts |
| Memory too small for the model | Session ended, key **blocked** until the gateway restarts |
| No `model_info_v1`, no answer, digest not served, check prompt failed or too slow | Session ended, key waits a 10-minute cool-down |

A blocked key's `hello` gets `403 node key blocked by this Dev-Orchestrator`. A node that changes its model or sandbox
is placed and measured again.

### 2.4 Leases and the standby list (M3d)

The maintenance loop (every `GATEWAY_REBALANCE_INTERVAL_SEC`) runs the leases:

| Rule | Effect |
|---|---|
| No heartbeat (or other signed request) for 2 minutes, no job running | Places freed, session ended; the node signs in again |
| No work for 30 minutes while a node waits for the same pool | The holder goes to the back of the standby list; the node that waited longest takes the place |
| Reporting standby for its main upstream (M2) for 2 minutes while a node waits | Same as above |
| A place is free | Standby nodes are promoted, oldest first, skipping ones whose main upstream keeps them busy |

Every heartbeat answer to a slot node carries `orchestrator_slot: {state, pool, tools}` with state `held`,
`measuring` or `standby`, so the node knows where it stands. Nodes that do not know the field ignore it.

```mermaid
flowchart TD
  H[tokenless hello] -->|blocked key| R1[403]
  H -->|sessions at cap| R2[503 retry 60]
  H --> C[capabilities: claim class, engine, OS]
  C -->|free place| P[held: measuring]
  C -->|pool full, standby room| S[standby: overflow work only, no tools]
  C -->|both full| R3[503 retry 300, session ends]
  P --> M{model_info + memory + check prompt}
  S --> M
  M -->|over-claim or memory too small| B[key blocked]
  M -->|other failure| CD[10 min cool-down]
  M -->|pass| W[model work]
  W -->|30 min idle / main upstream busy while others wait| S
  S -->|place frees| P
  W -->|2 min silent| E[session ends]
```

### 2.5 The slot board

`GET /v1/admin/orchestrator/slots` (admin key) returns the caps, the places used, the advert's `open_slots`, each slot
node (peer id, the node's own name labelled as a claim, state, pool and tools places held, claimed pool and size,
measured size, since, last work), the last 32 refusals and releases with their reasons, and the number of blocked
keys. It is `404` on a plain gateway. The desktop slot board (M4) reads it.

### 2.6 Setup, join files and the desktop app (M4)

- **Setup.** `setup.sh --role dev-orchestrator` (or `--role gateway --dev-orchestrator`, which is what the desktop
  app's *Dev-Orchestrator* switch passes) writes a gateway-only setup: no node container, `GATEWAY_ROLE`, the eight
  `GATEWAY_ORCH_SLOTS_*` caps, `P2P_GATEWAY_ROLE` for the app, the node port open, approval off. `--slots
  POOL=N,...` (pools `big-nexus`, `big-ollama`, `medium-nexus`, `medium-ollama`, `small-nexus`, `small-ollama`,
  `tools`, `tools-per-os`) lowers caps; setup refuses a raised cap, an unknown or repeated pool and more than 8
  entries. `--open-enrollment`, `--master on`, `--website` and `--accounts-homes` are refused, as the gateway refuses
  them at start. Reach is the same as role gateway: public STUN by default (ADR-037), and `--relay` /
  `--rendezvous` for a hub behind NAT (ADR-026).
- **Why approval is off.** A slot node waiting for approval would hold a place without working. A Dev-Orchestrator's
  gate is measurement, the caps, the leases and the block list instead, and slot nodes are always public trust.
  The owner's own nodes join with an owner file that carries the token and sit outside the slots.
- **Join files.** The join file (`p2p-join/1`) has an optional `role`: `gateway` (default) or `dev-orchestrator`.
  A Dev-Orchestrator setup writes two kinds: an **owner file** (with the token, for the owner's own machines) and a
  **slot invitation** (no `enroll_token`, for helpers). Only a `dev-orchestrator` file may leave the token out. The
  desktop app never imports a Dev-Orchestrator file as a node's main gateway; a node adds it with
  `setup.sh --also-join FILE --help-dev-orchestrators ask|auto` (kind `dev-orchestrator` in `upstreams.json`).
- **Desktop app.** Gateway view, Nodes page: a *Slot invitation (no token)* box next to *Write join file*, and the
  **Dev-Orchestrator slots** panel (pools used of cap, tools places per OS, every slot node with state,
  place, claimed and measured size, recent refusals, blocked keys). Node view, Models page: an **Upstreams** panel
  (each gateway or Dev-Orchestrator the node serves, online, running, queued, free, standby, and the mode), read
  from the node's loopback `/status` (`upstream_mode`, `upstreams`).

### 2.7 Listing and finding Dev-Orchestrators (M5)

- **Listing needs a signed-in person.** A directory or the master registry lists a Dev-Orchestrator advert only when it
  comes with a valid operator token (`X-P2P-Operator`, scope `operate`,
  [operator-identity-and-limits.md](operator-identity-and-limits.md)); without one the answer is 401
  `operator_required`. One person holds at most `DIRECTORY_MAX_ORCH_PER_OPERATOR` (1) Dev-Orchestrators (ADR-039 O5).
  `DIRECTORY_ORCH_WITHOUT_OPERATOR=allow` lifts this for a private network or a test only (**INSECURE, DEV ONLY**).
  Plain gateways are unchanged.
- **The verified list.** `GET /v1/adverts` answers `{"adverts": [...], "operator_verified": [ids]}`: the advert ids
  (40 hex) that this directory saw published with a valid operator token. It never names the person (CWE-359). It is
  the directory's own statement, not signed. The master registry also serves the same ids signed (section 2.9); a
  node with `master_root_keys` trusts only that.
- **The node pick.** With `help_dev_orchestrators: "auto"` a Go node can look for a hub: `p2pnode --join-pick-orch`
  keeps only signed `dev-orchestrator` adverts that a directory names as verified (unless
  `help_dev_allow_unverified`, which needs `auto` too), that have an open place this node fits (`open_slots`: tools
  places for role tools, model places for role models, either for role both; swarm places are ignored), and that
  answer the signed probe; the fastest wins. It prints the `--join-pick` lines plus `role=dev-orchestrator`.
- **Setup.** `setup.sh --role node --also-join auto-orch --directories URL --help-dev-orchestrators auto` adds that
  hub as an extra upstream of kind `dev-orchestrator`, with no token (a slot node). Setup refuses `auto-orch` without
  `--help-dev-orchestrators auto`, a pick that does not name the role, and a plain `auto` pick that does.

### 2.8 Blocks that outlive a restart; unblock and release (follow-up, 2026-12-07)

- **Kept blocks.** With `GATEWAY_ORCH_BLOCKS_FILE` (the volunteer setup sets `/data/orchestrator-blocks.json`) the
  hub writes its live blocks to an owner-only file after every change (temp file, fsync, rename) and reads them at
  start. An over-claim block now lasts until the owner lifts it; a cool-down still ends after 10 minutes. A malformed
  file stops the start, so blocks are never silently forgotten. Empty setting = memory only, as before.
- **Unblock.** `POST /v1/admin/orchestrator/slots/unblock {"peer_id": "<40 hex>"}` lifts a block (404 when the key
  is not blocked). The board's new `blocked` list shows each blocked key (newest first, at most 100) with its reason
  and `until` (empty = until unblocked).
- **Release.** `POST /v1/admin/orchestrator/slots/release {"peer_id": ...}` frees a slot node's place for a waiting
  node, ends its session and holds the key back for the 10-minute cool-down so it does not take the place straight
  back (404 when the node is not on the board).
- Both need the full admin key (scoped observe/propose keys are refused), are logged with the peer id and appear on
  the board under `recent` ("unblocked by the owner", "released by the owner").
- **Desktop app.** The slot board panel has **Release** (asks once more) on each slot node and **Unblock** on each
  blocked key.

### 2.9 The master-signed verified list (follow-up, 2026-12-07)

- **Registry.** The master registry (the private master repository, with its online key `REGISTRY_ONLINE_KEY_FILE`) serves
  `GET /v1/adverts/verified`: the same advert ids as `operator_verified`, as a master-signed list of kind
  `verified_adverts_list` in the format of `/v1/stuns` and `/v1/gateways` (online key certified by the offline root
  key for at most 120 days; the list lives one hour). Without an online key the route answers 503, never an unsigned
  list.
- **Node.** A Go node with `master_root_keys` (one root public key, or two during a rotation) counts a hub as
  account-verified only when a configured directory serves a valid signed list naming it
  (`P2P-AI-Nodes/Go/internal/node/master_list.go`). The unsigned `operator_verified` field is then not read at all. A
  directory without the signed list (for example the public `decentralized/directory`) verifies nobody for that node.
  Discovery entries carry `master_signed: true` when the verification came from the signed list. Without the setting
  the M5 behaviour stays (the directory's own word).
- **Setup.** `setup.sh --master-root-keys K[,K]` puts the keys into the `--also-join auto-orch` pick config and into
  `.env` as `P2P_MASTER_ROOT_KEYS` (which the desktop already reads for the P2P-AI-Stuns list).
- **Keys.** Until the master goes live (ADR-032 phase 6) no release builds in a root key; the setting is empty and
  nodes keep the M5 behaviour.

```mermaid
sequenceDiagram
  participant N as Go node (master_root_keys)
  participant R as Master registry
  N->>R: GET /v1/adverts (signed adverts, operator_verified ignored)
  N->>R: GET /v1/adverts/verified
  R-->>N: {list: verified_adverts_list, sig (online key), cert, cert_sig (root key)}
  N->>N: root key -> cert -> online key -> list, kind, 1 h life, 40-hex ids
  N->>N: pick only hubs in the signed list, with a place, answering the probe
```

### 2.10 Hubs behind NAT as extra upstreams (follow-up, 2026-12-07)

A developer's hub at home usually has no open port: it reaches the network through relays (`--relay`) or by hole
punching (`--rendezvous`, ADR-026). Helpers that already serve another gateway can now serve such a hub too.

- **Gateway relay.** `p2pegress` (mode gateway) reads `P2P_EGRESS_REACH_EXTRA`: up to 7 entries
  `GATEWAY_ID|RELAYS|RENDEZVOUS`, `;` between them. A CONNECT target `<id>.reach.p2p-ai.invalid:PORT` uses that id's
  own dialer (its relays first, then a punched QUIC path through its rendezvous, the same in-process reach code as the
  main gateway, PRs 672, 683 and 688); other relay names use `P2P_EGRESS_REACH_RELAYS` as before. The target must still
  be in `P2P_EGRESS_GATEWAY_TARGETS`. STUN servers, the punch switch and the relay CA are shared.
- **Setup.** `--also-join FILE|auto|auto-orch` accepts a relay-name hub with its relays and rendezvous (from the join
  file or the signed advert), re-checks every URL, adds the relay name to `P2P_RELAY_TARGETS` and writes
  `P2P_RELAY_REACH_EXTRA`. A main gateway behind NAT can now be combined with extra upstreams. A hub reached by
  rendezvous only needs STUN servers (the default public set; refused with `--stun off`). The picks
  (`p2pnode --join-pick`, `--join-pick-orch`) get `--join-pick-punch` when STUN servers are set, otherwise they skip
  punch-only hubs.
- **Node.** Unchanged: each upstream still goes through `gateway_proxy` (the gateway relay), with its own TLS, pin and
  node key end to end, so a relay or rendezvous sees ciphertext only.

```mermaid
flowchart LR
  N[node] -->|CONNECT id1.reach...| R[gateway relay p2pegress]
  N -->|CONNECT id2.reach...| R
  R -->|id1: its relays / punch| H1[main gateway behind NAT]
  R -->|id2: its own relays / punch| H2[Dev-Orchestrator at home]
```

### 2.11 Swarm places in the Nexus pools (M6 groundwork, 2026-12-07)

Choice O9 lets up to half of each Nexus pool (big, medium, small) hold swarm-capable nodes, so a hub can later run a
model sliced across several of its own slot nodes (ADR-038 E10, [nexus-swarm-grants.md](nexus-swarm-grants.md)).
The hub books swarm places and signs grants only for nodes that hold one.

- **Who counts as swarm-capable.** A slot node whose claim is a Nexus model and whose capabilities carry a confirmed
  native lane (`nexus_native.profile_version` 1 and an engine version, as in NR-8) plus
  `nexus_native.swarm = {key: 64 lowercase hex, inference: true}`. The node sends that record only when its owner set
  `nexus_swarm_grants: true`. An Ollama node never counts, whatever its record says.
- **The swarm half.** When the node takes its pool place, it also takes a swarm place while fewer than `cap / 2` swarm
  places are used in that pool (big 10 gives 5, medium 20 gives 10, small 40 gives 20; a pool of 1 has none). Every
  member holds its own pool place, so swarm places never add capacity beyond the pool cap. When the half is full the
  node still holds its place as a single node, and it gets a swarm place the next time it is placed after one frees.
- **Advert and board.** `open_slots.swarm_big|swarm_medium|swarm_small` now count down as swarm places fill.
  `GET /v1/admin/orchestrator/slots` shows `swarm` (holds a swarm place) and `claimed_swarm` (offered one) per node.
- **Grants (E10, PR 701).** With `GATEWAY_NEXUS_SWARM=on` (inference, `POST /v1/nexus/swarm`) or
  `GATEWAY_NEXUS_TRAINING_GRANTS=on` (training topics), a Dev-Orchestrator puts a tokenless slot node into a grant only
  while it holds a measured pool place **and** a swarm place. Nodes on standby, still being measured or outside the
  swarm half are left out. The owner's own token nodes follow the E10 rules alone. Swarm records are read with the
  same strict parser as the grant path (`grants_v1: true`, 64-hex key, exact types).
- **Head-only option (owner's answer 2026-12-07: members by default, head-only supported).** With
  `GATEWAY_ORCH_SWARM_COUNT=head`, when too few hub nodes hold swarm places for a granted swarm, the hub may run one
  of them as head **without a grant**: its NEXUS runtime finds the stages through NEXUS's own peering (the peers' own
  scopes decide). Only for requests whose required trust is public, only on nodes whose runtime owner turned on
  `grants.own_peering` (NEXUS `swarm grants own-peering-on`, reported as `nexus_native.swarm.own_peering`), and only
  among the nodes the grant path could use. The answer has `mode: "head_only"`, `members: 1` and no grant id. The
  default `members` never does this.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The mode used to run a public gateway past its caps | Federation, hub, master, client access and open enrollment are refused at start; the mode cannot be combined with them | NIST AC-3, AC-6, CWE-284 |
| A typo opens more slots than meant | Caps are whole numbers from 0 to the default; anything else stops the start instead of being clamped; the per-OS tools cap may not exceed the tools total | CWE-20, NIST CM-6 |
| A 7B node takes a 600B place | Places are used only after measurement; a smaller measured class or too little memory blocks the key; claims only decide where a node waits | CWE-345, NIST SI-10 |
| Tokenless nodes flood the hub | Tokenless sessions bounded by the places plus the standby list; per-address and per-range daily limits; full pools refuse; measurements, refusal log and block list bounded | CWE-770, NIST SC-5 |
| A slot node gets more than a public node | Slot nodes are always public trust; a standby node keeps no tool record, so no code reaches it | NIST AC-6, CWE-269 |
| Idle nodes hog places | 2-minute heartbeat lease, 30-minute idle release while others wait | CWE-400 |
| The advert or board reveals who is connected | `open_slots` holds counts only; the board needs the admin key | CWE-200 |
| Node text in logs | Refusal reasons are fixed texts built by the gateway | CWE-117 |
| A blocked node returns after a restart (2.8) | Blocks kept in an owner-only file, re-checked on load (shape, size, count, no control characters); a bad file stops the start | CWE-636, CWE-20, CWE-732, CWE-117 |
| Someone else lifts blocks or evicts helpers (2.8) | Unblock and release need the full admin key; scoped keys refused; every use logged | NIST AC-3, AC-6, AU-2 |
| Anonymous or mass-listed Dev-Orchestrators (M5) | Listing needs a signed-in operator; one Dev-Orchestrator per person; nodes pick only ids the directory verified | NIST IA-2, SC-5, CWE-770 |
| A node helps a hub its owner never chose (M5) | The discovery pick runs only with `help_dev_orchestrators: auto`; no token is sent to a picked hub; the hub sees a public-trust slot node | NIST AC-6, CWE-522 |
| One hub's relays carry another hub's traffic, or a relay becomes a way out (2.10) | One dialer per gateway id, chosen by the relay name; an unlisted relay name is refused; the exact target list still applies; relay and rendezvous URLs https, public unless allowed, at most 4 each, at most 7 extra hubs; a relay may not itself be a relay name | CWE-441, CWE-918, CWE-770, CWE-20 |
| A hostile directory or a TLS-intercepting middlebox marks a hub as verified (2.9) | With `master_root_keys` only a list signed by the master's online key, certified by a pinned root key, counts; kind, life and id shape are checked; duplicate keys and extra fields refused; one bad id voids the list | CWE-345, CWE-347, CWE-294, CWE-694, NIST SP 800-57 |
| The verified list exposes who runs a hub (M5) | It holds advert ids only, never the operator's pairwise id | CWE-359 |
| A node fakes being swarm-capable, swarms take a whole pool, or a helper is drawn into a swarm it holds no place for (2.11) | Only a Nexus claim with a confirmed native lane, `grants_v1`, a 64-hex key and `inference: true` (exact types) counts; a slot node joins a grant only with a measured swarm place; head-only runs (`GATEWAY_ORCH_SWARM_COUNT=head`, off by default) only at public trust and only where the runtime owner opted in; Ollama claims never do; swarm places are at most half the pool cap and each member also holds a normal place | CWE-345, CWE-20, CWE-770 |
| A malformed advert breaks nodes or other gateways | Built in the exact shape `advertRoleOK` checks, values clamped to `[0, cap]`; a test signs one and runs it through the strict parser | CWE-20 |

The lock-down errors name settings, never values (CWE-209). Formal compliance needs an assessment; these controls do
not by themselves make a deployment compliant.

## 4. How to use it

```dotenv
GATEWAY_ROLE=dev-orchestrator
# Optional: lower any pool (defaults shown in the table below).
GATEWAY_ORCH_SLOTS_SMALL_NEXUS=10
GATEWAY_ORCH_SLOTS_TOOLS=6
GATEWAY_ORCH_SLOTS_TOOLS_PER_OS=2
# Keep these as they are (the start fails otherwise):
GATEWAY_FEDERATION=off
GATEWAY_MASTER=off
GATEWAY_NODE_OPEN_ENROLLMENT=false
# Nodes find you through your signed advert (discovery-advertise.md):
GATEWAY_DISCOVERY_ADVERTISE=on
```

Watch the slots:

```bash
curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" http://127.0.0.1:8080/v1/admin/orchestrator/slots | jq '.used, .nodes'
```

Or let setup write all of it (section 2.6):

```bash
./setup.sh --role dev-orchestrator --public-host orch.example.org --slots big-ollama=2,tools=4
# Behind NAT, without port forwarding:
./setup.sh --role dev-orchestrator --relay https://relay.example.org --rendezvous https://rv.example.org
```

A helper whose node already serves a gateway adds the hub with the slot invitation the owner sent:

```bash
./setup.sh --role node ... --also-join ~/orch-invite.p2pjoin --help-dev-orchestrators ask
```

### Configuration keys

| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_ROLE` | enum | `gateway` | `gateway`, `dev-orchestrator` | no | Switches the mode on: the lock-down above and slot enrollment for tokenless nodes (NIST AC-6). |
| `GATEWAY_ORCH_SLOTS_BIG_NEXUS` | integer | `10` | 0-10 | no | Nexus nodes with 600B+ models (up to half of them swarm entries, once ADR-038 E10 exists). |
| `GATEWAY_ORCH_SLOTS_BIG_OLLAMA` | integer | `5` | 0-5 | no | Ollama nodes with 600B+ models. |
| `GATEWAY_ORCH_SLOTS_MEDIUM_NEXUS` | integer | `20` | 0-20 | no | Nexus nodes with 30B to under 600B models. |
| `GATEWAY_ORCH_SLOTS_MEDIUM_OLLAMA` | integer | `10` | 0-10 | no | Ollama nodes with 30B to under 600B models. |
| `GATEWAY_ORCH_SLOTS_SMALL_NEXUS` | integer | `40` | 0-40 | no | Nexus nodes with models under 30B. |
| `GATEWAY_ORCH_SLOTS_SMALL_OLLAMA` | integer | `20` | 0-20 | no | Ollama nodes with models under 30B. |
| `GATEWAY_ORCH_SLOTS_TOOLS` | integer | `12` | 0-12 | no | Tools (sandbox) places in total. |
| `GATEWAY_ORCH_SLOTS_TOOLS_PER_OS` | integer | `3` | 0-3, not above `TOOLS` | no | Places for each sandbox OS (Linux, Windows, macOS, universal). |
| `GATEWAY_ORCH_BLOCKS_FILE` | path | empty | a file path the gateway can write (its folder too) | no | Keeps blocked node keys across restarts (section 2.8). Owner-only (0600), rewritten atomically; a malformed file stops the start (CWE-636). Empty = memory only, and a restart lifts over-claim blocks. |
| `GATEWAY_ORCH_SWARM_COUNT` | string | `members` | `members`, `head` | no | How NEXUS swarms count (section 2.11): `members` = every member a hub node in a signed grant; `head` adds grantless head-only runs for public-trust requests. `head` needs `GATEWAY_ROLE=dev-orchestrator` |

Each pool's standby list holds up to the pool's cap. A cap of 0 closes the pool: such nodes are refused. The lease
times (2 minutes, 30 minutes), the check prompt's limit (120 seconds), the cool-down (10 minutes) and the 4
measurements at a time are fixed in this phase. The caps are read on a plain gateway too (a malformed one stops the
start) but have no effect there. All settings appear in the admin page's settings schema
(`GET /v1/admin/config/schema`).

## 5. Dependencies

None added: Go standard library only.

## 6. Limitations and known risks

- **Measurement proves size and speed, not identity.** The check prompt shows the model answers in time; a node can
  still serve a smaller model under a bigger model's name and digest, held back only by the memory check (Ollama) and
  the answer time. The class is a routing aid, not a guarantee. Mitigation: pin digests in the operator catalog.
- **Blocks are kept only with `GATEWAY_ORCH_BLOCKS_FILE`** (set by the volunteer setup); without it they end at a
  restart. A node with a new key is a new node: blocks are per key, not per person.
- **A node on `nexus-runtime` stays unmeasured.** The first step asks the node for `model_info`, which reads the engine's
  `/api/show`. That engine does not answer it (checked 2026-12-26), so the measurement fails and the node waits out the 10
  minutes again and again. Nodes on Ollama are not affected.
- **Swarm entry places and sliced big Nexus nodes** (`nexus.swarm`, `stage_engines`) are not detected yet: `swarm_*`
  places always show free and Nexus nodes are classed by their own model until ADR-038 E4/E10.
- **A model without a reported size or a size in its name** (an older node) counts as small until measured; a bigger
  measured model then moves pools.
- **Standby nodes get no tool work**, only model overflow; tools overflow is not built.
- **Each node offers one sandbox OS today** (one runner per node); the per-OS places already handle several.
- With `GATEWAY_NODE_REQUIRE_APPROVAL` on, slot nodes also need approval and are measured only once approved, but
  hold their place meanwhile (until the 30-minute idle rule frees it for a waiting node).
- Owner-only API keys are a matter of who holds the admin key and which keys the owner creates; the mode adds no
  separate key check yet.
- **A slot invitation is not a secret, so anyone holding it can try a slot.** That is by design (the slot rules,
  measurement and per-address limits are the gate); send owner files, which carry the token, privately.
- **A Dev-Orchestrator behind NAT** (`--relay` or `--rendezvous`) can be an extra upstream since 2026-12-07 (section
  2.10). One reached by hole punching only (no relay) needs STUN servers on the helper's side and has no relay
  fallback: a symmetric NAT on either side means no connection.
- **The verified list is signed only by the master registry** (section 2.9). A node without `master_root_keys` still
  takes the unsigned `operator_verified` from the directories it configured, so a hostile directory could name an
  unverified hub (it still has to sign its advert and answer the probe, and the node joins as a public-trust slot
  node). Set `master_root_keys` once the master is live; until then no release builds in a root key.
- **A signed list is good for up to one hour**: a hub whose operator record ended can stay "verified" until the list
  expires.
- **The master lists no Dev-Orchestrator until `MASTER_OPERATOR=on`** (the account service's issuer and keys set).
- **Release ends the helper's session without warning it**; the node waits 10 minutes, then may take a free place
  again. A node that keeps coming back can only be kept out by its key being blocked (an over-claim) or the pool
  closed (cap 0).

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `GATEWAY_ROLE must be gateway or dev-orchestrator` | Fix the spelling. |
| `GATEWAY_ROLE=dev-orchestrator: GATEWAY_<X> must stay off` (or empty, or not open) | Turn that setting off; a Dev-Orchestrator serves only its owner. Run a normal gateway if you want to share. |
| `GATEWAY_ORCH_SLOTS_<POOL> must be a whole number from 0 to N (caps can only be lowered)` | Use a whole number no larger than the default. |
| `GATEWAY_ORCH_SLOTS_TOOLS_PER_OS must not exceed GATEWAY_ORCH_SLOTS_TOOLS` | Lower the per-OS value or raise the total (up to 12). |
| Node log: `503 no free slot for this node's class` | That pool and its standby list are full, or the pool is closed (cap 0). The node retries after 300 s. |
| Node log: `403 node key blocked by this Dev-Orchestrator` | The node over-claimed its class or memory (until you unblock it), failed a measurement (10 minutes) or was released (10 minutes). The reason is on the slot board under `blocked`. |
| Gateway does not start: `Dev-Orchestrator blocks (GATEWAY_ORCH_BLOCKS_FILE): ...` | The blocks file was edited or damaged. Fix it, or move it away to start with no blocks (every block is then lifted). |
| Node stays `measuring` | It does not list `model_info_v1`, or is not approved yet; see the board and the gateway log. |
| Directory answers 401 `operator_required` to a Dev-Orchestrator | Turn on the operator sign-in (`GATEWAY_DISCOVERY_OPERATOR=on`, [operator-identity-and-limits.md](operator-identity-and-limits.md)). |
| `p2pnode --join-pick-orch` says `not account-verified` | The hub's directory did not see an operator token for it; ask its owner to sign it in. |
| The pick lists `<directory> verified list: bad_cert` | `master_root_keys` does not match the registry's root key, or the directory is not the master registry; take the keys from the project. |
| The pick lists `<directory> verified list: status 503` or `status 404` | That directory serves no signed list (no online key, or not the master registry); with `master_root_keys` it verifies nobody. |
| The pick lists `<directory> verified list: list_expired` or `cert_expired` | The node's clock is off, or the registry's online certificate ran out; check the time, then tell the registry operator. |
| `p2pnode --join-pick-orch` says `no open place for this node` | All places for your node's role are taken; try later or another hub. |
| Explain shows `slot class is being measured (ADR-039 M3c)` | Wait for the measurement (up to a few minutes for big models). |

## 8. Test evidence

- M3a PC (PR 660): `HistoryTest/runs/2026-12-06_110109Z_local-ci_58215d0` (test-all load timeout) and `HistoryTest/runs/2026-12-06_113156Z_local-ci_58215d0` (re-run, pass; 4/4 together).
- M3a cloud: `HistoryTest/runs/2026-12-06_091524Z_gateway_05ee391` (Go gateway `go vet` and `go test ./...`, including
  `orchestrator_test.go`: role and caps, lock-down, advert through the strict parser, clamping).
- M3b-M3d cloud: `HistoryTest/runs/2026-12-06_103954Z_gateway_37132f6`, then with node-reported sizes `HistoryTest/runs/2026-12-06_105418Z_gateway_c7e28cd` (gateway) and
  `HistoryTest/runs/2026-12-06_105332Z_node-go_c7e28cd` (Go node, `model_class_test.go`) (`orchestrator_slots_test.go`: claims, places,
  standby and refusal, block list, hold and overflow ranking, end-to-end enrollment and measurement, over-claim and
  memory blocks, leases and promotion, refusal when full).
- M3b-M3d PC (PR 664): `HistoryTest/runs/2026-12-06_211704Z_local-ci_f2f2917` (3/4; four gateway timing tests outside this
  change failed under load) and `HistoryTest/runs/2026-12-06_230446Z_local-ci_f2f2917` (test-all re-run, pass; 4/4 together).
  After main was merged in: `HistoryTest/runs/2026-12-07_003903Z_local-ci_8eb89d2` (4/4 pass).
- M4 cloud: `HistoryTest/runs/2026-12-07_034812Z_node-go_25ad5a0`, `HistoryTest/runs/2026-12-07_034903Z_desktop_25ad5a0`, `HistoryTest/runs/2026-12-07_034918Z_desktop_25ad5a0`, `HistoryTest/runs/2026-12-07_034924Z_volunteer_25ad5a0` (Go node, desktop core, desktop app with Tauri, setup scripts; all pass).
  After 661-663 were merged in (merged on cloud evidence by the 2026-12-07 rule): HistoryTest/runs/2026-12-07_065311Z_gateway_2ff602f, HistoryTest/runs/2026-12-07_065554Z_node-go_2ff602f, HistoryTest/runs/2026-12-07_065648Z_desktop_2ff602f, HistoryTest/runs/2026-12-07_065936Z_volunteer_2ff602f (all pass).
  PC: `HistoryTest/runs/2026-12-07_064132Z_local-ci_6fc0ac5` (fail: two Windows-only gateway test issues from main, fixed in this PR).
- M5 cloud: `HistoryTest/runs/2026-12-07_071403Z_directory_ddb6f13` (directory 34/34), `HistoryTest/runs/2026-12-07_071415Z_node-go_ddb6f13` (Go node, `discovery_orch_test.go`), `HistoryTest/runs/2026-12-07_071503Z_volunteer_ddb6f13` (setup 117/117, `test_auto_orch`); master registry in the private master repository, `HistoryTest/runs/2026-12-07_071535Z_registry_192f9d3` (65/65), `HistoryTest/runs/2026-12-07_071627Z_registry_2f57b0e` (79/79).
- Kept blocks, unblock and release (section 2.8): `HistoryTest/runs/2026-12-07_092629Z_gateway_781193c` (Go gateway vet + all 8 packages pass), `HistoryTest/runs/2026-12-07_092909Z_desktop_781193c` (desktop core, app and Tauri: fmt, clippy, 193 Rust tests and the app tests pass), `HistoryTest/runs/2026-12-07_093027Z_volunteer_781193c` (fail: only `test_volunteer_options.py`, 3 tests, from main PR 683's `--offer-relay`; red on main too; the other suites pass); after main (0f7a1131, with the `--offer-relay` options fix) was merged in, all pass: `HistoryTest/runs/2026-12-07_093237Z_volunteer_01ab6ed`, `HistoryTest/runs/2026-12-07_093302Z_gateway_01ab6ed`, `HistoryTest/runs/2026-12-07_093557Z_desktop_01ab6ed`.
- Master-signed verified list (section 2.9): `HistoryTest/runs/2026-12-07_094550Z_node-go_4c4af4f` (Go node vet + all packages pass, `master_list_test.go`), `HistoryTest/runs/2026-12-07_094654Z_volunteer_4c4af4f` and `HistoryTest/runs/2026-12-07_094714Z_volunteer_4096583` (fail: only the options catalogue rule, the root-keys regex was inline instead of `root_keys_re`), `HistoryTest/runs/2026-12-07_094735Z_volunteer_1ea7925` (setup upstreams 9/9, options 20/20 and the catalogue check pass), `HistoryTest/runs/2026-12-07_095024Z_api-docs_4e1c03c` (API docs 0 missing; `2026-12-07_094936Z_api-docs_1ea7925` is marked invalid, it ran before the checker change was committed); master registry in the private master repository, `HistoryTest/runs/2026-12-07_095002Z_registry_7d585a4` (85/85). After main (cf1debdc) was merged in: `HistoryTest/runs/2026-12-07_095048Z_node-go_2273c03` (Go node, gofmt + vet + tests pass) and `HistoryTest/runs/2026-12-07_095142Z_volunteer_2273c03` (setup, options and API docs pass).
- Hubs behind NAT as extra upstreams (section 2.10): `HistoryTest/runs/2026-12-07_095909Z_node-go_347a3a9` (Go node and p2pegress: gofmt, vet, all tests pass), `HistoryTest/runs/2026-12-07_100004Z_volunteer_347a3a9` (setup upstreams 10/10 incl. `test_nat_upstreams`, options, API docs), `HistoryTest/runs/2026-12-07_100021Z_volunteer_347a3a9` (all 12 volunteer setup suites pass).
- Swarm places (section 2.11): `HistoryTest/runs/2026-12-07_111820Z_gateway_64f7e89` (Go gateway gofmt, vet and all packages pass); with the E10 grant gate after main (PR 701) was merged in: `HistoryTest/runs/2026-12-07_112340Z_gateway_ad33bc2` (gofmt, vet and all packages pass)
- Head-only option (section 2.11, `GATEWAY_ORCH_SWARM_COUNT=head`): `HistoryTest/runs/2026-12-07_121312Z_gateway_d5de86c` (gateway, pass; `2026-12-07_120818Z_gateway_ccde12a` failed only on the missing admin settings schema entry, fixed), `HistoryTest/runs/2026-12-07_121140Z_node-go_ccde12a` (Go node, pass), `HistoryTest/runs/2026-12-07_121550Z_volunteer_d5de86c` (12 setup suites + API docs pass; bundle list stale from main) and `HistoryTest/runs/2026-12-07_121634Z_volunteer_b29571b` (bundle check pass); NEXUS side nexus-engine `HistoryTest/runs/2026-12-07_115929Z_runtime-swarm-grants_1162f0c`; after main (PRs 705, 706) was merged in: `HistoryTest/runs/2026-12-07_121655Z_gateway_4d84a3a` (gateway + bundle check, pass).
- Full PC pass after all ADR-039 work and the Windows test fixes on main (PRs 721, 727, 730, 731): `HistoryTest/runs/2026-12-12_222404Z_local-ci_f9777bd` (main f9777bd9, 4/4 pass: test-all, desktop, volunteer setup.ps1, scripts). Installed Codex CLI opt-in: `HistoryTest/runs/2026-12-12_125014Z_codexbox-linux_0aac111`, `HistoryTest/runs/2026-12-12_125015Z_codexbox-linux_0aac111` (e2e 7/7, codex-cli 0.177.3), `HistoryTest/runs/2026-12-12_125028Z_node-go_0aac111`.
