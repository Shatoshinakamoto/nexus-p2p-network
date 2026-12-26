# NEXUS swarm grants (ADR-038 E10, with E9d) — specification

Status: **built 2026-12-07** (accepted spec; the owner chose "gateway grants, NEXUS swarm carries" at 10:36Z).
Steps 1-3 of section 5 are built: nexus-engine PRs 467 + 468, and the Go node + gateway in one P2P-AI PR. Inference is
exposed as its own route, `POST /v1/nexus/swarm`, first; the pipeline `engine: nexus-swarm` choice waits for a swarm
conformance list (section 6). Covers both E10 (sliced inference across nodes) and E9d (shared `.nxu` training).

## 1. Overview

Since the plan was written, NEXUS Engine built its own peer swarm (`crates/nexus-swarm`, PEER-SWARM-PLAN): node
identities (Ed25519), QUIC + TLS 1.3 sessions pinned to those keys, sliced inference stages (`SWM-11`, `stage.rs`) and
training-update topics (`SWM-14`, network training NT-08). NEXUS keeps that network **separate from P2P-AI** on purpose
(`SWM-D1`, `SWM-D2`): no P2P-AI code, keys, relays or directories.

This spec joins the two networks only at **authorisation**:

* The P2P-AI gateway decides **who** may work together (it already knows every node, its trust level, its model and its
  owner's opt-ins) and signs a short-lived **swarm grant** that names the members by their **NEXUS swarm keys**.
* The NEXUS runtimes do the work over **their own swarm** (same QUIC sessions, same stage and topic messages). The
  gateway never carries activations or `.nxu` bytes.

A runtime that accepts grants treats the granted keys as trusted **for that one swarm or topic, until the grant
expires**, and refuses everyone else there.

## 2. How it works

```mermaid
sequenceDiagram
  participant GW as P2P-AI gateway
  participant N1 as Go node A
  participant R1 as NEXUS runtime A (head)
  participant N2 as Go node B
  participant R2 as NEXUS runtime B (stage)
  N1->>GW: capabilities: nexus_native.swarm {key, inference, training}
  N2->>GW: capabilities: nexus_native.swarm {key, …}
  Note over GW: request for nexus/<model> with engine nexus-swarm<br/>(or a training topic the owners opted into)
  GW->>N1: signed command nexus_swarm_grant {grant}
  GW->>N2: signed command nexus_swarm_grant {grant}
  N1->>R1: POST /nexus/p2p/swarm/grant (p2p token)
  N2->>R2: POST /nexus/p2p/swarm/grant (p2p token)
  R1-->>R2: NEXUS swarm: QUIC + TLS 1.3, keys pinned, only grant members
  GW->>N1: run_inference (head) as today
```

### 2.1 What a node reports

A Go node whose native lane is up reads the runtime's swarm identity from the handshake
(`GET /nexus/p2p/profile` gains `swarm: {key, inference, training, grants_v1}` when the runtime's swarm is on and the
owner allowed grants). The node adds it to capabilities as `nexus_native.swarm` = `{key: 64 hex, inference: bool,
training: [base sha256 …] (≤ 16)}` only when its own config says `nexus_swarm_grants: true` (off by default). The gateway
lists a node as a swarm candidate only with that record, the native lane confirmed (NR-8) and the node approved.

### 2.2 The grant

Canonical JSON (keys sorted, no spaces, UTF-8, ≤ 8 KiB), signed with the gateway's node-command key (the Ed25519 key
nodes already pin, `GATEWAY_NODE_KEY_FILE`), over the bytes `P2P-AI-NEXUS-GRANT-V1\n` + canonical JSON (domain
separated from both P2P-AI node commands and NEXUS's `NEXUS-SWARM-V1`):

| Field | Type | Rule |
|---|---|---|
| `v` | int | 1 |
| `kind` | string | `inference` or `training` |
| `grant_id` | string | 32 hex, CSPRNG |
| `gateway_id` | string | the gateway's id (as in node commands) |
| `issuer_key` | string | 64 hex, the signing key (must equal the key the node pinned) |
| `model_sha256` | string | 64 hex: the NEXUS container digest (inference) or base model sha256 (training topic) |
| `swarm_id` | string | inference: 64 hex NEXUS swarm key (`SWM-D4`: sha256 of domain + base sha + slice-plan digest); training: omitted (the topic is `model_sha256`) |
| `members` | list | 2-16 of `{key: 64 hex, role: head \| stage \| peer, layers?: [start, end)}`; keys unique; inference: exactly one `head`, stage ranges contiguous, non-overlapping, covering the plan; training: all `peer` |
| `trust` | string | the request's trust level; every member meets it |
| `not_before`, `expires` | int | unix seconds; inference ≤ 1 h, training ≤ 24 h; `expires > not_before` |
| `nonce` | string | 32 hex |
| `single_use` | bool | true for inference (one session), false for training |

### 2.3 What the runtime does with it

* `POST /nexus/p2p/swarm/grant` (p2p profile, bearer token, body ≤ 16 KiB) is accepted only when the owner turned on
  `swarm.grants.accept` and pinned the issuer key (`swarm.grants.issuers`, ≤ 4 keys; the node sends its pinned gateway
  key when it sets this up). The runtime checks: signature, domain, `v`, sizes, its own key is a member, expiry window
  (60 s clock skew), `grant_id` not seen (replay list until expiry), the model it holds matches `model_sha256`.
* While valid, the members are trusted **only** for that `swarm_id` (`run.cube.stage`) or that training topic
  (accept and publish `.nxu`), never globally; peers not in the grant are refused there even with scope `all`.
* `POST /nexus/p2p/swarm/revoke {grant_id}` ends it early. A single-use inference grant ends when its session closes.
* Everything else is unchanged NEXUS behaviour: stage messages (`SWM-11`), `.nxu` quarantine, strikes and Sybil caps
  (NT-08, NT-10), consent and kill switch (`SWM-SR-7`).

### 2.4 Gateway side

* **Inference (E10):** pipelines get `engine: nexus-swarm`. The gateway picks a head and stage nodes like a split
  session (E5), checks every member meets the request's trust level, issues the grant, sends it to every member, then
  sends `run_inference` to the head as today. `auto` picks `nexus-swarm` only when every member offers it and the
  model has a swarm conformance pass (same pass-list idea as NR-8), else `nexus`, else `cpp`.
* **Training (E9d):** `GATEWAY_NEXUS_TRAINING_GRANTS=on`. Every 12 h the gateway groups nodes that listed the same base
  in `training` and grants each group (≤ 16, same trust class) a 24 h topic grant. The gateway never sees `.nxu` bytes.
* **v2 hybrid post-quantum grants (`GATEWAY_NODE_PQ_KEY_FILE`, optional):** when set to a 32-byte ML-DSA-65 seed
  file (64 hex chars, owner-only `0600`, distinct from `GATEWAY_NODE_KEY_FILE`), the gateway signs grants as v2 hybrid
  Ed25519 + ML-DSA-65 (FIPS 204) envelopes over `NEXUS-HYBRID-SIG-V2\np2p-ai-nexus-grant\n<ed_pk>\nml-dsa-65\n<pq_pk>\n`
  followed by `P2P-AI-NEXUS-GRANT-V1\n<canonical>` — byte-identical to `nexus-engine`'s `nexus-pq-sign::hybrid`.
  Stripping the `pq_*` fields breaks the v2 Ed25519 signature (downgrade-proof, CWE-757). Go nodes forward
  `{pq_alg, pq_issuer_key, pq_sig}` all-or-nothing with strict lowercase hex/length validation. Empty = v1 Ed25519 only.
* Logs and status show grant ids, kinds and member counts, never keys of other owners to users (CWE-200).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A gateway forces work on a node | The owner turns grants on in the node config **and** in NEXUS (`swarm.grants.accept`); off by default; kill switch still wins | NIST AC-3, CM-7 |
| Forged or replayed grants | Ed25519 over a domain-separated canonical form, pinned issuer, expiry, nonce, replay list, single use | CWE-347, CWE-294 |
| Cross-network signature reuse | Distinct domain `P2P-AI-NEXUS-GRANT-V1`; NEXUS swarm keys never sign P2P-AI messages and vice versa | `SWM-D2`, CWE-347 |
| Prompts reaching untrusted peers | Members must meet the request's trust level; `private` requests only use the gateway's own nodes; activations travel only between grant members over TLS 1.3 | `SWM-D7`, NIST AC-4, SC-8 |
| Widening trust | A grant trusts members for one swarm id or topic and one time window only | CWE-269, CWE-613 |
| Poisoned training updates | Unchanged NEXUS checks: signatures, norm caps, robust aggregation, DP rule, strikes | NT-04, NT-06, NT-10 |
| Oversized or hostile grants | ≤ 8 KiB grant, ≤ 16 members, strict field allow-list, parser fuzzed | CWE-20, CWE-400 |
| Gateway as data hub | It carries no activations and no `.nxu` bytes | data minimisation, CWE-359 |

## 4. How to use it

1. On each node's machine: turn the NEXUS swarm on with consent, join the model's swarm, then pin the gateway's node
   key (`gateway_public_key_hex`) as a grant issuer: `nexus-runtime swarm grants on` and
   `nexus-runtime swarm grants add <gateway key hex>`. Serve with the p2p profile
   (`nexus-runtime serve --profile p2p-ai --p2p-token-file runtime.token`).
2. Node `config.json`: `nexus_runtime_url`, `nexus_runtime_token_file` (the native lane) and
   `"nexus_swarm_grants": true`. The node then reports `nexus_native.swarm` (its swarm key, the models it is in a swarm
   of, with layer counts) in capabilities.
3. Gateway: `GATEWAY_NEXUS_SWARM=on` and/or `GATEWAY_NEXUS_TRAINING_GRANTS=on`.
4. Run:

   ```bash
   curl -s https://gateway.example/v1/nexus/swarm -H "Authorization: Bearer $KEY" \
     -d '{"model":"qwen2.5-0.5b-instruct-q8_0.gguf","prompt":"Name a colour.","stages":1,"max_tokens":16}'
   ```

   The answer carries `grant_id`, `members` and the layer `plan`; `text` is model output (`untrusted: true`).

Errors: `no_capacity` (fewer than stages + 1 nodes in one swarm of that model at the key's trust level),
`swarm_grant_refused` (a member's runtime refused the grant, e.g. the gateway key is not pinned there),
`swarm_run_failed` (the head's run failed; the grant is still revoked).

## 5. Build order after approval

1. nexus-engine: grant format + verifier (vectors, fuzz target), `swarm.grants` settings, the two p2p routes, grant-scoped
   trust in the stage and topic authorisation, swarm key in the p2p handshake.
2. P2P-AI Go node: `nexus_swarm_grants`, `nexus_native.swarm` in capabilities, `nexus_swarm_grant` / `revoke` commands
   relayed to the runtime.
3. P2P-AI gateway: grant signing (shared vectors with step 1), `engine: nexus-swarm` placement, training groups.
4. Cloud run with two runtimes on one machine (done, partial: grant path only); PC run on two machines.

## 6. Limitations and open points

* On a Dev-Orchestrator (ADR-039 M6), tokenless slot nodes join a grant only while they hold a measured swarm place
  (at most half of each Nexus pool); see [dev-orchestrator.md](dev-orchestrator.md) section 2.11. With
  `GATEWAY_ORCH_SWARM_COUNT=head` it may also run a grantless head-only run on a node whose runtime allows
  `own_peering` (public-trust requests only).
* Built as a separate route first. `engine: nexus-swarm` in pipelines and `auto` placement wait for a per-model swarm
  conformance list, like the NR-8 parity list.
* The head plan and the grant use the same equal split; a node whose runtime reports a different layer count than the
  gateway saw gets `swarm_run_failed` (the grant is refused or the stage rejects the range).
* Training grants are re-issued every 12 h for 24 h; a node that leaves keeps its topic membership until expiry
  (revocation of training grants is a follow-up).
* Address discovery stays NEXUS's (LAN, its rendezvous); P2P-AI does not tell runtimes where peers are. Two runtimes
  that cannot reach each other over NEXUS's swarm cannot use a grant (the E5 stage path still works).
* A swarm conformance gate per model is needed before `auto` picks `nexus-swarm` (like the NR-8 parity list).
* E11 (NEXUS users joining public swarms by themselves) stays separate and does not use grants.

## 7. Test evidence

- [`2026-12-07_111213Z_gateway_a3f6ff4`](../../HistoryTest/runs/2026-12-07_111213Z_gateway_a3f6ff4/RUN.md) (Go gateway, all packages pass, incl. 7 swarm tests and the shared NEXUS vector) and [`2026-12-07_111440Z_node-go_a3f6ff4`](../../HistoryTest/runs/2026-12-07_111440Z_node-go_a3f6ff4/RUN.md) (Go node, all packages pass).
- NEXUS side: nexus-engine HistoryTest runs `105137Z swarm-grants` (109), `105216Z runtime-swarm-grants` (8), `105241Z lab` (12), `110441Z` (12) on 2026-12-07.
- Live run [`2026-12-07_112621Z_nexus-swarm-live_ca138bc`](../../HistoryTest/runs/2026-12-07_112621Z_nexus-swarm-live_ca138bc/RUN.md) (**partial**): real Go gateway, two Go nodes and two
  `nexus-runtime` processes in one NEXUS swarm. The Go-signed grant is accepted by both real runtimes; a flipped
  signature and an unpinned issuer are refused (10/10 checks). Staged generation did not run because the cloud
  container has no private LAN address, so NEXUS LAN discovery finds no stage peer (`swarm-no-peers`). Still needed:
  a run on two machines on one LAN. The run found that the node dropped `layers` from its swarm record (the gateway
  then saw no candidates); fixed, node tests [`2026-12-07_112609Z_node-go_ca138bc`](../../HistoryTest/runs/2026-12-07_112609Z_node-go_ca138bc/RUN.md).
