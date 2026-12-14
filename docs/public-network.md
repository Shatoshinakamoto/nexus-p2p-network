# Public Network Design: Trust Levels, Bad Output, Fake Identities, Reputation and Quotas

Status: **design, accepted for implementation** (2026-11-08). Nothing on this page is built yet unless a line says
so. Built so far: trust levels (section 2) in all four gateways (TypeScript, Rust, Python and Go), 2026-11-08,
except the plan-signing rule; see
[features/gateway-trust-levels.md](features/gateway-trust-levels.md). It covers [MASTER-TODO.md](MASTER-TODO.md) section 12 and roadmap milestone M8
([../P2P-AI-Distributed/CPP/docs/ROADMAP.md](../P2P-AI-Distributed/CPP/docs/ROADMAP.md)). The policies that
go with it are in [policies/](policies/README.md).

## 1. Overview

Today every node a gateway knows is treated the same: whoever holds the enrollment token can register a node, and any
online node that fits the model can get any prompt. That is fine while every node belongs to the operator or to people
the operator knows. It is not fine once strangers can join, because:

- **A node sees the prompt in plain text.** That includes attached files and, in tiered mode, the notes from the lower
  tiers. In the sharded runtime a stage sees activations, which can leak the prompt. There is no confidential computing
  on volunteer hardware.
- **A node can return wrong or harmful output** on purpose (manipulation, prompt injection into later stages) or by
  accident (wrong model, broken hardware).
- **One person can pretend to be many nodes** (a Sybil attack) to win more traffic, more reputation or a bigger share of
  any reward.

The design answers each of these in order of value:

| # | Piece | Answers | Order |
|---|---|---|---|
| 1 | Trust levels for nodes and a required level for each request | prompt privacy | build first |
| 2 | Contributor terms and admin approval that sets a node's level | who is accountable for a node | with 1 |
| 3 | Reputation, quarantine and known-answer checks | bad output, broken nodes | next |
| 4 | Duplicate checks of public-node output | bad output that looks plausible | after 3 |
| 5 | Enrollment limits and per-operator identity | fake identities | with 3 |
| 6 | Contribution ledger (tokens served per node and operator) | fair quotas, later credits | after 3 |
| 7 | Credits or payment | contributor incentives | only if the owner decides to (open question) |

## 2. Trust levels

### 2.1 The three levels

| Level | Who runs the node | Who can see prompts | Typical use |
|---|---|---|---|
| `private` | the gateway operator (for example the gateway's own `GATEWAY_OLLAMA_URL` node) | only the operator | sensitive work |
| `trusted` | a known person or organisation that accepted the contributor terms and was approved by an admin | the operator and that contributor | a club, a company, friends |
| `public` | anyone who enrolled; identity not checked | anyone | public compute, non-sensitive prompts only |

The levels are ordered: `private` > `trusted` > `public`. A node may serve a request only if the node's level is **equal
to or higher than** the request's required level.

### 2.2 How a node gets its level

A node never chooses its own level. Anything a node sends about its trust is ignored (SECURITY: a security decision must
not rest on a value the untrusted party controls, CWE-807, CWE-639).

| Node | Level |
|---|---|
| The static local node from `GATEWAY_OLLAMA_URL` | `private` |
| A node that enrolls with the enrollment token (HTTP `POST /v1/nodes/register` or the node port) | `GATEWAY_NODE_TRUST`, default `trusted` |
| A node an admin set with `POST /v1/admin/nodes/{id}/trust` (built in all four gateways; in Go also attached nodes) | the `trust` field; a re-registration resets it to `GATEWAY_NODE_TRUST` |
| A node approved by an admin (`POST /v1/admin/nodes/approve`, Go node port) | the `trust` field of the approval, else `GATEWAY_NODE_TRUST` |
| A node in quarantine (section 4) | none: it gets no traffic until an admin clears it |

The default `trusted` keeps today's behaviour: an operator who hands out the enrollment token is already vouching for
those nodes. An operator who opens the network to strangers sets `GATEWAY_NODE_TRUST=public` and promotes known
contributors one by one (approval, or the admin call above). Levels can be lowered automatically (quarantine) but only
raised by an admin. `GATEWAY_NODE_TRUST=private` is refused at start-up: everyone with the shared enrollment token
would get it.

### 2.3 How a request gets its required level

| Source | Effect |
|---|---|
| The API key's `min_trust`, set by an admin when the key is created | the lowest level this key's requests may ever use; default `GATEWAY_DEFAULT_MIN_TRUST`, default `trusted` |
| Request header `X-P2P-Trust: private\|trusted\|public` | can only **raise** the requirement for one request; a value lower than the key's `min_trust` is ignored |
| The web app | a per-conversation "sensitive" switch sends `X-P2P-Trust: private` (web app work stream) |

So a key reaches public nodes only if an admin created it with `min_trust: public`. That is the "user opts in with a
warning" rule from the threat model: the web app shows the warning when a user asks for such a key.

### 2.4 Routing rule

1. The gateway works out the required level R for the request (2.3).
2. **Every** node that will see the request or its derived data must have level ≥ R: the final node, every lower-tier
   node in tiered mode, every stage of a sharded plan, and every retry or failover target.
3. If no node qualifies, the request fails with **503** and error code `no_eligible_node` ("no node at the required
   trust level is available"). The gateway never falls back to a lower level (SECURITY: fail closed, NIST SC-24,
   CWE-636).
4. The job record (`GET /v1/jobs/{id}`) shows the level that was required, never the nodes' names or addresses.

### 2.5 What changes in each part

| Part | Change |
|---|---|
| Gateways | `Node.trust`; `GATEWAY_NODE_TRUST`, `GATEWAY_DEFAULT_MIN_TRUST`; key field `min_trust` (state file and Redis); header `X-P2P-Trust`; filter in routing; error `no_eligible_node`; `POST /v1/admin/nodes/{id}/trust`; `trust` in approvals and in `GET /v1/status`. **Built in all four gateways (2026-11-08); Go also has `trust` in approvals, the Redis `<prefix>:nodetrust` hash and the filter on workspace copies** |
| Plan signing | a signed plan names only peers whose level meets the plan's required level; the level is written into the plan. **Not built**: the plan's peers are runtime peer ids that the gateway does not map to levels yet; this comes with the head-side driver |
| Web app | "sensitive" switch per conversation; warning before a public-level key is issued |
| Nodes | nothing: nodes cannot influence their level |
| Docs | `P2P-AI-Gateways/SPEC.md`, a feature page, configuration tables |

## 3. Bad output from nodes

**Built 2026-11-23 (rank 9b)** in the Go gateway: canaries (3.1) and duplicate checks (3.2), with strikes into the
reputation record: [features/node-output-checks.md](features/node-output-checks.md).

Trust levels keep sensitive prompts away from strangers. They do not stop a public node from answering badly.

### 3.1 Known-answer checks (canaries)

The gateway sends public nodes, at random times, short prompts with a known answer (arithmetic, fixed facts, a
deterministic `temperature: 0` completion recorded on a private node with the same model digest). The prompts come from
a rotating pool the gateway operator controls, so a node cannot simply learn them. A wrong answer is a strike against
the node (section 4). Canary traffic is not billed to any user and is limited to a small share of each node's work
(for example 1 in 50 requests).

### 3.2 Duplicate checks of public output

For a configurable share of requests that ran on a public node (for example 2 %), the gateway also runs the same request
with `temperature: 0` and a fixed seed on a trusted or private node and compares the two answers. The user receives
only the original answer. Language-model output is not bit-for-bit reproducible across hardware, so the comparison is a
similarity score with a threshold, and a mismatch is a strike, not proof. The duplicate goes only to a node at a
**higher** level than the original, so no prompt reaches a party it was not already allowed to reach.

### 3.3 Model identity

Nodes report the SHA-256 digest of the model they serve (ADR-005). A node whose digest does not match the gateway's
catalogue for that model name is quarantined at once.

### 3.4 What is not promised

No Byzantine fault tolerance and no proof of correct inference. A careful attacker who answers canaries and duplicates
correctly and misbehaves rarely can still return bad output sometimes. Users who cannot accept that must use `trusted`
or `private`.

## 4. Reputation and quarantine

**Built 2026-11-23 (rank 9a)** in the Go gateway, opt-in with `GATEWAY_REPUTATION`:
[features/node-reputation.md](features/node-reputation.md). Not built yet: the contributor's combined score.

Each node and each contributor (operator account) has a score built from:

| Signal | Effect |
|---|---|
| Completed request | small plus |
| Timeout, connection failure, malformed reply | minus |
| Canary or duplicate mismatch | large minus |
| Model digest mismatch, protocol violation, signature failure | immediate quarantine |
| Uptime and steady heartbeats | small plus over time |

Scores decay over time (for example a half-life of 7 days), so old behaviour counts less. Rules:

- A new public node starts with a low score and gets only a small share of public traffic until it builds a record.
- Below a threshold, a node is **quarantined**: no traffic, the contributor is told why through the gateway's status for
  that node, and an admin can clear or remove it.
- A contributor's score is the combination of their nodes' scores, so starting a fresh node does not reset a bad record.
- Reputation only orders public nodes. It never raises a node's trust level: a well-behaved public node still sees only
  public-level requests.
- The scheduler uses the score as one placement factor (failure rate is already a factor in the scheduler work stream).

Scores and strikes are stored by the gateway (state file or Redis), shown to admins in `GET /v1/status` and to a
contributor only for their own nodes. They are never shown to other users (CWE-359).

## 5. Fake identities (Sybil resistance)

There is no way to prove that two nodes belong to two different people. The design makes fake identities cost more
than they win:

- **Enrollment limits:** a cap on new enrollments per source IP and per /24 (IPv4) or /56 (IPv6) per day, and a global
  cap on unapproved public nodes. Built 2026-11-23 (rank 9c, [open-enrollment.md](features/open-enrollment.md)
  section 2.1).
- **Contributor accounts:** public contribution requires a web-app account with a verified email and two-factor
  authentication. Each node's identity key (Ed25519, NODE-SPEC) is bound to one account, and reputation and any future
  credits belong to the account. Built 2026-12-12 (MFA binding, combined score; email verification not yet):
  [contributor-accounts.md](features/contributor-accounts.md).
- **Slow start:** new nodes get little traffic (section 4), so many new nodes do not win much.
- **Hardware claims are claims:** approval caps (`max_vram_gb`, `max_ram_gb`, `max_cpu_cores`) already limit what a node
  can claim; there is no hardware attestation.
- **No reward without a record:** credits are earned only for audited work and only after a holding period, so a
  short-lived fake node earns nothing. Built 2026-11-23 ([contributor-credits.md](features/contributor-credits.md)).

## 6. Quotas and accounting

Already built: per-key monthly token cap, per-key and per-IP rate limits, per-key and global concurrency limits.

Built 2026-11-23 (rank 9c, [contributor-credits.md](features/contributor-credits.md)): the contribution ledger per
contributor key (tokens and requests served per month), credits after a holding period voided by strikes, credits
that carry a contributor's key past its cap, and the contributor terms version in approvals. Uptime per node is not
in the ledger yet. Built 2026-12-12 ([contributor-accounts.md](features/contributor-accounts.md)): contributor
accounts with MFA bound to node keys, a combined score per contributor, and the ledger shared by replicas in Redis.

The original plan:

- **Contribution ledger:** tokens served, requests served and uptime per node and per contributor, per month, stored
  next to the usage records. It is the basis for fair-use rules ("contributors may use as many tokens as they served")
  and for any future credits.
- **Per-contributor caps:** a contributor's own keys can get a higher monthly cap tied to their ledger.
- **Credits or payment:** decided 2026-11-23 by the owner: in-network **credits, no money**. Credits are earned only
  for audited work (requests that passed the output checks) after a holding period, and are spendable only on tokens
  of this network. No payment, so no legal, tax or payout work.

## 7. Confidentiality options

- In transit: TLS between client, gateway and nodes; mTLS between sharded stages.
- On the node: **none**. A node can read everything it processes. Confidential computing (for example TEEs on data-centre
  GPUs) is not available on typical volunteer hardware, and it is not planned. The UI must say plainly that public
  nodes can read prompts.

## 8. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Sensitive prompt reaches an unknown operator | required level per request, node level set only by the operator, filter on every stage, no fallback | NIST AC-3, AC-4 (information flow), SC-24; CWE-200, CWE-636 |
| Node claims to be trusted | level never read from the node | CWE-807, CWE-639 |
| Client lowers its own requirement | header can only raise; key minimum set by an admin | NIST AC-6; CWE-285 |
| Wrong or manipulated output | canaries, duplicate checks, digest checks, quarantine | NIST SI-7, SI-10; ADR-005 |
| Fake identities | enrollment limits, contributor accounts with MFA, slow start, reputation per account | NIST IA-2, IA-5; ASVS V2 |
| Privacy of contributor data | scores visible only to admins and the owner of the node | CWE-359 |

This design does not make the network "compliant" with any standard; that needs an assessment.

## 9. How to use it (once built)

```bash
# Gateway for a public network: strangers' nodes are "public"; keys stay "trusted" unless an admin says otherwise.
export GATEWAY_NODE_TRUST=public
export GATEWAY_DEFAULT_MIN_TRUST=trusted

# Promote a known contributor's node after they accepted the contributor terms.
curl -H "Authorization: Bearer $ADMIN_KEY" -d '{"trust":"trusted"}' \
  https://gateway.example/v1/admin/nodes/<node id>/trust
# Go gateway node port: the approval carries the level.
curl -H "Authorization: Bearer $ADMIN_KEY" -d '{"peer_id":"<peer id>","trust":"trusted"}' \
  https://gateway.example/v1/admin/nodes/approve

# A key that may use public nodes (the web app shows the warning first).
curl -H "Authorization: Bearer $ADMIN_KEY" -d '{"name":"demo","min_trust":"public"}' https://gateway.example/v1/admin/keys

# One sensitive request from that key: only private nodes.
curl -H "Authorization: Bearer $KEY" -H "X-P2P-Trust: private" -d '{"model":"llama3.2:1b","messages":[...]}' \
  https://gateway.example/v1/chat/completions
```

## 10. Dependencies

None. Every piece uses what the gateways already have (key store, registry, approvals, state file or Redis).

## 11. Limitations and open questions

- A public node can read every prompt it is given. Trust levels decide who that is; they cannot make it private.
- Duplicate checks cost capacity on trusted nodes, and similarity thresholds need tuning per model.
- IP-based enrollment limits do not stop an attacker with many addresses; accounts with MFA raise the cost but do not
  prove a real person.
- Open question for the owner: credits or payment (section 6).
- Open question: whether the web app should offer public-level keys at all at launch, or only after reputation (section
  4) is built.

## 12. Troubleshooting (once built)

| Symptom | Cause | Fix |
|---|---|---|
| 503 `no_eligible_node` | no online node at the required level | add or approve a node at that level, or (if acceptable) create a key with a lower `min_trust` |
| A contributor's node gets no traffic | it is `public` and keys are `trusted`, or it is quarantined | check `GET /v1/status`; raise it to `trusted` (`POST /v1/admin/nodes/{id}/trust` or an approval) or clear the quarantine |
| `X-P2P-Trust: public` has no effect | the key's `min_trust` is higher | expected: the header can only raise the requirement |
