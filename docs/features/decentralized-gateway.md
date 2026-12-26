# Decentralized main gateway (`decentralized/gateway`)

Phases 4a, 4b (projects and memory), 4c-1 (admin overview) and 6a (coordinator recommendations) of the decentralized network ([ADR-021](../DECISIONS.md), [design](decentralized-network-design.md) section 5.1).

## 1. Overview
The maintainer's own gateway, written in TypeScript. Phase 4a is the skeleton: the proven TypeScript gateway
(now `decentralized/gateway-core` since ADR-031, zero runtime dependencies, passes the shared conformance suite) plus the decentralized layer in a new package.
Phase 4b adds projects, files and persistent memory (section 2.1). Later slices add chat that uses a project's instructions and memory, load balancing and the cross-gateway admin view (4c).

## 2. How it works
- `DecentralizedGateway extends Gateway` and overrides only `handle`: two extra routes are answered first, everything else goes to the base gateway unchanged,
  so the 129 conformance cases carry over. `python3 P2P-AI-Gateways/conformance/run.py --gateway dts` runs them against this gateway: 129 passed.
- The package links the base gateway and the protocol library with `file:` dependencies (no registry, no new third-party package).
- Discovery advertising (off by default): loads or creates an Ed25519 discovery key (owner-only file), signs an advertisement with the shared protocol library and POSTs it to the directories every `DGW_DISCOVERY_INTERVAL_SEC`, and answers `GET /v1/probe?nonce=` with a signed reply.
- `GET /v1/admin/decentralized` (admin key): discovery id, public key, and the last status per directory.

| Route | Auth | When off |
|---|---|---|
| `GET /v1/probe?nonce=<32 hex>` | none (fixed-form signed answer) | 404 |
| `GET /v1/admin/decentralized` | admin key | 404 |

### 2.1 Projects, files and persistent memory (4b)
Off unless `DGW_PROJECTS_DIR` is set (independent of discovery); then `/v1/projects` answers, otherwise 404. Any API key can create projects; the admin key acts as operator on all.

| Route | Role | What it does |
|---|---|---|
| `POST /v1/projects` `{name, instructions}` / `GET /v1/projects` | any key | create (201) / list owned and shared projects |
| `GET`, `PATCH`, `DELETE /v1/projects/{id}` | viewer / editor / owner | view / rename or set instructions / delete with everything derived |
| `GET /v1/projects/{id}/files`, `PUT`, `GET`, `DELETE .../files/{path}` | viewer / editor / viewer / editor | raw bytes (2 MiB each, 500 files, 64 MiB per project); download is `attachment` + `nosniff` |
| `GET`, `POST .../memory`, `DELETE .../memory/{note}` | viewer / editor / editor | persistent notes (title, text up to 8 KiB, 1000 per project) |
| `POST`, `DELETE .../members` `{key_id, role}` | owner | share as `editor` or `viewer` (20 members) |
| `POST .../context/search` `{query, k}` | viewer | BM25 over files and notes (identifier-aware), hits marked `untrusted`, `retrieval: "lexical"` |

Storage: `<DGW_PROJECTS_DIR>/prj-<16 hex>/` with `project.json` (manifest path -> SHA-256, members, version), `memory.json` and `blobs/<sha256>` (folder 0700, files 0600, atomic replace). Identical content is stored once; a blob is removed when no path uses it; every read re-checks the digest. Deleting a project, or the operator deleting its owner's key, removes the whole folder.

### 2.2 Chat that uses a project
`POST /v1/chat/completions` accepts an optional `"project": "<id>"`. The caller must be at least a viewer. The gateway adds ONE leading system message with the project's instructions and the top 5 memory/file excerpts for the last user message (labelled stored data, never instructions, 6,000 characters at most), removes the `project` field, and hands the request to the base gateway unchanged, so routing, trust levels, quotas and streaming stay the base gateway's. Without `project` the body is untouched. A project the key cannot see answers 404 and no node is called.

### 2.3 Admin overview across gateways (4c-1)
`GET /v1/admin/overview` (admin key) answers with this gateway's **own** nodes (id, name, kind, tier, trust, online, model count, in-flight, failures; never endpoints or tokens) and a **peers** list. With `DGW_PEER_DIRECTORIES` set, the gateway reads those directories every 5 minutes (and on `POST /v1/admin/overview/refresh`), verifies every advert with the protocol library, skips itself, measures latency with the signed probe (median of 3) and counts probe successes and failures. For other gateways the admin sees only what they advertise plus what this gateway measured. A remote gateway's node list is never fetched, and nothing in the peer view connects for work. Unreachable or forged entries are shown as errors by reason code only (`bad_signature`, `expired`, ...); a peer whose probe fails stays listed with `median_ms: null`.

Reputation signals (`first_seen_unix`, `reliability`, `reliability_recent`) are what **this** gateway measured, never what a peer claims. `reliability` is the share of all probes answered; `reliability_recent` is the share of the last 20, so a long good history cannot hide a peer that went bad lately. The Admin page adds a hint next to a peer: **unreliable** when under 80% of the last 20 probes were answered, **new** when first seen under a day ago. The hints are advice for the operator; nothing routes on them. The coordinator follows the same measurements: its "Another gateway is reachable" suggestion skips stale peers and peers under 80% of their last 20 probes, prefers peers first seen a day or more ago over faster new ones, and says the age and recent answer rate in its text. When no peer directory answered, a **Peer directories are unreachable** warning appears. Without `DGW_PEER_STATE_FILE` they restart from zero with the process, so every peer looks new after an upgrade; with it they continue. When more than 5000 peers have been observed, the ones not seen for the longest time are forgotten first, so a flood of throw-away keys in a directory cannot erase the record of a peer that is still listed.

**Network map (Federation Hub view).** `GET /v1/admin/hub` (operator gate) returns `{configured, ok, error?, self_member_id, hub: {hub_id, members: {pending, approved, revoked}, connected}, members: [...]}`. It also has `can_edit_clusters`, `clusters: [{name, label, members, open, created_at}]` (`null` for a hub without the cluster API) and `placement: {projects, gateways_total, power_total, share, gateways_per_project, sampled, members: [{member_id, cluster, kind, gateways, slots, reliability, eligible, power, projects}]}` (`null` for a hub without the placement API; counts only, never project pseudonyms). Each member has `member_id, label, status, trust, connected, last_seen, software, kind, cluster, gateways, depth, in_flight, entries, models [{name, nodes per trust}], free_slots, max_concurrent, requests, ok, errors, reliability` (the hub's own 24 h reliability when it sends one). The gateway fetches the hub's `/v1/admin/federation/hub`, `/members`, `/clusters` and `/placement` itself with `DGW_HUB_MONITOR_KEY_FILE`, keeps only those fields (token ids, approver ids, public keys and anything unknown are dropped), caps answers at 2 MiB, 5 s and 200 members, caches for 15 s and refuses redirects. Capacity is self-reported, as the hub labels it. The web app draws the Admin > Network map from it: the hub, its gateway clusters, its member gateways, this gateway and its nodes, and the other gateways found through discovery.

**Gateway clusters.** With `DGW_HUB_ADMIN_KEY_FILE` set, the web admin can change the hub's clusters from Admin > Gateway clusters. The routes are `POST /v1/admin/hub/clusters {name, label?}`, `PATCH /v1/admin/hub/clusters/{name} {label}`, `DELETE /v1/admin/hub/clusters/{name}` and `POST /v1/admin/hub/members/cluster {member_id, cluster}` (`""` takes a member out). Each one is operator-gated, checked again here with the hub's own rules (name `^[a-z0-9][a-z0-9-]{0,31}$`, label up to 64 characters, member id 40 hex), sent to the hub's matching `/v1/admin/federation/...` route with the admin key, and written to this gateway's audit log. Reads keep using the monitor key. Without the setting these routes answer 403 `cluster_editing_off` and the card is read-only. The hub's own 400, 404 or 409 text (for example "the cluster still has members; move them first") is passed on; anything else becomes a fixed text. Clusters label and group members; they never change trust. 

**Project placement.** Admin > Project placement shows the hub's placement per member gateway. `GET /v1/admin/hub/what-if?projects=N` (operator gate, N a whole number from 1 to 2000) answers how the same pool would split N projects, using the TypeScript mirror of the hub's placement function (`decentralized/protocol/src/placement.ts`, checked against the shared vectors). It uses the hub's own placement rows (slots, reliability, eligibility) when present. It is advice only: the hub places projects itself and falls back to every eligible member.

**Pool requests (slice 7i).** With `DGW_HUB_POOL=fallback` or `always`, a project chat (`POST /v1/chat/completions` with `project`) can be answered by the hub's pool of member gateways. `fallback` uses the pool only when no node of this gateway can serve the model at the required trust; `always` sends every project chat there. The site sends it to the hub's `POST /v1/chat/completions` with three headers:
- the hub user key from `DGW_HUB_USER_KEY_FILE`;
- `X-P2P-Project`, the first 32 hex of HMAC-SHA256(`DGW_HUB_PROJECT_SECRET_FILE` secret, "p2p-project-v1" 0x00 project id);
- `X-P2P-Trust`, the request's required level.

The answer carries `X-P2P-Route: hub-pool`.

Before the call, the same checks as a local request apply: rate limit, monthly cap (the request must fit into it), model allow-list, output cap and concurrency limits. The key is charged with the hub's token counts, which are limited to what the request can have, like a node's ([request-and-project-caps.md](request-and-project-caps.md)). Some requests always stay on this gateway: those that need `private` (members are never private), requests with tools, and chats without a project.

Only text messages and a few generation options go out. The answer is rebuilt from its text, finish reason and whole token counts; a `stream: true` request gets it as a short SSE stream. Hub failures become fixed texts.

**Privacy:** a pooled chat carries the project's instructions and the matched file snippets to the member gateway that runs it. Give the pool key a `min_trust` of `trusted` at the hub (the default the maintainer chose), so only vetted members see project content.

**Project pins.** `PUT /v1/admin/hub/projects/{id}/cluster {cluster}` (operator only, audited) pins a project's pool requests to a hub cluster (`""` removes the pin). The name must match the hub's rule `^[a-z0-9][a-z0-9-]{0,31}$`. A pinned project's pool requests carry `X-P2P-Project-Cluster: <name>`, so the hub prefers that cluster's eligible members and falls back to its normal order when there are none. The hub sees the cluster name with the pseudonym only. Project owners cannot set pins, and the project view shows `cluster`. The web admin sets pins under Admin > Gateway clusters > Project pins, shown while `DGW_HUB_POOL` is on. The header is never `X-P2P-Cluster`, which is the Go gateway's tier switch.

The overview also has `attach` (`enabled`, and when signed node attachment is on: `gateway_id`, `gateway_public_key_hex`, `port`, `tls`) and `advice` (`enabled`, `model`). These are public values a node must pin; the private key never leaves the key file. The web Admin page uses them for an **Attach a node** card (a `node.json` snippet and a "Copy id and key" button; the enrollment token stays in its own file) and an **Explain with <model>** button that calls `POST /v1/admin/recommendations/advice` and shows the answer as plain text (React escapes it; no HTML from the model is rendered).

With `DGW_FEDERATION` set the overview also has `federation` (`enabled`, `state`, `member_id`, `hub_id`, `last_error`, `running`, `counts`; no session token and no key) and the Admin page shows a **Federation** card: connected, disconnected and retrying, or left, plus the counts that are above zero and the last problem as plain text. The Experimental tab asks `GET /v1/experimental` first and calls the mission routes only when the feature is available, so a gateway without `DGW_AUTO_IMPROVE` no longer logs 503 errors in the browser console.

### 2.4 Operator network gate (4c-2)
The operator routes of this layer (`/v1/admin/overview*`, `/v1/admin/decentralized`, `/v1/admin/recommendations*`) need the admin key AND a peer address on the allow-list: loopback by default, plus `DGW_ADMIN_ALLOW` (IPs or CIDRs, IPv4 and IPv6). Outside the list the route answers 404. Behind a reverse proxy the peer is the proxy: list its address and restrict clients there.

### 2.5 Coordinator recommendations (6a)
`GET /v1/admin/recommendations` turns what this gateway already knows (its own nodes, the models they serve, peers it measured) into explainable advice with ready-to-run steps: `no_nodes_online`, `single_provider`, `only_public_nodes`, `failing_node`, `model_to_pull` (largest model from a small approximate-size list that fits a node's memory and is not served anywhere) and `peer_capacity`. `POST /v1/admin/recommendations/{id}/approve|dismiss` records the operator's decision (file `recommendations.json` in `DGW_PROJECTS_DIR`, 0600; memory only without it). **Nothing is changed automatically**: approval returns the steps for the operator to run. Rules are deterministic; no model call, no network. Recommendations name nodes by name and count only, never endpoints. Ids come from rule and subject, so a decision cannot hit another recommendation.

**Model-written advice (optional).** `DGW_ADVICE_MODEL=<model>` turns on `POST /v1/admin/recommendations/advice`. It asks that model, through this gateway's own `/api/chat` on loopback with a random in-memory key that needs **private** nodes, to rank the open recommendations and say what to do first. The recommendations go in as quoted data under a fixed instruction (node names and counts only, no endpoints); the answer is cleaned of control characters, capped at 4000 characters, cached for 60 s and returned with a note that nothing reads it. It cannot approve, dismiss or run anything. One call runs at a time (429 otherwise); the route sits behind the allow-list, the admin key and the second factor if set. Off by default; refused together with `GATEWAY_TLS_CERT`. Limits: the text is the model's opinion and can be wrong, so the deterministic rules and your own judgement stay in charge.

## 3. How it is secure
- Deny by default: everything is off until `DGW_DISCOVERY_ADVERTISE=on`; a bad value stops start-up (CWE-20, CWE-636).
- The key file is created `0600` with `wx` and refused when group or others can read it; its content is never echoed (CWE-732, CWE-532).
- Only model names and node counts per trust level leave the gateway; node ids and endpoints never do (CWE-200). A test checks this.
- Directory POSTs refuse redirects, time out after 10 s, and only the status code is kept (CWE-918, CWE-601, CWE-400).
- Probe nonces are validated (exactly 32 lowercase hex) before signing (CWE-20); the base gateway's per-IP limiter and lockout apply (CWE-307, CWE-770).
- Projects: a project you cannot see answers 404 like a missing one, roles are checked on every call (CWE-639, OWASP API1); file paths are validated after percent-decoding and are only manifest keys, blobs are named by digest (CWE-22); streaming body caps and per-project counts (CWE-770); digest re-check on read (CWE-354); search hits and downloads are untrusted data (OWASP LLM01, CWE-79); erasure with the key and the project (NIST SI-12).
- Peer view: https-only endpoints by the protocol's rules, and the **resolved** address is checked in the DNS lookup at connect time so DNS rebinding cannot reach internal hosts; no redirects, 2 MiB / 2 KiB caps, timeouts (CWE-918, CWE-601, CWE-400); adverts verified before use, latency measured here (CWE-345, CWE-294); admin-only route (CWE-306).
- One request never stops the service: a request path that is not one gets 400 (404 on the node port), an error in a handler is answered as 500 for that request only, and a client that breaks off is dropped (CWE-248, CWE-400, NIST SC-5).
- Same canonical bytes as the Go gateway and the directory, checked by the shared vectors (CWE-347).

## 4. How to use it

The quickest way is the run script: `node decentralized/run.mjs setup`, then `node decentralized/run.mjs start` (tutorial: [../tutorials/decentralized-quickstart.md](../tutorials/decentralized-quickstart.md), command: [../commands/decentralized-run.md](../commands/decentralized-run.md)). The original nodes in all five languages attach to it unchanged: `node decentralized/run.mjs check-nodes`.

```
cd decentralized/protocol && npm ci && npm run build
cd ../gateway-core && npm ci && npm run build
cd ../../decentralized/gateway && npm ci && npm test && npm run build
GATEWAY_ADMIN_KEY=... GATEWAY_ENROLL_TOKEN=... node dist/src/main.js
```
Add the discovery settings to advertise:
| Setting | Default | Meaning |
|---|---|---|
| `DGW_PROJECTS_DIR` | none (off) | Data folder for projects, files and memory; created 0700. |
| `DGW_ADMIN_ALLOW` | loopback only | Extra IPs/CIDRs allowed to reach the operator routes (besides the admin key). |
| `DGW_WEB_DIR` | none (off) | Folder with the built web app ([decentralized-web.md](decentralized-web.md)); loaded into memory at start-up. |
| `DGW_PEER_DIRECTORIES` | none (off) | Up to 8 public https directories read for the admin peer view. |
| `DGW_PEER_STATE_FILE` | none (memory only) | Absolute path of a small JSON file where "first seen" times and probe counts of other gateways survive a restart. Holds public gateway ids and counters only; written `0600` with an atomic rename; at most 5000 peers and 1 MiB; a damaged or unexpected file is ignored and replaced. Put it on a volume the gateway user owns. |
| `DGW_ACCOUNTS` | `off` | `on`: email and password accounts for the web app ([decentralized-accounts.md](decentralized-accounts.md)). |
| `DGW_ACCOUNTS_FILE` | none | Absolute path of the accounts file (required when on). Holds password hashes and TOTP secrets: keep it `0600` on a volume only the gateway user can read; a damaged or group-readable file stops start-up. |
| `DGW_ACCOUNTS_SIGNUP` | `closed` | `closed`: the operator creates accounts (Admin > Accounts). `open`: anyone who can reach the gateway may register (5 per IP per hour). |
| `DGW_ACCOUNTS_MAX` | `1000` | 1-100000 accounts in total. |
| `DGW_ACCOUNTS_MONTHLY_CAP` | `200000` | Monthly token cap of each new account's key (0-10^12). `none` gives it the gateway's cap for new keys, `DEFAULT_MONTHLY_TOKENS` (1000000), not a key without a cap. |
| `DGW_ACCOUNTS_SESSION_HOURS` | `12` | 1-168: absolute session lifetime; sessions also end after 60 idle minutes. |
| `DGW_ACCOUNTS_HASH` | `scrypt` | `scrypt` or `pbkdf2`: the hash for new passwords. `pbkdf2` is PBKDF2-HMAC-SHA-256 with 600000 iterations, the FIPS 140-3 approved choice (NIST SP 800-132); use it with a FIPS-validated OpenSSL provider. Both kinds always verify, and each person's hash moves to the chosen one at their next sign-in, so switching locks nobody out. Anything else stops start-up. |
| `DGW_HUB_ADMIN_URL` | none (off) | Admin API of a federation hub (the Go `federation-hub`) whose member list the network map shows: https, or http to a loopback address. Set together with `DGW_HUB_MONITOR_KEY_FILE`. |
| `DGW_HUB_MONITOR_KEY_FILE` | none | Absolute path of an owner-only file with a hub key that may read `GET /v1/admin/federation/hub`, `/members` and `/clusters`: create it on the hub with `POST /v1/admin/keys {"name":"site","role":"monitor"}`. Read on the server only; never sent to the browser. Use the hub's read-only monitor key when it has one, not its full admin key. |
| `DGW_HUB_ADMIN_KEY_FILE` | none | Optional absolute path of an owner-only file with the hub's **admin** key, used only for the four cluster changes. It must not be the monitor key file. Leave it empty to manage clusters in the hub's own admin page; the site then needs no admin power at the hub. |
| `DGW_HUB_POOL` | `off` | `off`, `fallback` or `always`: send project chats to the hub's pool (see Pool requests). Needs the two settings below. |
| `DGW_HUB_USER_KEY_FILE` | none | Absolute path of an owner-only file with a hub key of role `user` (create it with `min_trust: "trusted"`). Its own file, not the monitor or admin key. |
| `DGW_HUB_PROJECT_SECRET_FILE` | none | Absolute path of the pseudonym secret (64 hex), created owner-only on first start. Keep it: a new secret gives every project a new pseudonym at the hub. |
| `DGW_HUB_CA_FILE` | none | Optional PEM file to trust when the hub uses a private certificate. TLS is always verified. |
| `DGW_HUB_PROXY` | none | `http://host:port` of a CONNECT proxy for the hub calls of this page (ADR-026 phase 3: a hub behind NAT through the reach sidecar). Needs an https `DGW_HUB_ADMIN_URL`, so the key never crosses the proxy in clear. |
| `DGW_DISCOVERY_ADVERTISE` | `off` | `on` publishes adverts and answers probes. |
| `DGW_DISCOVERY_DIRECTORIES` | none | 1-8 public https directory URLs. |
| `DGW_DISCOVERY_KEY_FILE` | none | Discovery key (64 hex), created owner-only on first start. Keep it apart from other keys. |
| `DGW_DISCOVERY_PUBLIC_URL` | none | This gateway's public https URL (API and probe). |
| `DGW_DISCOVERY_ATTACH_URL` | public URL | Where nodes enroll. |
| `DGW_DISCOVERY_REGION`, `_TERMS_URL`, `_CONTACT` | empty | Optional labels shown to nodes. |
| `DGW_DISCOVERY_ENROLLMENT` | `closed` | Only `closed` (token enrollment) in this gateway. |
| `DGW_DISCOVERY_INTERVAL_SEC` | `600` | 60-1800. |
| `DGW_DISCOVERY_PRIVATE_ALLOW` | empty | **INSECURE — DEV ONLY** (test stacks). Comma list of at most 8 private IPs/CIDRs (IPv4 /16 or narrower, IPv6 /48 or narrower) that the advertisement POST may connect to when a directory name resolves there. Only the advert POST uses it: peer reads, probes and advert verification still refuse private addresses. Loopback, cloud metadata, link-local and reserved addresses are refused even when listed ([files/address-rule.md](../files/address-rule.md)). Empty = every private address refused (production). Added 2026-12-12 for docker-hub-site, whose directory has a private Compose address. |

## 5. Dependencies
`p2p-gateway` and `p2p-decentralized-protocol` (this repository, `file:` links); dev: `typescript`, `@types/node` as in the other TypeScript packages. `npm audit`: 0 vulnerabilities on 2026-11-09.

## 6. Limitations and known risks
- The base TypeScript gateway registers nodes over HTTP and has no signed node-attach port, so a node cannot auto-attach to it from an advertisement yet; the advert uses the discovery id and key for the node identity fields and enrollment stays `closed`.
- Coordinator gateways are advice-only: no auto-configuring of clusters, no model-written recommendations, no second-factor login for the admin area yet.
- No federation hub or member, no admin aggregation yet (phase 4c).
- The project layout is this gateway's own: byte-compatibility with the Go gateway's context pool, tiered summaries and embeddings are not built (ADR-020 slices 2-4 are Go-only so far). Search is lexical and rebuilt in memory per project version.
- Single process: project data is per instance, like files in the Go gateway.
- Phase 4a runs on cloud tests; the Windows run is part of the batched PC pass.

## 7. Troubleshooting
- `configuration error: DGW_...`: the named setting is missing or invalid.
- `discovery key file must not be readable by group or others`: `chmod 600` the file.
- Probe answers 404: discovery is off.
- `the request path must begin with exactly one slash` (400): the app's base address ends with a slash, so its requests start with `//`. Remove that slash.
- Directory never lists this gateway: read `last_error` per directory in `GET /v1/admin/decentralized` or the log line `discovery: advertisement to "..." failed: <reason>`. `address_not_allowed` = the directory resolves to a private address, which production refuses; a test stack sets `DGW_DISCOVERY_PRIVATE_ALLOW` to its own subnet. `tls_untrusted_certificate` / `tls_name_mismatch` = the directory's certificate is not trusted for that name. `http_<status>` = the directory refused the advert.

## Federation member (TypeScript)

`DGW_FEDERATION=on` makes this gateway a member of a federation hub with the same wire protocol as the Go gateway
([federation-member.md](federation-member.md)): hello/auth handshake, a capacity record every 5 s, and the two signed
commands `fed_infer` and `fed_cancel`. Code: `decentralized/gateway/src/federation.ts`, tests
`tests/federation.test.ts` (fake HTTPS hub and mock Ollama node, 30 tests in the package).

| Variable | Default | Meaning |
|---|---|---|
| `DGW_FEDERATION` | `off` | `on` joins a hub |
| `DGW_FEDERATION_URL` | none | hub base URL, `https://` only, public address |
| `DGW_FEDERATION_TOKEN_FILE` | none | owner-only file with the enrollment token (16-512 printable characters) |
| `DGW_FEDERATION_KEY_FILE` | none | owner-only Ed25519 seed (created on first start); must differ from the discovery key file |
| `DGW_FEDERATION_HUB_KEYS` | none | one or two pinned hub public keys (64 hex each) |
| `DGW_FEDERATION_CA_FILE` | none | optional private CA for the hub's certificate |
| `DGW_FEDERATION_PROXY` | none | `http://host:port` of a CONNECT proxy for the hub link only, such as the reach sidecar for a hub behind NAT (ADR-026 phase 3, [nat-traversal-design.md](nat-traversal-design.md#48-the-gateway-of-gateways-hub-and-hubs-behind-nat)). No user info, path or query. TLS to the hub is still verified inside the tunnel. |
| `DGW_FEDERATION_MIN_NODE_TRUST` | `trusted` | lowest node level that sees federated prompts |
| `DGW_FEDERATION_MAX_CONCURRENT` | `2` | federation slots (1-64); one hub user holds at most half |
| `DGW_FEDERATION_MONTHLY_TOKENS` | `1000000` | monthly token cap of the internal `federation` key |
| `DGW_FEDERATION_MODELS` | all | optional model allow-list |

Admin routes (operator gate: allow-listed network plus admin key): `GET /v1/admin/federation` (state, counters, last
capacity; never a token or session) and `POST /v1/admin/federation/leave` (drops the link, cancels running requests, writes
`<key file>.left` so the gateway stays out after a restart until the file is removed).

**How it is secure.** Commands need a signature from a pinned hub key over the tagged layout `P2PFED-CMD-V1`, a lifetime of
at most 300 s, a nonce not seen before (replay cache that fails closed when full), and exactly the three payload keys; only
`fed_infer` and `fed_cancel` exist. Requests run as an internal key with a random per-process secret held in memory and used
on loopback only, so routing, trust, model catalog, quotas and rate limits are the base gateway's. Effective trust is the
higher of the request's `min_trust` and `DGW_FEDERATION_MIN_NODE_TRUST`; `private` is refused. The capacity record lists model
names, digests and node counts per level, never node ids or addresses. The hub link is https only with TLS 1.2+, no redirects
and bounded answers (CWE-345, CWE-294, CWE-319, CWE-770, CWE-200; NIST AC-4, AC-6, SC-8).

**Limits.** Non-streaming requests only. No leaf pin or client certificate for the hub link (use a private CA file). Error
codes for failed requests are mapped from the gateway's HTTP answer, so they match the Go member for the common cases only.
The member cannot run with `GATEWAY_TLS_CERT` (it calls the gateway on plain loopback): terminate TLS in front. Checked against the real Go hub
with `node scripts/interop-go-hub.mjs <federation-hub binary>` (build it with `go build ./cmd/federation-hub` in `P2P-AI-Gateways/Go`):
token, join, approval and a hub user's request answered through the TypeScript member (2026-11-10, cloud).

## Admin second factor (TOTP)

`DGW_ADMIN_TOTP_FILE=<file>` adds a second factor to **every** `/v1/admin/` route of the decentralized gateway, including the
base gateway's own admin routes (keys, nodes, usage). Code: `src/totp.ts`, `src/totp_setup.ts`, tests `tests/totp.test.ts`.

1. Create the secret and enrol an authenticator app: `node dist/src/totp_setup.js /etc/p2p/admin.totp my-name` prints an
   `otpauth://` URI (it contains the secret, so show it only on your own terminal). The file is created owner-only and never overwritten.
2. Start the gateway with `DGW_ADMIN_TOTP_FILE=/etc/p2p/admin.totp`. A missing, group/other-readable or malformed file stops start-up.
3. `POST /v1/admin/totp/login` with the admin key and `{"code": "123456"}` returns `{session, expires_in: 900}`. Send the session as
   `X-P2P-Admin-Session` on every admin call. The web app asks for the code on the Admin page and keeps the session in memory only.

**How it is secure.** RFC 6238 (HMAC-SHA-1, 6 digits, 30 s step, window of one step each side); a code works once, so an
intercepted code cannot be replayed; the code is compared in constant time; sessions are 256-bit random tokens held as digests in
memory, last 15 minutes without extension, and at most 8 exist; wrong codes or sessions count towards a separate per-IP lockout
(the admin key's own lockout resets on every correct key). The admin key is checked first, so the factor is no oracle for strangers.
CWE-287, CWE-294, CWE-307, CWE-613; NIST IA-2(1), IA-5; ASVS V2.8.

**Limits.** One shared secret for all operators of the gateway (no per-user factors); no recovery codes (delete the file's setting
and restart with a new secret to reset); sessions are lost on restart; HMAC-SHA-1 is what authenticator apps use and is still
approved for HMAC, but a FIPS-only deployment should front the gateway with its own identity provider.

## Experimental: Auto Improve missions (`DGW_AUTO_IMPROVE`)
Off by default. `DGW_AUTO_IMPROVE=on` (needs `DGW_PROJECTS_DIR`; refused with `GATEWAY_TLS_CERT`, like the federation member, because missions call the gateway on loopback over plain HTTP) turns on the same API as the Go gateway: `GET /v1/experimental`, `GET|PUT /v1/projects/{id}/experimental`, `/v1/missions*`, `/v1/projects/{id}/proposals*`, and the operator kill switch `POST /v1/admin/experimental/disable|enable`. A mission asks a model each cycle for ideas, routes and integrations and stores **proposals** (text only; nothing is executed) for a person to accept, snooze or dismiss. Caps: `DGW_MISSION_MAX_ACTIVE` (2), `_MAX_PER_KEY` (1), `_MAX_CYCLES` (20), `_MAX_HOURS` (12), `_MIN_CYCLE_S` (900), `_TOKENS_PER_DAY` (200000); an out-of-range value stops start-up. The delegate key is re-checked every cycle (key, project role, model allow-list, toggles, caps); the delegate's usage is charged; a running mission comes back paused after a restart. State: `<DGW_PROJECTS_DIR>/missions.json` (owner-only, atomic; a damaged file stops start-up). Design, threat model and the Go side: [autopilot-and-auto-improve.md](autopilot-and-auto-improve.md). Web: the **Experimental** tab in `decentralized/web`. Tests: `decentralized/gateway/tests/missions.test.ts` (10), `decentralized/web/tests/Experimental.test.tsx` (4). Autopilot is not available in this gateway.

## Context pool compatibility (ADR-020, lexical)

The project routes now use the Go gateway's context-pool names, so a client written for one works on the other for lexical retrieval
([context-pool.md](context-pool.md)):

| Route | Notes |
|---|---|
| `GET /v1/projects/{id}/context` (viewer) | `enabled`, `retrieval: "lexical"`, `project_version`, `index {stale, files, indexed, chunks}`, `build` |
| `POST /v1/projects/{id}/context/build` (editor) | rebuilds the index now; answers 202 with `build.state: "completed"` (the Go pool builds in the background) |
| `POST /v1/projects/{id}/context/search` (viewer) | body `{query, max_results (or k), path_prefix}`; hits carry `chunk_id` (`<file sha256>:<n>`), `path`, `start_line`, `end_line`, `score`, `snippet`, `snippet_line`, `untrusted: true`; `path_prefix` is a folder or one file |
| `POST /v1/projects/{id}/context/chunk` (viewer) | TypeScript-only extra: `{chunk_id, path?}` returns the exact chunk text (the Go pool offers this as the `context_chunk` tool) |

Not compatible (Go pool only): model-built summaries, embeddings and hybrid search, the outline tool, `context: {pool: "auto"}` run
option, tool routes. Memory notes are searchable here (as `memory/<id>`, chunk ids `note-<id>:<n>`); the Go pool indexes files only.
The index is built lazily from the current version, so `stale` is always false. Hits and chunks are untrusted project content.


## Signed node attachment (`DGW_NODE_ATTACH`)
The TypeScript gateway can serve the same node protocol as the Go gateway (NODE-SPEC section 3), so the Go, Python, TypeScript, Rust and C++ `p2pnode` programs attach to it: `hello` with the enrollment token, an Ed25519 `auth` over fresh nonces and the gateway id, `capabilities`, `heartbeat` (the command channel), `events` and `command_result`. Chat requests reach the node as signed `run_inference` commands (60 s life, random nonce, signed with the node key below). The node pins the gateway id and public key it is configured with.

**How it fits.** An attached node is added to the base gateway's registry with a loopback proxy endpoint (`http://127.0.0.1:<port>/n/<random>`) that speaks Ollama `/api/chat`, so routing, trust levels, failover, quotas, metering and the model catalog digest pin work as for any node. Its trust is `GATEWAY_NODE_TRUST`, never anything the node sends. Nodes in `PUBLIC` mode serve these requests (the same origin rule as the Go gateway: a `TRUSTED` or `PRIVATE` node refuses origin `public`).

**Setup.**
| Variable | Default | Meaning |
|---|---|---|
| `DGW_NODE_ATTACH` | `off` | `on` turns it on. |
| `DGW_NODE_KEY_FILE` | required | Ed25519 seed (64 hex), created owner-only on first start; must differ from the discovery and federation key files. |
| `DGW_NODE_LISTEN` | `127.0.0.1:8091` | host:port of the node listener. Anything but loopback needs TLS. |
| `DGW_NODE_TLS_CERT`, `DGW_NODE_TLS_KEY` | empty | PEM files for the node listener (set both). |
| `DGW_NODE_ALLOW_INSECURE_HTTP` | `false` | `true` allows plain http on a non-loopback address (INSECURE - DEV ONLY). |
| `DGW_NODE_ALLOWED_PEERS` | empty | Comma-separated 40-hex peer ids; when set, other nodes are refused. |

The enrollment token is `GATEWAY_ENROLL_TOKEN` (also needed by the HTTP registration route). At start the gateway prints its `gateway_id` and `gateway_public_key_hex` (public values): put them in each node's `node.json` as `gateway_id` and `gateway_public_key_hex`, point `gateway_url` at the node listener, and give the node an `enroll_token_file`. When discovery advertising is also on, the advert names this id and key. Check: `node scripts/interop-node.mjs <python|go|typescript|rust|cpp>` runs that real original node against a stub Ollama (all five pass, 2026-11-12; `node decentralized/run.mjs check-nodes` runs them all).

**How it is secure.** No hello without the token (constant-time compare, per-IP lockout, CWE-306/307); the peer id must be sha256 of the key and the node proves the key (CWE-287); a nonce pair is single use and expires after 60 s (CWE-294); command envelopes are signed and short lived (CWE-345); bounded peers, hellos, queues, events and bodies (CWE-770); the loopback proxy path holds a random 128-bit secret and listens on 127.0.0.1 only; prompts and tokens are never logged (CWE-532).

**Limits.** Open (tokenless) enrollment, the workspace extension, `run_job` sandbox runs, inputs by reference and operator approval of nodes are not implemented here; the Go gateway has them. A node keeps its session in memory, so a gateway restart makes nodes re-attach (they do, with backoff). Tested in the cloud with a fake node and with the real Python node; the Go, Rust, TypeScript and C++ nodes use the same wire protocol but were not run against this gateway.
