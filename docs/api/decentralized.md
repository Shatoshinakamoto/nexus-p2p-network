# Decentralized gateway and discovery directory API

The decentralized side (`decentralized/`) is the opt-in, public-facing part of P2P-AI: a gateway with a mobile web app
for ordinary people, and a discovery directory where gateways publish signed adverts. Everything is off by default.
Overview: [decentralized/README.md](../../decentralized/README.md). Step by step:
[decentralized-quickstart.md](../tutorials/decentralized-quickstart.md).

## Decentralized gateway

* **Base URL:** `http://127.0.0.1:8180` from `node decentralized/run.mjs start`. TLS is required off this machine.
* **Node port:** `DGW_NODE_LISTEN` (default `127.0.0.1:8091`), with the same node attachment steps as the Go gateway:
  [node-port.md](node-port.md#node-attachment-protocol-go-gateway-node-port).
* **Source:** `decentralized/gateway/src/` (`dgateway.ts` adds the routes, `account_routes.ts`, `project_routes.ts`,
  `mission_routes.ts`). Guide: [decentralized-gateway.md](../features/decentralized-gateway.md).

The gateway **is** the former TypeScript reference gateway (now `decentralized/gateway-core`, package `p2p-gateway`, ADR-031) with routes added
on top. Every base route works unchanged: health, metrics, the OpenAI and Ollama APIs, keys, usage and admin. They are
listed on [gateway.md](gateway.md#other-gateway-languages) under "TypeScript". This page lists only what is added.

A request path must begin with exactly one slash; anything else answers 400 `invalid_request` before a key is read. A base
address that ends with a slash is the usual cause (`http://127.0.0.1:8180/` + `/v1/models`).

### Chat with a project

| Method | Path | Auth | What it does |
|---|---|---|---|
| `POST` | `/v1/chat/completions` | key or account session | As the base route, plus an optional `project` id: the project's instructions and the best memory and file excerpts are added as clearly marked context |

### Projects (files, memory, members, context)

These projects are this gateway's own: instructions, files, memory notes and members. Roles are owner, editor and viewer.

| Method | Path | Auth | What it does |
|---|---|---|---|
| `POST` | `/v1/projects` | key | Create `{name, instructions?}` |
| `GET` | `/v1/projects` | key | The caller's projects, owned or shared |
| `GET` | `/v1/projects/{id}` | viewer | The project |
| `PATCH` | `/v1/projects/{id}` | editor | Rename it or set instructions |
| `DELETE` | `/v1/projects/{id}` | owner | Delete it, with its files, memory and missions |
| `GET` | `/v1/projects/{id}/files` | viewer | List files |
| `PUT` | `/v1/projects/{id}/files/{path}` | editor | Store a file (raw bytes) |
| `GET` | `/v1/projects/{id}/files/{path}` | viewer | Download a file, always as an attachment |
| `DELETE` | `/v1/projects/{id}/files/{path}` | editor | Delete a file |
| `GET` | `/v1/projects/{id}/memory` | viewer | List memory notes |
| `POST` | `/v1/projects/{id}/memory` | editor | Add a note `{title, text}` |
| `DELETE` | `/v1/projects/{id}/memory/{note}` | editor | Delete a note |
| `POST` | `/v1/projects/{id}/members` | owner | Add or change a member `{key_id, role}` |
| `DELETE` | `/v1/projects/{id}/members` | owner | Remove a member `{key_id}` |
| `GET` | `/v1/projects/{id}/context` | viewer | Search index state, the same shape as the Go context pool |
| `POST` | `/v1/projects/{id}/context/build` | editor | Rebuild the index now |
| `POST` | `/v1/projects/{id}/context/search` | viewer | Ranked chunks `{query, max_results\|k, path_prefix}` over files and memory, marked untrusted |
| `POST` | `/v1/projects/{id}/context/chunk` | viewer | The exact text of one chunk `{chunk_id, path?}` |

### Experimental (Auto Improve and Autopilot)

Same routes and fields as the Go gateway ([gateway.md](gateway.md#experimental-features-auto-improve-autopilot-experience-self-training)).

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/v1/experimental` | key | What this gateway offers and the key's use today |
| `GET` · `PUT` | `/v1/projects/{id}/experimental` | member · owner | The project's toggles |
| `GET` | `/v1/projects/{id}/proposals` | member | Auto Improve results |
| `POST` | `/v1/projects/{id}/proposals/{proposal_id}/accept` | editor | Accept |
| `POST` | `/v1/projects/{id}/proposals/{proposal_id}/dismiss` | editor | Dismiss |
| `POST` | `/v1/projects/{id}/proposals/{proposal_id}/snooze` | editor | Snooze |
| `POST` · `GET` | `/v1/missions` | editor · key | Start a mission, or list the key's missions |
| `GET` | `/v1/missions/stats` | key | Counters |
| `GET` | `/v1/missions/{id}` | the mission's key or owner | One mission |
| `GET` | `/v1/missions/{id}/events` | same | Status log, `?after=N` |
| `POST` | `/v1/missions/{id}/pause` · `/v1/missions/{id}/resume` · `/v1/missions/{id}/stop` | same | Control a mission |
| `POST` | `/v1/admin/experimental/disable` · `/v1/admin/experimental/enable` | operator | Kill switch |

### Accounts (email and password, optional)

All account routes answer 404 while `DGW_ACCOUNTS` is off. Guide: [decentralized-accounts.md](../features/decentralized-accounts.md).

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/v1/accounts/config` | none | `{enabled, signup}` |
| `POST` | `/v1/accounts/register` | none, only when sign-up is open | Create an account `{email, password, name?}` |
| `POST` | `/v1/accounts/login` | none | Sign in `{email, password, code?}`; answers `{token, expires_in, account}` (`dgs_...` session) |
| `GET` | `/v1/accounts/me` | account session only | The account |
| `POST` | `/v1/accounts/logout` | account session only | End the session |
| `POST` | `/v1/accounts/password` | account session only | Change the password `{current, new}` |
| `POST` | `/v1/accounts/totp/setup` | account session only | Start two-step sign-in: a new TOTP secret |
| `POST` | `/v1/accounts/totp/enable` | account session only | Confirm `{code}` |
| `POST` | `/v1/accounts/totp/disable` | account session only | Turn it off `{password, code}` |
| `GET` | `/v1/admin/accounts` | operator | Every account, sign-up state and the limit |
| `POST` | `/v1/admin/accounts` | operator | Create an account `{email, name?}`; the one-time password is returned once |
| `POST` | `/v1/admin/accounts/{id}/disable` · `/v1/admin/accounts/{id}/enable` | operator | Disable or enable an account |
| `DELETE` | `/v1/admin/accounts/{id}` | operator | Delete an account and everything its key holds |

### Operator overview, discovery and federation

"operator" means the admin key from loopback or an address listed in `DGW_ADMIN_ALLOW` (others get 404), plus an admin
session when `DGW_ADMIN_TOTP_FILE` is set.

| Method | Path | Auth | What it does |
|---|---|---|---|
| `POST` | `/v1/admin/totp/login` | admin key | Second factor for the operator: `{code}` returns an admin session for the other admin routes |
| `GET` | `/v1/admin/overview` | operator | Own nodes, other gateways with reputation, recommendations |
| `POST` | `/v1/admin/overview/refresh` | operator | Re-read the directories now |
| `GET` | `/v1/admin/hub` | operator | Federation hub view for the network map: `{configured:false}`, or hub totals, clusters and allow-listed members (needs `DGW_HUB_ADMIN_URL` and `DGW_HUB_MONITOR_KEY_FILE`) |
| `GET` | `/v1/admin/hub/what-if?projects=N` | operator | How the hub's pool would split N (1-2000) projects, by the placement mirror; advice only |
| `PUT` | `/v1/admin/hub/projects/{id}/cluster` | operator | Pin a project's pool requests to a hub cluster `{cluster}` (`""` = no pin); sent as `X-P2P-Project-Cluster` |
| `POST` | `/v1/admin/hub/clusters` | operator | Create a gateway cluster on the hub `{name, label?}` (needs `DGW_HUB_ADMIN_KEY_FILE`, else 403) |
| `PATCH` | `/v1/admin/hub/clusters/{name}` | operator | Relabel a cluster `{label}` |
| `DELETE` | `/v1/admin/hub/clusters/{name}` | operator | Delete an empty cluster (409 while it has members) |
| `POST` | `/v1/admin/hub/members/cluster` | operator | Move a member gateway `{member_id, cluster}`; `""` = no cluster |
| `GET` | `/v1/admin/recommendations` | operator | Advice for the operator; nothing changes until they act |
| `POST` | `/v1/admin/recommendations/advice` | operator | Ask the model for written advice on the current state |
| `POST` | `/v1/admin/recommendations/{id}/approve` · `/v1/admin/recommendations/{id}/dismiss` | operator | Record a decision on one recommendation |
| `GET` | `/v1/admin/decentralized` | operator | Discovery status: key id, directories, last results |
| `GET` | `/v1/admin/federation` | operator | This gateway's federation member state |
| `POST` | `/v1/admin/federation/leave` | operator | Leave the federation now |
| `GET` | `/v1/probe` | none | Signed latency probe `?nonce=<32 hex>`, the same form as the Go gateway |
| `DELETE` | `/v1/admin/keys/{id}` | operator | As the base route, and the key's projects are deleted too (right to erasure) |

### Web app

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/` and any path not under `/v1/`, `/api/`, `/health`, `/metrics` or `/admin` | none | The mobile web app (`decentralized/web`, built into `DGW_WEB_DIR`). Files under `/assets/` are cached for a year; everything else is `no-cache` |

The web app calls the routes above with the account session or the key the user signs in with. Guide:
[decentralized-web.md](../features/decentralized-web.md).

The gateway is also a federation **member**. It calls the hub's `/v1/member/hello`, `/v1/member/auth`,
`/v1/member/heartbeat`, `/v1/member/command_result` and `/v1/member/leave` as a client
([node-port.md](node-port.md#federation-member-protocol)). It publishes its advert to directories with `POST /v1/adverts`
(below).

## Discovery directory

A small server where gateways publish signed adverts and nodes read them. Clients verify every advert's signature
themselves and never trust the list. Guide: [decentralized-directory.md](../features/decentralized-directory.md).

* **Base URL:** `DIRECTORY_LISTEN`, default `127.0.0.1:8787` (`node decentralized/run.mjs directory`).
* **Source:** `decentralized/directory/src/server.ts`.

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/healthz` | none | `{ok: true}` |
| `GET` | `/v1/adverts` | none | Every live advert as signed strings, with `ETag` (304 on `If-None-Match`) |
| `POST` | `/v1/adverts` | the advert's own signature | Publish or refresh an advert. 409 for a replayed sequence number, 413 too large, 429 too many from one source, 507 full |
| `POST` | `/v1/reach/register` | the gateway key's signature in the body | Rendezvous registration for a gateway behind NAT (needs `DIRECTORY_REACH_RENDEZVOUS=on` and TLS) |
| `GET` | `/v1/reach/inbox` | Bearer poll token | Long poll for dial offers to that gateway |
| `POST` | `/v1/reach/answer` | Bearer poll token | The gateway's signed punch answer to one of its own offers |
| `POST` | `/v1/reach/connect` | none (answer signed by the gateway key) | A dialer asks for a gateway's punch answer. Same protocol as the Go gateway: [reach-rendezvous.md](../features/reach-rendezvous.md) |

The advert and probe formats are shared by every language: [decentralized-protocol.md](../features/decentralized-protocol.md).

## How it is secure

* **Off by default.** Every added route answers 404 until its feature is on (deny by default, CWE-306).
* **Operator gate.** Network allow-list first, then the admin key, then the optional admin TOTP session (NIST AC-3,
  IA-2(1)). Lockout after failed attempts (CWE-307).
* **Accounts.** Account routes accept only an account session, so an API key cannot change a password (CWE-287). Sign-up is
  closed by default. Passwords are hashed with scrypt (N=2^17, random salt); TOTP per account (NIST SP 800-63B). scrypt is not a FIPS-approved
  KDF, so FIPS deployments need the planned PBKDF2 option.
* **Projects.** Role checks on every route; file paths are validated and never absolute (CWE-22); project context goes to the
  model as marked data, capped in size (OWASP LLM01).
* **Directory.** Per-source rate limit, body cap, 5 s read timeout, signed adverts with sequence numbers against replay
  (CWE-400, CWE-294). The directory holds no secrets.
* **Right to erasure.** Deleting a key or account deletes its projects (NIST SI-12).

## Test evidence

* `node decentralized/run.mjs test` runs every suite (gateway, web, directory, protocol), and `check-nodes`, `check-hub` and
  `check-web` prove the connections ([decentralized-run.md](../commands/decentralized-run.md)). Runs are archived under
  `HistoryTest/runs/`.
* Route coverage of this page: [check-api-docs.md](../commands/check-api-docs.md#test-evidence).
