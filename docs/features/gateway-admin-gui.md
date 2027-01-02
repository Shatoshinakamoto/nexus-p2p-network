# Gateway admin GUI (Go gateway)

## 1. Overview

The Go gateway serves an operator page at `GET /admin`. It has twelve tabs:

| Tab | What it does | API it uses |
|---|---|---|
| Overview | Tiers, the distributed cluster, every node (VRAM, RAM, cores, in-flight work), per-key usage and limits, "Rebalance now" | `GET /v1/status`, `GET /v1/admin/usage`, `POST /v1/admin/rebalance` |
| Cluster map | A drawing of the tiers climbing to the apex, the distributed cluster beside them, one dot per node coloured by health and load | `GET /v1/status` |
| Live jobs | The newest 100 jobs (on every replica when `GATEWAY_REDIS_URL` is set, otherwise on this replica) (state, stage, tier, model, progress, ETA, age, owning key id), refreshed every 2 s | `GET /v1/admin/jobs` (new) |
| Scheduler | Per node: state, trust, resident models, free memory, speed and failure rate, with Drain, Quarantine and Ready buttons and a trust selector; an Explain form (model, optional context tokens, required trust) that shows every candidate's score parts and every excluded node with the reason; the model catalog and provisioning in progress | `GET /v1/status`, `POST /v1/admin/nodes/state`, `POST /v1/admin/nodes/{id}/trust`, `POST /v1/admin/scheduler/explain`, `GET /v1/admin/models/catalog` |
| Node approvals | Attached nodes with the hardware they claim; approve with limits, update limits, revoke (PR #38) | `GET /v1/admin/nodes/attached`, `POST /v1/admin/nodes/approve`, `DELETE /v1/admin/nodes/approved/{peer_id}` |
| API keys | List, create (secret shown once), delete | `GET/POST /v1/admin/keys`, `DELETE /v1/admin/keys/{id}` |
| Federation | On a hub ([federation-hub.md](federation-hub.md)): hub id and key, member counts, every member with status, level, entries, connection, capacity and request counters, approve or update a member's level and label, revoke; enrollment tokens (issue, shown once; revoke). On a member ([federation-member.md](federation-member.md)): the link state, ids and keys, counters, limits, usage, and "Leave the hub". Shows "Federation is off" otherwise. Refreshes every 5 s | `GET /v1/admin/federation/hub`, `GET /v1/admin/federation/members`, `POST /v1/admin/federation/members/approve`, `DELETE /v1/admin/federation/members/{id}`, `GET/POST /v1/admin/federation/tokens`, `DELETE /v1/admin/federation/tokens/{id}`; `GET /v1/admin/federation`, `POST /v1/admin/federation/leave` |
| Activity | Tokens per hour for the last 7 days as a bar chart, the ten busiest keys, and the audit trail: every admin change (non-GET on an admin path, with its result) and every refused (401/403) admin request, each with time, method, path, key id, client address and status | `GET /v1/admin/usage/history`, `GET /v1/admin/audit` |
| Data | Every project (owner, whether the owner key still exists, members, files, bytes; filter: owner key gone) with a transfer to another user key; a key id box to show what a key holds (files, upload sessions, projects, quota) and to purge it, behind a confirmation | `GET /v1/admin/projects`, `POST /v1/admin/projects/{id}/owner`, `GET`/`DELETE /v1/admin/keys/{id}/data` ([retention-and-data-deletion.md](retention-and-data-deletion.md)) |
| Discovery | Whether the gateway publishes a signed advertisement, its id and public key, enrollment mode, and how each directory last answered ([discovery-advertise.md](discovery-advertise.md)); "off" when 404 | `GET /v1/admin/discovery` |
| Tools | Gateway-wide tool-call counts and timings since start, per tool, and the most recent calls ([toolkit-orchestration.md](toolkit-orchestration.md)). No arguments or results. The Experimental page of the web app (missions) is separate | `GET /v1/toolkits/stats` |
| Config wizard | Presets (home lab, small team, public), a form for every `GATEWAY_*` setting with its range, a check against the gateway's own rules, and a `.env` to copy or download | `GET /v1/admin/config/schema`, `POST /v1/admin/config/validate` (both new) |

This covers items 1 to 4 of [`P2P-AI-Gateways/docs/GUI-PLAN.md`](../../P2P-AI-Gateways/docs/GUI-PLAN.md) and phases 1 and 2 of the gateway part of [gui-roadmap.md](../gui-roadmap.md) for the Go gateway. The Python, Rust and TypeScript reference gateways serve a smaller shared page (section 10).

## 2. How it works

```mermaid
flowchart LR
  B[Browser /admin] -- static page, CSS, JS (no data) --> G[Go gateway]
  B -- "Authorization: Bearer admin key" --> A{adminGuard}
  A -- not admin --> X[401 / 403]
  A -- admin --> R[admin routes]
  R --> S[/v1/status, usage, keys, jobs, nodes/]
  R --> V[config/validate: parseEnv + validateRules, no I/O]
```

- `P2P-AI-Gateways/Go/internal/gateway/admin_ui.go` embeds `assets/admin.html`, `admin.js` and `admin.css` and serves them with strict headers. It also holds the three new admin routes, the settings schema and the presets.
- `adminGuard` runs at the top of `route()` for every request. Any path equal to `/v1/status`, `/v1/admin` or `/api/pull`, or starting with `/v1/admin/`, needs an admin key before any route code runs; each route then checks again.
- The page keeps the admin key in a JavaScript variable. All reads poll the JSON API: the jobs tab every 2 s, overview, map, approvals, federation, discovery and tools every 5 s (the scheduler tab refreshes when opened or after an action, so a selector is not reset while you use it), keys and wizard only when opened.
- The config wizard loads the schema (type, default, range, help per setting) and presets from the gateway. "Check settings" sends the proposed values with every secret replaced by a placeholder of the same length (equal secrets get equal placeholders, so the "must differ" rule still works) and the Redis URL without its user and password. The gateway runs its own type and range checks, then `parseEnv` and `validateRules`, the same code it runs at start-up minus loading the TLS files. Nothing is applied to the running gateway.
- `TestConfigSchemaMatchesConfig` fails if `config.go` reads a `GATEWAY_*` setting the schema does not list, or the other way round, so the wizard cannot fall behind the gateway.

## 3. How it is secure

Threat model (STRIDE): the page is reachable by anyone who can reach the API port; an attacker may try to read admin data without a key, guess keys, frame the page, inject script through node names or job fields, steal the key from storage, make a logged-in admin's browser act for them, or use the config validator to probe the gateway host or to leak secrets into logs.

| Control | How | Standard |
|---|---|---|
| Deny by default for admin APIs | `adminGuard` refuses every admin path without an admin key before routing; unknown admin paths answer 401/403 to non-admins, so they cannot be enumerated. Each route checks again (defence in depth). | NIST SP 800-53 AC-3, AC-6; OWASP API Security Top 10 2023 API5 (BFLA); CWE-862 |
| Lock-out | Failed admin auths count toward the existing per-IP lock-out (`GATEWAY_AUTH_FAIL_LIMIT`). | AC-7; CWE-307 |
| No inline code, strict CSP | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. The old page used an inline `<style>` the old CSP blocked. | OWASP ASVS V14.4; CWE-79, CWE-1021 |
| Other headers | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`, a closed `Permissions-Policy`. | ASVS V14.4 |
| Output encoding | All values go into the page through `textContent` or SVG text nodes; the test refuses `.innerHTML`, `document.write`, `eval(` and `new Function` in `admin.js`. | CWE-79; ASVS V5.3 |
| Key handling | Memory only (no cookies, `localStorage` or `sessionStorage`; the old page used `sessionStorage`), cleared on Disconnect, on any 401 and after 15 minutes without input; the input field is emptied after Connect. | ASVS V3.3; NIST AC-11, AC-12 |
| No CSRF surface | Bearer header, no cookies, `credentials: "omit"`. | CWE-352 |
| Config validator input | Only known `GATEWAY_*` keys, string values up to 4096 characters, at most 512 keys, body capped by `GATEWAY_MAX_BODY_BYTES`. | CWE-20; CWE-770 |
| No host probing | The validator never opens files (TLS paths are reported as "checked at start-up") and never connects anywhere. | CWE-22, CWE-200, CWE-918 |
| No secret echo | Answers never include a submitted value; the page sends placeholders instead of secrets. | CWE-532 |
| Secrets from a CSPRNG | "Generate missing secrets" uses `crypto.getRandomValues` (32 bytes, hex). | CWE-338 |

These are engineering controls, not a compliance claim; formal STIG or NIST compliance needs an assessment.

## 4. How to use it

1. Start the gateway as usual (for example `docker compose up`), then open `http://127.0.0.1:8080/admin` (or your TLS address).
2. Paste the admin key (`GATEWAY_ADMIN_KEY`, or any key with role `admin`) and press Connect.
3. Overview and Cluster map refresh on their own. Live jobs shows requests as they run.
4. Node approvals: with `GATEWAY_NODE_REQUIRE_APPROVAL=true`, each attached node shows its claims; edit the limits and press Approve. Revoke takes the node out of routing at once.
5. Federation, on a hub: press "Issue token" with a label and hand the token (shown once) to the member operator over a private channel. When the member has connected it appears as `pending`: choose `trusted` or `public`, add a label and press Approve. The member's entries, in-flight count, free slots, remaining quota and request counters refresh every 5 s. Revoke stops a member at once; revoking a used token revokes its member. On a member: the table shows the link state and the member public key to give to the hub operator; "Leave the hub" cancels federated requests and drops the link (joining again needs a restart after deleting the `.left` marker).
6. Config wizard: press a preset, change what you need, press "Generate missing secrets", then "Check settings". Copy or download the `.env`, store it owner-only (`chmod 600`) and keep it out of git. Restart the gateway with it.

API examples:

```sh
H="Authorization: Bearer $GATEWAY_ADMIN_KEY"
curl -s -H "$H" http://127.0.0.1:8080/v1/admin/jobs
curl -s -H "$H" http://127.0.0.1:8080/v1/admin/config/schema
curl -s -H "$H" -X POST http://127.0.0.1:8080/v1/admin/config/validate \
  -d '{"env":{"GATEWAY_ADMIN_KEY":"placeholder-of-32-characters-xx","GATEWAY_LISTEN":"0.0.0.0:8443"}}'
# {"error":"public non-loopback HTTP is disabled; ...","valid":false}
```

### New API routes

| Route | Auth | Answer |
|---|---|---|
| `GET /v1/admin/jobs` | admin | `{jobs:[{id,state,stage,progress,eta_s,tier,model,bytes_raw,bytes_sent,owner_key_id,age_s}], running, replica_only:true}`, newest first, at most 100 |
| `GET /v1/admin/config/schema` | admin | `{settings:[{key,group,type,default,min?,max?,options?,help}], presets:[{id,name,help,values}]}` |
| `POST /v1/admin/config/validate` | admin | Body `{env:{"GATEWAY_X":"value"}}` → `{valid:true, note?}` or `{valid:false, error, key?}`; 400 for non-string values and for keys that neither the page nor the gateway's own parser knows |

### Presets

| Preset | Main values |
|---|---|
| Home lab | Loopback API and node port, IP 20/40 rps, key 5/10 rps, 4 per key, 64 global, 1,000,000 tokens/month |
| Small team | TLS on `0.0.0.0:8443`, node port `0.0.0.0:8090`, node approval on with an approvals file, state file, 128 global, 2,000,000 tokens/month |
| Public | As small team, plus no private-address HTTP nodes, IP 10/20 rps, key 2/4 rps, 2 per key, 5 auth failures, 200,000 tokens/month, a metrics token |

Presets never contain secrets. Paths such as `/certs/tls.crt` are placeholders for your own files.

## 5. Dependencies

None added. The page is plain HTML, CSS and JavaScript embedded with Go's `embed`; the routes use only the Go standard library. Dependency CVE check: not applicable (no new or changed dependencies, 2026-11-08).

## 6. Limitations and known risks

- The page itself is public (it holds no data), as before. Put the admin API behind a private network or VPN on a public gateway; an allow-list for admin source addresses is a possible follow-up.
- Without Redis shared state, Live jobs lists only this replica's jobs. With it, the list covers all replicas (a Redis sorted set of the newest 500 job ids, each record expiring after one hour); if Redis cannot answer, the page shows this replica only.
- The admin key is typed into the page. A malicious browser extension could read it; use a dedicated admin key, rotate it, and revoke it with `DELETE /v1/admin/keys/{id}`.
- The wizard ranges are for the wizard; start-up validation of numbers is looser (for example it does not reject a negative rate). Tightening start-up validation is a follow-up.
- The cluster map draws at most 40 nodes per tier and 60 in the distributed cluster; the overview table lists all of them.
- The Python, Rust and TypeScript gateways do not have this page.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "admin key refused" and the page disconnects | Wrong key, or a key with role `user`. Use `GATEWAY_ADMIN_KEY` or an admin key. |
| "too many failed authentication attempts" | The per-IP lock-out; wait a minute. |
| Node approvals says "node attachment is off" | `GATEWAY_NODE_LISTEN` is not set; only attached nodes can be approved. |
| Approve button disabled | `GATEWAY_NODE_REQUIRE_APPROVAL` is not `true`; attached nodes are routed on their claims. |
| Federation says "Federation is off" | Neither `GATEWAY_FEDERATION_HUB=on` nor `GATEWAY_FEDERATION=on` is set, so both status routes answer 404. |
| A member stays `pending` after Approve | The approval was stored (the row shows `approved`) but the member's entries appear only after its next heartbeat with a capacity record; wait a few seconds. If it stays without entries, the member has no node at or above its `GATEWAY_FEDERATION_MIN_NODE_TRUST`. |
| Wizard check passes but the gateway does not start | The TLS files are not read by the check; confirm the paths and that the key file is readable by the gateway user. |
| The status line returns to "connected" after about 5 seconds | Expected: the confirmation of an action (approved, revoked, left) is held for 5 seconds, then the page shows the connection state again. |
| Page unstyled or blank | Something rewrote the response headers or stripped `/admin/app.css` or `/admin/app.js`; check a reverse proxy. |

## 8. Catch-up update (2026-11-10)

- Overview shows each node's trust and scheduler state, the gateway's node trust and default minimum trust, and release info from `gateway.build` in `/v1/status` (Go version, VCS revision, modified flag; no paths or build flags).
- Node approvals can set the node's trust level when approving (`trust` field of `POST /v1/admin/nodes/approve`; empty keeps the gateway default).
- `GET /v1/toolkits/stats` is now listed in `isAdminPath`, so `adminGuard` refuses it before routing like every other admin path.
- The wizard groups settings as network, secrets, limits, routing, scheduler, trust, nodes, discovery, federation, agents, experimental, storage, uploads, logging. Only the display changed; the key set is the same and `TestConfigSchemaMatchesConfig` still enforces it.
- Tests: `TestAdminPageCatchUp`, `TestReadBuildInfo`, and new paths in `TestAdminGuardDenyByDefault`. A browser check against the real binary at 390 px width showed no overflow and no script errors.

## 9. Data tab (2026-11-10)

The Data tab is a front for the existing operator data routes; it adds no server route. The purge asks for confirmation, reports an incomplete purge as such, and says the scope is this replica. Key ids are checked in the page against `k` plus 10 hex or `admin-root`, and again by the gateway. Test: `TestAdminPageDataTab`.

## 10. Python, Rust and TypeScript gateways (2026-11-10)

These three serve the same page from byte-identical `admin.html`, `admin.js` and `admin.css` (a Python test keeps the copies equal). It has six tabs, built only on routes all four gateways serve (the Activity routes were added to all of them, section 14): Overview (tiers, nodes with trust, usage, limits, rebalance), Cluster map, Nodes and trust (`POST /v1/admin/nodes/{id}/trust`), API keys, Activity (usage chart, busiest keys, audit trail), and Model catalog (`GET /v1/admin/models/catalog`). Federation, discovery, scheduler, jobs, approvals, data and the config wizard exist only in the Go gateway, because the routes behind them exist only there.

**Security change:** the old page used an inline `<style>`, which its own CSP (`default-src 'self'`) blocked, and kept the key in `sessionStorage`. The page now has the Go gateway's strict headers (`default-src 'none'`, no inline code, no framing, `no-store`), a separate `/admin/app.css`, and the key in page memory only (cleared on Disconnect, 401 and 15 minutes idle). Tests: Python `test_auth_and_health`, `test_admin_assets_match_the_other_gateways`; TypeScript `gateway.test.ts` (admin page); Rust `e2e.rs`.

## 11. Activity, audit trail, admin source allow-list, all-replica jobs (2026-11-10)

- **Usage history** (`GET /v1/admin/usage/history?hours=1..168`): hourly totals of tokens and requests plus the top keys, held in memory (at most 64 keys per hour, the rest counted as `other`).
- **Audit trail** (`GET /v1/admin/audit`): two bounded rings, 500 admin changes and 200 refusals, so a flood of refused requests cannot push out the record of real changes. It stores method, path (cut at 120 characters), key id, TCP peer address and status. It never stores bodies, secrets, tokens or prompts. Both the usage history and the trail are per replica and start empty after a restart; ship the access log (`GATEWAY_ACCESS_LOG`) for long-term records.
- **`GATEWAY_ADMIN_ALLOW_CIDRS`** (default empty, up to 32 CIDR blocks or addresses): admin API paths (`/v1/status`, `/v1/admin/*`, `/api/pull`, `/v1/toolkits/stats`) answer 403 to any other address, before the key is checked. The address is the TCP peer, never `X-Forwarded-For`, so behind a reverse proxy it is the proxy's address: list the proxy and enforce the client allow-list at the proxy. The page, the health route and the inference API are unaffected. Recovery from a wrong list: start the gateway without the setting.
- Tests: `TestAdminAuditAndUsageHistory`, `TestAuditRingsAreBounded`, `TestAdminSourceAllowList`, `TestSharedAdminJobList`.

## 12. Keeping the history across restarts (2026-11-10)

- **`GATEWAY_ADMIN_HISTORY_FILE`** (default empty = memory only): owner-only JSON file that holds the usage history and the audit trail. It is written atomically with the maintenance tick and at shutdown, read once at start with an 8 MiB cap, and a damaged file is logged and ignored (it never blocks start-up). Use a path on a volume that survives restarts. Each replica needs its own file. Since 2026-12-12 (B4) the file also holds `days`: up to 366 UTC daily totals (`{"<day start, Unix s>": {"tokens": N, "requests": N}}`, numbers only, no key or model names) for `GET /v1/admin/usage/summary`; on load, days that are not whole UTC days, lie in the future or outside the window, or carry negative numbers are dropped ([usage-page.md](usage-page.md)).
- **`GATEWAY_ADMIN_HISTORY_DAYS`** (default 30, 1 to 90): audit events older than this are dropped when saving and loading. The rings stay bounded (500 changes, 200 refusals) and the usage chart always covers 7 days, so the file stays small.
- The file holds counters and request records only: method, path, key id, client address, status. No bodies or secrets. Treat it as personal data (client addresses) for retention purposes.
- Not done: a Redis store for the history, and a usage or audit view in the Python, Rust and TypeScript pages. Those gateways have no usage-history or audit routes yet.
- Test: `TestAdminHistoryPersists`.

## 13. Federation events in the admin trail (2026-11-10)

On a hub, the trail also records member-initiated events (`member_joined`, `member_left`, `capacity_refused`) with kind `federation` and the member id in `subject`, in a third bounded ring of 200 so they cannot evict admin changes. A hub administrator's own actions (approve, revoke, tokens, leave) were already recorded as admin changes by path. Federated requests are not recorded in the trail (too frequent); they stay in the hub log. Test: `TestFederationHubRevoke`.

## 14. Activity routes in Python, Rust and TypeScript (2026-11-10)

`GET /v1/admin/audit` and `GET /v1/admin/usage/history` now exist in all four gateways with the same JSON (`admin_observe.py`, `admin_observe.ts`, `admin_observe.rs`, `admin_observe.go`), and the shared page has the same Activity tab. The three newer implementations keep the trail and the history in memory only: no persistence, no federation events, no source allow-list, and no `GATEWAY_ADMIN_HISTORY_FILE` (Go only). Recording, bounds and rules are the same: every non-GET admin request and every 401/403 on an admin path, 500 changes and 200 refusals, 168 hourly buckets, no bodies or secrets. Tests: Python `test_admin_audit_and_usage_history`, TypeScript "admin audit trail and usage history", Rust `admin_audit_and_usage_history`.

## 15. Shared history with Redis (2026-11-10)

With `GATEWAY_REDIS_URL` the Go gateway keeps the audit trail and the usage history in Redis too, so every replica's Activity tab shows the whole deployment (`replica_only: false`; each event also carries the `replica` gateway id).

- **Audit:** three Redis lists (`<prefix>:audit:change`, `:denied`, `:fed`), newest first, trimmed to 500, 200 and 200 entries and expiring after `GATEWAY_ADMIN_HISTORY_DAYS`. Events are pushed off the request path; a Redis error never fails a request.
- **Usage:** each replica adds its new hourly counts to a Redis hash per hour (`<prefix>:usagehist:<hour>`) on the maintenance tick and at shutdown, so the chart can lag by one tick. A Lua script keeps at most 64 key fields per hour plus `other`. Hashes expire after 8 days.
- **Fallback:** if Redis cannot answer, the page shows this replica's local view (`replica_only: true`) and one log line a minute says so. The local rings and `GATEWAY_ADMIN_HISTORY_FILE` keep working next to Redis.
- Everything read back is decoded strictly, size-capped and clipped; unknown event kinds are dropped.
- Test: `TestSharedAdminHistory`. The Python, Rust and TypeScript gateways have no shared state, so nothing changes there.

## 16. Allow-list and persistence in Python, Rust and TypeScript; replica column (2026-11-10)

- **`GATEWAY_ADMIN_ALLOW_CIDRS`** and **`GATEWAY_ADMIN_HISTORY_FILE` / `GATEWAY_ADMIN_HISTORY_DAYS`** now exist in all four gateways with the same meaning (sections 11 and 12): up to 32 CIDR blocks or addresses; the TCP peer address decides; an owner-only history file written atomically, read with an 8 MiB cap, events past the retention dropped, a damaged file ignored. In these three gateways the file holds the audit trail and usage history of that process.
- **Still Go only:** federation events in the trail, the Redis-shared history, the `replica` field. The Go Activity tab shows a Replica column whenever events carry the gateway id (Redis shared state).
- Tests: Python `AdminObserveExtras`, TypeScript "admin source allow-list" and "admin history persists across restarts", Rust `admin_source_allow_list` and the `admin_observe` unit tests.

## 17. Pick instead of type (2026-12-26, UIX-30)

A field that takes a name or a number has a list beside it. Choosing an entry fills the field; typing anything else works as before.

| Where | The list |
|---|---|
| API keys (both pages) | Usual names and monthly token caps |
| Scheduler, Explain | Models that nodes offer now and models of the catalog; context sizes |
| Data | Keys by name, and deleted keys that still own a project; the user keys a project can go to |
| Federation | Usual labels for a member token |
| Config wizard | Usual values for every number, file and folder, with words such as "this computer only"; tick boxes for word lists; models, node keys and projects of this gateway with an **Add** button where several fit |

**Config wizard.** It opens with the common settings. **All settings** shows every one, **Only what I changed** shows the difference
from the defaults, and the search looks through all of them by name, group and help text. When **Check settings** refuses, **Show the
setting** opens the one the message names.

```mermaid
flowchart LR
  C[config_choices.go: constants] --> S[GET config/schema, admin only]
  S --> P[list beside the field]
  L[models, node keys, projects: existing admin routes] --> P
  P --> F[the field, still editable] --> V[POST config/validate: same rules as start-up]
```

| Schema key | Content |
|---|---|
| `choices` | setting name to `[{value, label?}]` |
| `words` | setting name to every word a comma-separated setting knows |
| `live` | setting name to `models`, `peers` or `projects`: which names the page looks up |
| `common` | names of the settings shown first |

**How it is secure.** A list never widens what is accepted (CWE-602): `TestConfigChoicesPass` runs every offered value through the
gateway's own check. Secrets have no list (CWE-522). Paths are usual places; nothing on the host is read or listed (CWE-22, CWE-200).
Names from nodes are written with `textContent`, at most 300 a list (CWE-79, CWE-400). **Show the setting** never leads to the
setting that turns TLS off (CWE-319). These are engineering controls, not a compliance claim.

**Adding a setting.** A number gets its list from its unit (`_BYTES`, `_SEC`, `_DAYS`, `_TOKENS` and so on). A file or folder needs a
line in `configPaths`; `TestConfigChoicesCover` fails without one.

**Limits.** Addresses, contacts and public keys of other people's services are still typed: the gateway knows no list it could vouch
for. The desktop app keeps its own lists. An older gateway sends no lists, and the page then shows plain fields.

**Test evidence.** [Go gateway](../../HistoryTest/runs/2026-12-26_165939Z_gateway-go_ab7755b/RUN.md), [TypeScript gateway and conformance](../../HistoryTest/runs/2026-12-26_165939Z_gateway-ts_ab7755b/RUN.md), [browser](../../HistoryTest/runs/2026-12-26_165941Z_admin-page_ab7755b/RUN.md), [desktop](../../HistoryTest/runs/2026-12-26_170333Z_desktop_ab7755b/RUN.md).
