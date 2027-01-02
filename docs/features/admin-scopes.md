# Scoped admin keys: observe and propose (NR-13, RS-2a)

<!--
  Purpose: feature page for admin_scopes.go. Built 2026-12-07 by the thread "Restructure P2P-AI network for NEXUS
  nodes". Opt-in: GATEWAY_ADMIN_SCOPES=on.
-->

## 1. Overview

Every admin route used to take the one `admin` role. A usage dashboard, or a routing studio that only dry-runs
presets, therefore needed a key that could also mint keys, approve nodes and leave the federation. RS-2a
(brainstorm page 18 section 5) adds two narrower roles:

| Scope | Role | May do |
|---|---|---|
| observe | `admin_observe` | GET on the read-only admin routes listed below |
| propose | `admin_propose` | observe, plus `POST /v1/admin/routing/profiles/check` and `POST /v1/admin/config/validate` (dry runs that change nothing) |
| apply | `admin` (unchanged) | everything |

## 2. How it works

* An admin creates the key as usual: `POST /v1/admin/keys {"name":"dashboard","role":"admin_observe"}`.
* On every request, `Gateway.auth` checks a scoped key against a method and path allow-list before any handler runs.
  This is the same place the `monitor` and `key_issuer` roles are checked.
* Observe routes (GET only, but `scheduler/explain`, which is a POST that reserves nothing):
  * `/v1/status`
  * `/v1/admin/usage` and `/v1/admin/usage/history`
  * `/v1/admin/audit` and `/v1/admin/jobs`
  * `/v1/admin/nodes/attached` and `/v1/admin/nodes/state`
  * `/v1/admin/scheduler/explain`, `/v1/admin/fit` and `/v1/admin/engine/shadow`
  * `/v1/admin/fabric/boards[/{name}]` and `/v1/admin/routing/profiles[/{name}]`
  * `/v1/admin/models/catalog`, `/v1/admin/config/schema` and `/v1/admin/orchestrator/slots`
  * `/v1/toolkits/stats`
  * the four federation hub read views (`hub`, `members`, `clusters`, `placement`)
* Never allowed: keys, federation tokens, plans and projects; every write; and the user API (chat, models), so a
  dashboard key cannot spend tokens.
* While `GATEWAY_ADMIN_SCOPES` is off, a scoped key is refused everywhere (403). A key created early does nothing
  until scopes are switched on.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A dashboard key is stolen | It can only read the listed views; no writes, no key minting, no user API | NIST AC-6, CWE-269 |
| A new admin route is reachable by scoped keys by mistake | Deny by default: an explicit allow-list of exact paths, with one name segment after two fixed prefixes | NIST AC-3, CWE-862 |
| Path tricks (`..`, extra or encoded segments) | Exact match, and the name segment must match `^[a-z0-9][a-z0-9-]{0,63}$` | CWE-22 |
| Handlers that test `Role == "admin"` | Scoped keys never pass them | CWE-269 |
| Untraced use | 403s on admin paths go to the admin audit trail (`admin_observe.go`) | NIST AU-2 |

## 4. How to use it

1. Set `GATEWAY_ADMIN_SCOPES=on` and restart.
2. Create the key: `POST /v1/admin/keys {"name":"studio","role":"admin_propose"}`. The secret is shown once.
3. Give the key to the dashboard or studio. Keep full `admin` keys for changes.

## 5. Dependencies

Go standard library only.

## 6. Limitations and next steps

* RS-2b (master-signed grants that use these two roles) is built: [master scope grants](master-scope-grants.md).
* The allow-list is fixed in code. A new read-only admin route must be added to it on purpose.

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 403 `scoped admin keys are off` | Set `GATEWAY_ADMIN_SCOPES=on` |
| 403 `may only read the observe routes` | The route is not on the observe list, or it is a write |

## 8. Test evidence

`admin_scopes_test.go`: inert while off; both scopes read the listed views; only propose runs the dry run; 12
refused calls (writes, keys, tokens, path tricks, chat, models); allow-list unit cases. Run: `HistoryTest/runs/2026-12-07_044156Z_gateway_47026a9` (3 new tests and the full gateway suite pass).
