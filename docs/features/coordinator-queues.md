# Coordinator queues: shared PC and GPU turns across machines (CWF-11)

Status: **built 2026-12-07**, opt-in (`GATEWAY_COORD_QUEUES=on`, default off). Plan: nexus-engine
`docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md` (CWF-11). Desktop side: nexus-engine `docs/features/coordinator-workflows.md`.

## 1. Overview

The project owner runs many Claude threads that share one Windows PC for long runs. The rule is: one heavy run at a
time, the coordinator decides the order, waiting threads keep working and are *told* when it is their turn, never
polling and never giving up. NEXUS has this on one desktop (`coord.rs` resource queues). This feature puts the same
queue on a P2P-AI gateway, so threads, agent loops and foreman tools nodes on **different machines** can share one
scarce thing: the owner's PC, a GPU, a licence seat.

## 2. How it works

```mermaid
sequenceDiagram
  participant A as admin key
  participant G as gateway (coord_queues.go)
  participant X as client X (holds the PC)
  participant Y as client Y (waits)
  A->>G: POST /v1/admin/coord/resources {name:"Owner PC", capacity:1, lease_s:3600, order:"fair"}
  X->>G: POST /v1/coord/resources/{id}/join {units:1} -> state held
  Y->>G: POST /v1/coord/resources/{id}/join {units:1} -> state waiting, position 1
  Y->>G: GET /v1/coord/tickets/{ticket}/wait?timeout_s=50 (parked on a channel)
  X->>G: DELETE /v1/coord/tickets/{ticket} (release)
  G-->>Y: state held (same instant; measured 1 ms in the test)
  Y->>G: POST /v1/foreman/grants {..., coord_ticket} -> run grant capped at the lease
```

- **Resources** have a capacity in units (1..64), a lease (60..86400 s, default 3600) and an order: `fifo` (join
  order) or `fair` (least total held time per key first, then join order).
- **Tickets**: `waiting`, `held`, then `released`, `expired` (lease not renewed) or `removed` (resource deleted).
  Every request sweeps expired leases first and grants the next waiters.
- **Backfill**: a waiter that fits may jump a head that does not, at most 3 times in a row (no starvation).
- **Wake, not poll**: `GET .../wait` parks on a per-ticket channel that is closed on every state change, so the
  waiter answers the moment it gets its turn. At most 50 s per call (under the server's 60 s write timeout); call
  again on `waiting`.
- **Foreman link (NR-10)**: `POST /v1/foreman/grants` accepts `coord_ticket`. The ticket must be the key's own and
  held; the grant's expiry is capped at the lease; releasing, losing or removing the ticket revokes the grant and
  sends `run_grant_revoke` to the tools node.

- **Across a federation (CWF-17)**: with `GATEWAY_COORD_QUEUES_FEDERATION=on` on the hub and on member gateways, a
  hub resource created with `"shared": true` can be joined by keys of approved, trusted members. A member's user calls
  `/v1/coord/hub/...` on its own gateway; the member forwards the operation with only the key id over its federation
  session (`POST /v1/member/coord`); the hub keeps the ticket as `fm:<member_id>:<key_id>` in the same line as its
  own keys, so a release at any site wakes the next waiter at any site. Waits through a member last at most 25 s per
  call (the member's hub calls time out at 30 s). A member waiter that has not asked about its ticket for 5 minutes
  ends, so a member that left cannot block the queue. Foreman grants stay local (no `coord_ticket` on hub tickets).

```mermaid
sequenceDiagram
  participant UA as user at site A
  participant MA as member gateway A
  participant H as hub (owns "Owner PC")
  participant MB as member gateway B
  participant UB as user at site B
  UA->>MA: POST /v1/coord/hub/resources/{id}/join -> held
  UB->>MB: POST /v1/coord/hub/resources/{id}/join -> waiting
  UB->>MB: GET /v1/coord/hub/tickets/{t}/wait?timeout_s=25
  MB->>H: POST /v1/member/coord {op:wait, key_id, ticket} (parked on the hub)
  UA->>MA: DELETE /v1/coord/hub/tickets/{t}
  MA->>H: {op:release}
  H-->>MB: held
  MB-->>UB: held
```

Routes (file `P2P-AI-Gateways/Go/internal/gateway/coord_queues.go`):

| Method and path | Key | What |
|---|---|---|
| `GET /v1/admin/coord/resources` | full admin | resources with holder and waiting ticket ids |
| `POST /v1/admin/coord/resources` | full admin | create `{name, capacity?, lease_s?, order?, shared?}` -> 201 (`shared`: members may join, CWF-17) |
| `DELETE /v1/admin/coord/resources/{cr_id}` | full admin | remove; every ticket ends `removed`, waiters wake |
| `GET /v1/coord/resources` | user or admin | resources, counts only |
| `POST /v1/coord/resources/{cr_id}/join` | user or admin | `{units?, note?}` -> 201 ticket |
| `GET /v1/coord/tickets/{ct_id}` | owner (admin sees all) | ticket view (position while waiting) |
| `GET /v1/coord/tickets/{ct_id}/wait?timeout_s=0..50` | owner | long poll until granted or ended |
| `POST /v1/coord/tickets/{ct_id}/renew` | owner | extend a held lease |
| `DELETE /v1/coord/tickets/{ct_id}` | owner | release (held) or leave (waiting) |
| `GET /v1/coord/hub/resources` | user or admin (member gateway) | the hub's shared resources, counts only (CWF-17, `coord_federation.go`) |
| `POST /v1/coord/hub/resources/{cr_id}/join` | user or admin (member gateway) | `{units?, note?}` -> ticket on the hub |
| `GET`/`DELETE /v1/coord/hub/tickets/{ct_id}`, `GET .../wait?timeout_s=0..25`, `POST .../renew` | owner | the same ticket operations on the hub |
| `POST /v1/member/coord` (hub listener) | member session | `{op: list\|join\|view\|wait\|renew\|release, key_id, resource?, ticket?, units?, note?, timeout_s?}` |

### Person-first machine leases (SHP-N5, 2026-12-22)

`coord_priority.go` adds what a machine driven by people **and** agents needs (idea from Sheprd's machine broker,
Apache-2.0, concepts only):

* **Classes Human > Agent > Automation.** Join with `"class"`; default `agent`. The class sorts the queue before
  fifo/fair order. Only key ids the admin puts in the resource's `human_keys` may join as `human`; anyone may lower
  itself to `automation`. Federation members always join as `agent`.
* **Take-over** (resource `"takeover": true`): a human ticket that does not fit sends lower-class holders back to the
  front of their class (automation first, then the newest agent grant), revokes their foreman grants and is granted
  at once. The ticket view counts `preempted`. Nothing is taken when other humans hold the rest.
* **Emergency disconnect:** `POST /v1/coord/resources/{cr_id}/disconnect` (admin or a listed human key) ends every
  holder with state `disconnected` and pauses the resource; `POST .../resume` grants again. Waiters keep their place.
* **Read-only watchers:** `GET /v1/coord/resources/{cr_id}/watch?since=<version>&timeout_s=0..50` (any user key)
  answers the moment the resource changes. The view has `version`, `paused`, `takeover`, `holder_classes` and
  `queue_classes` (classes in grant order), never key ids or notes.
* **Options on a live resource:** `PATCH /v1/admin/coord/resources/{cr_id}` `{human_keys?, takeover?}`. All of it is
  kept in `GATEWAY_COORD_QUEUES_FILE` and re-checked on load.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A user creates or removes shared resources | admin routes pass `adminGuard` and a second full-admin check | NIST AC-3, AC-6, CWE-862 |
| One key releases or reads another key's turn | tickets are owner-only; foreign ids answer 404 like missing ones; ids from crypto/rand | CWE-639, CWE-330 |
| A foreman run outlives or skips its turn | grant needs a HELD own ticket, expiry capped at the lease, revoked with the ticket | NIST AC-3, CWE-285 |
| Hostile bodies, log injection | strict field allow-lists, whole numbers in range, printable name/note only | CWE-20, CWE-117 |
| Memory or connection exhaustion | 64 resources, 1024 live tickets, 16 per key, 8 grants per ticket, ended tickets pruned after 10 min, waits <= 50 s and end with the client | CWE-400, CWE-770 |
| Leaking who waits | the public list shows counts only; logs carry ids and counts, never notes | CWE-200, CWE-532 |
| A crash leaves stale turns | in memory only by default: a restart empties every queue (fail closed); with the file, every value is re-checked and a bad file answers 503 | CWE-636 |
| A member reaches the hub's or another member's tickets | hub-side owner `fm:<member>:<key_id>` built from the session's member id; key ids without `:`; only approved trusted members; only `shared` resources | CWE-639, NIST AC-3, AC-4, AC-6 |
| A member that left blocks the line, or floods waits | member waiters end after 5 idle minutes; 64 live tickets and 32 concurrent waits per member; 8 KiB bodies | CWE-400, CWE-770 |
| An agent claims the person's priority | `human` class only for admin-listed key ids (max 16, allow-listed); classes only lower otherwise | NIST AC-6, CWE-269 |
| A stranger pulls the plug on a machine | disconnect/resume only for admin or listed humans; others get 404 | NIST AC-3, CWE-639 |
| Watchers learn who holds or waits | watch view has counts, classes, flags and a version only; waits <= 50 s | CWE-200, CWE-400 |
| A member leaks key secrets to the hub | only the key id travels; answers capped at 64 KiB and must be JSON | CWE-522, CWE-20 |

## 4. How to use it

```bash
export GATEWAY_COORD_QUEUES=on            # gateway environment, then restart
export GATEWAY_COORD_QUEUES_FILE=/var/lib/p2p-gateway/coord.json   # optional (CWF-16): keep queues across restarts
# admin: one resource for the owner's PC, fair order, 1 h leases
curl -s -H "Authorization: Bearer $ADMIN_KEY" -d '{"name":"Owner PC","capacity":1,"order":"fair"}' \
  https://gateway.example/v1/admin/coord/resources
# a thread joins and waits for its turn
T=$(curl -s -H "Authorization: Bearer $USER_KEY" -d '{"note":"DEV-11 click-through"}' \
  https://gateway.example/v1/coord/resources/cr_0123456789ab/join | jq -r .id)
curl -s -H "Authorization: Bearer $USER_KEY" "https://gateway.example/v1/coord/tickets/$T/wait?timeout_s=50"
# done: release, the next waiter gets the PC at once
curl -s -X DELETE -H "Authorization: Bearer $USER_KEY" https://gateway.example/v1/coord/tickets/$T
```

Person-first PC (SHP-N5): the owner's key joins as human and takes the PC back at once from an agent run.

```bash
curl -s -X PATCH -H "Authorization: Bearer $ADMIN_KEY" -d '{"human_keys":["k0123456789"],"takeover":true}' \
  https://gateway.example/v1/admin/coord/resources/cr_0123456789ab
curl -s -H "Authorization: Bearer $OWNER_KEY" -d '{"class":"human","note":"using the PC"}' \
  https://gateway.example/v1/coord/resources/cr_0123456789ab/join
curl -s -X POST -H "Authorization: Bearer $OWNER_KEY" https://gateway.example/v1/coord/resources/cr_0123456789ab/disconnect
curl -s -H "Authorization: Bearer $USER_KEY" "https://gateway.example/v1/coord/resources/cr_0123456789ab/watch?since=7&timeout_s=50"
```

Advanced: pass `"coord_ticket": "$T"` in `POST /v1/foreman/grants` so the tools node's loop only runs during the turn.

## 5. Dependencies

Go standard library only (`sync`, `context`, `net/http`, `sort`, `regexp`). No new modules; nothing to CVE-check.

## 6. Limitations and known risks

- In memory by default; a restart drops every queue and turn (clients see 404 and join again). Set
  `GATEWAY_COORD_QUEUES_FILE` (CWF-16) to keep resources and live tickets: holders keep their turn until their
  lease time, waiters keep their place. Foreman grants are not kept (nodes ask again). A crash in the instant
  between an answer and its save can lose that one change.
- Across a federation, a trusted member can act for any of its own keys (the hub believes the member inside its
  namespace). Approve only members you trust with the shared resources; keep other resources unshared.
- Renewing a lease does not extend a foreman grant already capped at the old lease; issue a new grant.
- Fair order counts held time since the resource was created on this gateway; across restarts only with the file.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| 404 on every `/v1/coord/...` route | `GATEWAY_COORD_QUEUES` is off; set `on` and restart |
| 403 creating a resource | needs the full admin key (scoped admin roles are refused) |
| 409 on a foreman grant with `coord_ticket` | the ticket is still `waiting`; call `.../wait` first |
| 429 on join | the key has 16 open tickets or the gateway 1024; release some |
| 503 on every `/v1/coord/...` route | `GATEWAY_COORD_QUEUES_FILE` could not be read (not JSON, wrong format, a value out of range, a link, over 4 MiB); the log line says which. Fix or move the file and restart; it is never overwritten while broken |
| ticket gone after a restart | no `GATEWAY_COORD_QUEUES_FILE`, the ticket had ended, or its key was deleted |
| 403 joining as human | the key id is not in the resource's `human_keys`; the admin adds it with `PATCH` |
| ticket went back to `waiting` with `preempted` | a listed human took the machine over; it is first in its class for the next turn |
| ticket `disconnected`, nothing granted | emergency disconnect; an admin or listed human calls `.../resume` |
| ticket became `expired` | the lease ran out; renew within `lease_s` while you hold it |

## 8. Test evidence

`P2P-AI-Gateways/Go/internal/gateway/coord_queues_test.go` (7 tests) and the full gateway suite: `HistoryTest/runs/2026-12-07_063440Z_coord-queues_b2cb323`
(go vet, 7 coord tests and the full package pass; the waiter woke 1 ms after the release).

CWF-16 queue file: `coord_queues_file_test.go` (restart keeps holder and waiter, the waiter still wakes on release,
file 0600 without key secrets, deleted key's ticket dropped, expired lease ends on load, six bad files and a link
answer 503 and stay untouched, relative path refused) plus the full Go suite:
`HistoryTest/runs/2026-12-07_075618Z_gateway-coord-file_aa6f947` (10 coord tests pass, all packages ok).

CWF-17 hub queues: `coord_federation_test.go` (two members and the hub share "Owner PC"; a member waiter woke on
another site's release; unshared resources, other keys, public members, `:` in key ids, unknown fields refused;
idle member waiter ended; off on either side = no hub routes) plus the full Go suite:
`HistoryTest/runs/2026-12-07_080426Z_gateway-coord-federation_f8bce26` (13 coord tests pass, all packages ok).

SHP-N5 person-first leases: `coord_priority_test.go` (4 tests: class order and the human allow-list, take-over
and disconnect/resume, watcher wakes on change without ids, PATCH checks and file persistence) plus the full Go
suite: see the 2026-12-22 `gateway-coord-priority` run in `HistoryTest/runs/`.
