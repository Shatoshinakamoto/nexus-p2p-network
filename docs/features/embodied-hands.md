# Remote hands and the body directory (EMB-43, ENW-2, ENW-6)

Opt-in gateway relay (`GATEWAY_EMBODIED_HANDS=on`) plus a Go provider helper (`P2P-AI-Nodes/Go/embodiedhands`)
that let one person's agent ask another node to do a small, signed, sandboxed task in an app, and let anyone see
which bodies offer what. Plan rows: [EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md). The permission
grammar is [embodied-remote-hands-scope.md](embodied-remote-hands-scope.md).

## 1. Overview

- **Body directory (ENW-2)**: providers advertise OS family, capabilities (from the `embodiedscope` menu), app ids,
  sandbox kinds and device kinds. `GET /v1/embodied/bodies?capability=&app=&os=` answers "who can do this?".
- **Remote hands (EMB-43)**: a requester signs a scope for one task and submits it to one provider; the provider
  re-verifies it, asks its owner's local policy, runs it in a sandbox with a gate before every step, and reports
  `done | refused | failed | stopped` with a receipt digest.
- **Dead-man stop (ENW-6)**: the requester sends heartbeats; the provider renews the lease only from a newer
  heartbeat and stops at the next step when the lease lapses, the task is cancelled or expires, or the master's
  revocation list names the scope or requester (EMB-47).

## 2. How it works

```mermaid
sequenceDiagram
  participant R as Requester
  participant G as Gateway (relay)
  participant P as Provider (body owner)
  P->>G: POST /v1/embodied/hands {advert}
  R->>G: GET /v1/embodied/bodies?capability=desktop.app
  R->>G: POST /v1/embodied/hands/{hp}/tasks {scope}
  G-->>G: Parse scope, node key, offered capability/app/sandbox, replay, caps
  P->>G: GET /v1/embodied/hands/{hp}/tasks?wait_s=25 (long poll)
  G->>P: task + exact signed scope
  P-->>P: Parse again, Admit(owner policy, revocations)
  loop every step
    P->>G: GET /v1/embodied/hands/tasks/{id} (status, last_beat)
    P-->>P: Renew from newer beat, Revoke, Check(step)
  end
  R->>G: POST .../tasks/{id}/heartbeat (every < lease)
  P->>G: POST /v1/embodied/hands/{hp}/tasks/{id} {status, receipt_digest, steps}
  R->>G: GET /v1/embodied/hands/tasks/{id}
```

| Route | Who | What |
|---|---|---|
| `POST /v1/embodied/hands` | provider | `{node_key, os, capabilities, apps, sandboxes, devices, ttl_s}` -> `hp_…` |
| `DELETE /v1/embodied/hands/{hp}` | provider (owner key) | stop; queued and running tasks become `stopped` |
| `GET /v1/embodied/bodies` | any key | directory: menus and node public keys only |
| `POST /v1/embodied/hands/{hp}/tasks` | requester | `{scope: {scope, sig}, task?: {pack: pk_…, skill: name}}` -> `ht_…` (queued). The optional task names a commons skill; never free text |
| `GET /v1/embodied/hands/{hp}/tasks?wait_s=0..30` | provider | long poll; also its liveness signal |
| `POST /v1/embodied/hands/{hp}/tasks/{ht}` | provider | final report, once |
| `POST /v1/embodied/hands/tasks/{ht}/heartbeat` | requester | lease heartbeat |
| `GET /v1/embodied/hands/tasks/{ht}` | requester or provider owner | status, `last_beat_ms`, `receipt_digest`, `steps` |
| `DELETE /v1/embodied/hands/tasks/{ht}` | requester | cancel |

Task states: `queued -> running -> done | refused | failed | stopped`, or `cancelled` / `expired` (at the scope's
`not_after`). Providers that do not poll for 90 s, or pass their `ttl_s` (60-28,800 s, default 2 h), drop out.
State is in memory only, by design: a gateway restart ends every task (fail safe).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Remote model acting beyond consent | the provider re-verifies the scope and admits only what its owner switched on; every step passes the gate | OWASP LLM06, NIST AC-3, AC-6 |
| Forged or altered scope | Ed25519 with domain prefix, canonical text, checked at the gateway and again at the provider | CWE-347, NIST SC-13 |
| Replayed scope | one task per scope id per gateway; the scope's own short validity | CWE-294 |
| Irreversible actions | not expressible; unclassified or irreversible steps refused by the gate | ENW-12, CWE-636 |
| Requester disappears mid-task | lease renewed only by newer heartbeats; stop at the next step | ENW-6, CWE-613 |
| Remote hands acting while the machine's own person is using it | people first (ENW-20): with `Presence` set (`p2phands serve --yield-idle-s` / `--presence-file`) the provider checks before every step, with no network call, and stops with `owner_present`; it refuses queued tasks and the gateway answers new ones with 409 `person_present`. An unreadable idle time counts as "person here" | NIST AC-3, CWE-636 |
| A provider claiming a benchmark score it did not earn, or copying another node's card | executor score (ENW-22): card, results and proof verified with the shared record verifier; the proof names this hands node id and the node key signs for the card; the provider's own number never counts without a matching measurement by an admitted key; refused, not ignored, when `GATEWAY_BENCH_HOSTS` is off | CWE-345, CWE-347, CWE-294, CWE-636 |
| Gateway unreachable mid-task | no status read = no step (`gateway_unreachable`) | CWE-636 |
| Seeing other people's tasks or bodies' owners | tasks visible to requester and provider owner only (others 404); directory has no owner key ids | CWE-639, CWE-359 |
| Free text in adverts or reports (PII, log injection) | menus, strict patterns, fixed error words, 64-hex digests only | CWE-20, CWE-117, CWE-209 |
| Flooding | 2 providers per key, 256 per gateway, queue 4 per provider, 4 open tasks per requester, 1,024 tasks kept, 16 KiB bodies, key rate limit on writes | CWE-400, CWE-770 |
| Plain-text transport | the provider refuses non-https gateways unless `AllowHTTP` (tests only) | NIST SC-8 |

Audit lines carry key ids, provider/task ids, capability and status words, never scope text (NIST AU-2/AU-3,
CWE-532). Formal compliance needs an assessment; this list is not a compliance claim.

## 4. How to use it

Gateway:

```sh
GATEWAY_EMBODIED_HANDS=on ./gateway
```

Provider (Go):

```go
p := &embodiedhands.Provider{Gateway: "https://gw.example.org", Key: os.Getenv("P2P_KEY"),
    Advert: embodiedhands.Advert{NodeKey: nodeHex, OS: "windows:11", Capabilities: []string{"desktop.app"},
        Apps: []string{"notepad"}, Sandboxes: []string{"vm"}},
    Policy: embodiedscope.Policy{Node: nodeHex, Offers: map[string]embodiedscope.Offer{
        "desktop.app": {Apps: []string{"notepad"}, Sandboxes: []string{"vm"}}}, RequireRevocations: true},
    Revocations: latestList, Executor: myExecutor}
if err := p.Register(ctx); err != nil { return err }
go p.Serve(ctx)
```

The executor must call `gate(step)` before every effect and stop on any error.

Requester:

```sh
curl -sS -H "Authorization: Bearer $KEY" "https://gw.example.org/v1/embodied/bodies?capability=desktop.app&app=notepad"
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  --data @signed-scope-body.json https://gw.example.org/v1/embodied/hands/hp_0123456789abcdef/tasks
curl -sS -X POST -H "Authorization: Bearer $KEY" https://gw.example.org/v1/embodied/hands/tasks/ht_0123456789abcdef/heartbeat
```

Command line: [p2phands](../commands/p2phands.md) (`keygen`, `serve` with a `dry` or `exec` executor, `request`).
Smoke test: `bash scripts/embodied_hands_smoke.sh`.

## 5. Dependencies

Go standard library and the sibling `embodiedscope` package. No new third-party modules (nothing to CVE-check).

### People first (ENW-20)

Off unless the owner asks for it. `p2phands serve --yield-idle-s 30` treats the person as present while their last
keyboard or mouse input is newer than 30 seconds (Windows; the reading is a tick count only, nothing about what
was typed). `--presence-file PATH` treats them as present while that file exists, on any system, so a script or a
desktop switch can say "I'm here". While the person is present:

- each poll carries `present=1`, the directory shows `person_present: true` and a new submit gets 409
  `person_present`. A provider with a presence switch polls every 5 s at most, so the gateway's flag is at most
  about 5 s old (a task accepted in that gap is still refused by the provider before any step);
- a task that was already queued is refused with `owner_present` before any step;
- a running task stops before its next step with `owner_present`.

Refusals and stops are not counted in the provider's reputation. Without the switch below a stopped task is not
resumed; the requester submits again later or picks another body.

### Yield and resume (ENW-31)

Off unless the owner asks for it: `p2phands serve --yield-wait-s 120` (5 to 600, with one of the two presence
switches). A running task then **pauses** instead of stopping when the person steps in:

1. Before a step the gate sees the person. Nothing is done; the gate waits and looks again every 250 ms.
2. The person leaves within the budget (120 s here, counted in total over the whole task): the gate answers
   `resync`. That step was **not** admitted. The executor re-reads the screen, because the person may have changed
   anything, and asks the gate again, for the same step or another one.
3. The gate then runs every check again: task status at the gateway, the requester's lease, revocations, scope
   and step budget. A task the requester cancelled, or whose lease ran out during the pause, stops here.
4. The person stays longer than the budget: the task stops with `owner_present`, as without the switch.

The requester keeps sending heartbeats during a pause; if it stops, the lease lapses and the task ends when it
would resume. An executor that does not know `resync` stops on it, and the task is reported as `stopped` /
`owner_present`, not as a failure. A task that has not started is still refused while the person is there.

Security: a pause extends nothing the requester was allowed (all checks run again after it, CWE-636 fail
closed); no step and no network call happens while paused (people first); the pause is bounded at 10 minutes
in the library and 600 s in the command (CWE-400); the value is range-checked (CWE-20). Tests:
`TestHandsE2EYieldResume` (gateway package) and `TestProgExecResync` (`cmd/p2phands`). Evidence:
`HistoryTest/runs/2026-12-22_111553Z_embodied-yield-resume_9e09de8`.

### Scored executors (ENW-22)

Needs `GATEWAY_BENCH_HOSTS=on` (see [minimum-score-routing.md](minimum-score-routing.md)); without it an advert
with a score and a task with `min_score` are refused, never accepted unchecked.

A provider may show which benchmarked model its executor falls back to when a replayed skill does not cover a
step (the ENW-10 study measured 88 % task success with a 3B model against 71 % with a 1.5B one on such steps):

```
p2phands node-id --node-key hands.seed                 # prints the 40-hex hands node id
p2pbench host-card --model qwen2.5-coder:3b --node-id <that id> --key bench-ed25519.pk8 \
         --result r1.json --result confirm.json --valid-days 7 --out executor.json
p2phands serve --node-key hands.seed --apps notepad --executor exec --exec C:\\nexus\\uia-exec.exe \
         --executor-score executor.json
```

The bundle is the same file a chat node uses ([bench-host-bundle.md](../files/bench-host-bundle.md)); for hands it
names the hands node id, and `p2phands` adds the node key's own signature. The directory then shows
`executor: {model, model_cid, benchmarks}`. A requester asks with `p2phands request ... --min-score gsm8k:0.7`
(body field `min_score`, the same object as `requirements.min_score` of a chat request). The gateway answers
409 `score_not_met` with one fixed word when the body has no card (`no_card`), the score is too low
(`below_minimum`), nobody else measured the same (`not_confirmed`) and so on.

A hands provider is any key holder, so its own number never counts alone: one key of
`GATEWAY_BENCH_HOST_KEYS`, other than the card's, must have measured the same model with matching answers. That
record may ride in the bundle (up to 4 records, 128 KiB) or be known to the gateway from its nodes, federation
or benchmark queue. The score says what the model can do; it does not prove the executor calls that model.

## 6. Limitations and known risks

- The gateway is a relay: it cannot prove a provider did what it reports. Receipts go to the transparency log
  (EMB-46) and witnesses (ENW-5, design) add a second opinion.
- The per-step status read costs one request per step; executors should batch effects into meaningful steps.
- Yield and resume (ENW-31): while a task is paused the gateway still shows it as `running`, so the requester
  cannot tell a pause from a slow step. The executor must really re-read the screen after `resync`; the provider
  cannot check that it did. Not yet tried on a real Windows desktop (PC check ENW-PC-5).
- The real desktop executor is NEXUS's UI Automation executor; its end-to-end run is PC check ENW-PC-3.

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 404 on every route | `GATEWAY_EMBODIED_HANDS` is off |
| 400 `not_for_this_node` / `not_offered` | the scope names another node key, or a capability/app/sandbox the provider does not advertise |
| 409 `scope_used` | that scope id was already submitted; sign a new scope |
| 429 `provider_busy` / `task_limit` / `provider_limit` | caps reached; wait or stop something |
| 409 `person_present` on submit | the person at that machine is using it; try later or pick another body |
| task `stopped` or `refused` with `owner_present` | the person took the machine back (people first, ENW-20); nothing is wrong |
| task `stopped` with `receipt_reused` | the executor handed back a receipt digest that already counts for another task, so the gateway refused the done report and the provider closed the task (ENW-27). The executor must write a new receipt for every run; see [embodied-trust.md](embodied-trust.md) |
| `--yield-wait-s` refused at start | it needs `--yield-idle-s` or `--presence-file`, and a value of 0 or 5 to 600 |
| executor gets `{"ok": false, "error": "resync", "resync": true}` | the task was paused for the person and may go on: re-read the screen, send the next step line (ENW-31) |
| `--yield-idle-s` refused at start | input idle time is read on Windows only; use `--presence-file` |
| 409 `score_not_met` on submit | the body's executor model does not meet `min_score`; the word in brackets says why (`no_card`, `below_minimum`, `not_confirmed`, `result_too_old`, ...) |
| 400 `min_score_off` | the gateway runs without `GATEWAY_BENCH_HOSTS=on` |
| 400 `bad_executor_score` at registration | the bundle was made for another node id or tag (`bad_proof`), is damaged, too big, or has more than 4 records |
| task `stopped` with `lease_lapsed` | the requester did not beat within the lease |
| task `refused` with `capability_not_offered` | the owner's local policy does not switch that capability on |

## 8. Test evidence

- `P2P-AI-Gateways/Go/internal/gateway/embodied_hands_test.go`, `embodied_hands_e2e_test.go`,
  `P2P-AI-Nodes/Go/embodiedhands/embodiedhands_test.go`; run folder listed in the plan's evidence section.
