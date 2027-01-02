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
  revocation list names the scope or requester (EMB-47). The provider reads the task between its steps as well, so
  the lease follows the heartbeats through a slow step or a pause (see "Long tasks and long pauses" below).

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
  loop between steps, every third of the lease (30 s at most)
    P->>G: GET /v1/embodied/hands/tasks/{id} (also the provider's sign of life)
    P-->>P: Renew from newer beat, Revoke, stop if cancelled, expired or lapsed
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
| `GET /v1/embodied/hands/{hp}/tasks?wait_s=0..30` | provider | long poll; also its sign of life |
| `POST /v1/embodied/hands/{hp}/tasks/{ht}` | provider | final report, once |
| `POST /v1/embodied/hands/tasks/{ht}/heartbeat` | requester | lease heartbeat |
| `GET /v1/embodied/hands/tasks/{ht}` | requester or provider owner | status, `last_beat_ms`, `receipt_digest`, `steps`. Read by the provider's owner while that provider runs the task, it is the provider's sign of life too |
| `DELETE /v1/embodied/hands/tasks/{ht}` | requester | cancel |

Task states: `queued -> running -> done | refused | failed | stopped`, or `cancelled` / `expired` (at the scope's
`not_after`). Providers that show no sign of life for 90 s, or pass their `ttl_s` (60-28,800 s, default 2 h), drop
out, and their open tasks end as `stopped` / `provider_gone`. A sign of life is a poll (for tasks, witness checks
or body signals) or the owner's read of a task the provider is running. A task is brought up to date whenever it is
read, so a requester sees `provider_gone` as soon as it is true.
State is in memory only, by design: a gateway restart ends every task (fail safe).

### Long tasks and long pauses (ENW-PC-5)

The PC check ENW-PC-5 (Windows 11, 2026-12-22; its raw output was not archived, the two repeats of the faults in
SECURITY-LOG were) found two faults. Both came from the provider talking to the gateway
only at a step:

| What happened on the PC | Why | Now |
|---|---|---|
| A task that did all 5 steps in 171 s ended as `stopped` / `provider_gone` and did not count | a provider cannot poll while it works (a poll would hand it the next task), and the gateway dropped it after 90 s without a poll | the provider's reads of its running task count as its sign of life |
| After a pause of more than 60 s the task ended as `lease_lapsed`, although a heartbeat arrived every 2 s | the lease was renewed only at a step, from the newest heartbeat, which by then was past the old lease end | the lease is renewed between steps too, from each new heartbeat |

Every task now has a **watch** in the provider (`P2P-AI-Nodes/Go/embodiedhands/watch.go`). From the moment a task
is admitted until its executor returns, the watch reads the task from the gateway every third of the lease (20 s
for a 60 s lease, 30 s at most, so three reads fit into the gateway's 90 s). `Provider.WatchEvery` can make it more
frequent (never below 100 ms); a longer value is ignored. Each read:

1. is the provider's sign of life while it cannot poll;
2. renews the lease from the requester's newest heartbeat, so a lease lapses when the heartbeats stop and for no
   other reason. A requester should send a heartbeat at least every third of the lease (`p2phands request` sends
   one every 15 s for its 60 s lease);
3. ends the task when the gateway says it is over (cancelled, expired, provider dropped), when the lease has lapsed,
   when the scope has ended or when the master revoked it. A gate that is paused for the person wakes at once. An
   executor in the middle of a step learns of it at its next gate call, as before: a step in flight is never
   interrupted.

The watch also runs during the simulator rehearsal of a physical task (ENW-15), which can take longer than a lease.

What bounds a pause: it holds the lease only while heartbeats arrive, for at most `--yield-wait-s` in total (10
minutes in the library), and never past the scope's `not_after`. A paused task whose requester cancels, goes
silent or runs out of scope ends at once and frees the body, instead of waiting for the person to leave.

A watch read waits for its answer no longer than the time between two reads (at least 2 s, at most 10 s). A
gateway that accepts the read and then says nothing therefore counts as "no answer" quickly: nothing is renewed and
the lease check ends the task when the lease is over. Without the bound such a gateway held a paused task for the
HTTP client's 40 s.

A provider that was refused a step is never reported as `done`, whatever its executor returns. A stop that only
the watch saw after the last step was admitted (the requester cancelled while the executor wrote its receipt)
leaves the finished task `done`; a gateway that has already ended the task refuses that report anyway.

### Coming back after a drop

A gateway drops a provider that was silent for 90 s (the machine slept, the network was down) and forgets every
provider when it restarts. `Provider.Serve` used to go on polling the dropped id and never got a task again. Now:

- `PollOnce` returns `ErrGone` for the gateway's 404, and `Serve` registers again after one second, under a **new
  provider id** (`Provider.OnRegister`; `p2phands serve` prints it). Requesters find the new id in the directory;
  tasks that were queued for the old id ended as `provider_gone`.
- The body is offered for a set time: `Advert.TTLSeconds`, `p2phands serve --offer-s` (60 to 28,800 s, 2 hours by
  default). Registering again asks for exactly the time that is left, so coming back never extends the offer.
  With less than a minute left, `Serve` ends with `ErrOfferEnded` and `p2phands serve` exits with a line that says
  so. Offering the body again is a new decision of its owner.
- `Serve` also ends by the provider's own clock when the offer is over (checked between two polls, never in the
  middle of a task), so a gateway that cannot be reached, or one that counts time differently, cannot keep the
  body offered.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Remote model acting beyond consent | the provider re-verifies the scope and admits only what its owner switched on; every step passes the gate | OWASP LLM06, NIST AC-3, AC-6 |
| Forged or altered scope | Ed25519 with domain prefix, canonical text, checked at the gateway and again at the provider | CWE-347, NIST SC-13 |
| Replayed scope | one task per scope id per gateway; the scope's own short validity | CWE-294 |
| Irreversible actions | not expressible; unclassified or irreversible steps refused by the gate | ENW-12, CWE-636 |
| Requester disappears mid-task | lease renewed only by newer heartbeats (at every step and between steps); a heartbeat that comes after the lease lapsed does not revive it; stop at the next step, and at once when the task is paused | ENW-6, CWE-613 |
| A paused or slow task holding a body past what the requester allowed | the watch ends it when the requester cancels or goes silent or the scope ends; a pause is bounded by `--yield-wait-s` and the scope's `not_after`; no answer of the gateway can admit a step or move the scope's end; a watch read is bounded (10 s at most), so a silent gateway cannot put off the lease check | CWE-613, CWE-636, CWE-400 |
| A dead provider kept in the directory by somebody else | only the provider owner's read of a task that provider is running counts as its sign of life; a requester's read, a read of a finished task and a stranger's read (404) do not; no read moves the registration's own end (`ttl_s`) | CWE-639, CWE-613 |
| A provider that offers its body for longer than its owner agreed | an offer always has an end (`ttl_s`, at most 8 hours); registering again after a drop asks only for the time left; the provider ends the offer by its own clock as well, without the gateway's help | CWE-613, NIST AC-12 |
| Two goroutines changing one session (the executor's gate and the watch) | one lock for the session, the stop word and the step count | CWE-362 |
| Remote hands acting while the machine's own person is using it | people first (ENW-20): with `Presence` set (`p2phands serve --yield-idle-s` / `--presence-file`) the provider checks before every step, with no network call, and stops with `owner_present`; it refuses queued tasks and the gateway answers new ones with 409 `person_present`. An unreadable idle time counts as "person here" | NIST AC-3, CWE-636 |
| A provider claiming a benchmark score it did not earn, or copying another node's card | executor score (ENW-22): card, results and proof verified with the shared record verifier; the proof names this hands node id and the node key signs for the card; the provider's own number never counts without a matching measurement by an admitted key; refused, not ignored, when `GATEWAY_BENCH_HOSTS` is off | CWE-345, CWE-347, CWE-294, CWE-636 |
| A lost or sold machine that can still send tasks | only your own machines (ENW-37): with `--fleet-log` and `--fleet-id` the requester key must be on the owner's signed device list, checked for every task and every step; no usable list allows nobody | NIST AC-3, CWE-613, CWE-636 |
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
Smoke tests with the real programs: `bash scripts/embodied_hands_smoke.sh` (about 20 s) and, for long tasks, long
pauses and reconnects, `bash scripts/embodied_hands_long_smoke.sh` (about 4 minutes); both are described on the
command page.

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
   and step budget.
4. The person stays longer than the budget: the task stops with `owner_present`, as without the switch.

The requester keeps sending heartbeats during a pause, and the provider's watch keeps the lease following them
(see "Long tasks and long pauses" above), so a pause may be longer than the lease. If the requester cancels, stops
sending heartbeats for longer than the lease, or the scope ends, the pause ends at once and the task with it. An
executor that does not know `resync` stops on it, and the task is reported as `stopped` / `owner_present`, not as a
failure. A task that has not started is still refused while the person is there.

Security: a pause extends nothing the requester was allowed (all checks run again after it, CWE-636 fail
closed); no step happens while paused, the provider only reads the task's status (people first); the pause is
bounded at 10 minutes in the library and 600 s in the command (CWE-400); the value is range-checked (CWE-20). Tests:
`TestHandsE2EYieldResume`, `TestHandsE2ELongPause`, `TestHandsE2EPauseEnds` (gateway package) and
`TestProgExecResync` (`cmd/p2phands`). Evidence:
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

### Only your own machines (ENW-37)

Off unless the owner asks for it. `p2phands serve --fleet-log FILE --fleet-id ID` takes tasks only from the machines on the
owner's signed device list, the list that `p2pnode --fleet-op` keeps ([p2pnode-fleet.md](../commands/p2pnode-fleet.md)).
Without it, `--requesters` can name keys, but that list is fixed when `serve` starts, and a lost laptop stays on it until
somebody remembers.

- A task counts by the key that signed its scope. Use the machine's identity key for `p2phands request --requester-key`: it is
  the key the device list names. The provider's `--node-key` must be on the list too.
- The list file is read and verified again for every task, before every step and at every watch read. A machine that is removed is
  refused from then on. A task of it that runs is stopped before its next step, and at once while it is paused for the person.
  The word is `requester_not_allowed`; it does not count against the provider's reputation.
- A removal counts here when this machine's copy has it. Leave `p2pnode --fleet-op keep` running next to `serve`.
- A copy of the list that lacks entries `serve` has already seen is refused, so an older copy that is put back never brings a
  removed machine back. Between two starts the file's owner and rights count: only your account may change it.
- `--fleet-label work` narrows it to the machines with that label. `--requesters` still counts when it is given as well.
- `serve` does not start with half of the flags, with another fleet's list, with an unreadable list or when this machine is
  not on it. When the list becomes unusable later, no task is taken and `serve` says so once.

In a program: `embodiedhands.Provider.Requesters`, a function that returns the keys that are allowed now.

## 6. Limitations and known risks

- Only your own machines (ENW-37): the provider knows a removal only after its copy of the list was synced. A machine that can no
  longer reach the gateway takes no new tasks either, so the gap is the time between two syncs (5 minutes by default). A step that
  has begun is not interrupted. The gateway still shows the body to others; their tasks are refused by the provider.

- The gateway is a relay: it cannot prove a provider did what it reports. Receipts go to the transparency log
  (EMB-46) and witnesses (ENW-5, design) add a second opinion.
- The per-step status read costs one request per step; executors should batch effects into meaningful steps.
- Yield and resume (ENW-31): while a task is paused the gateway still shows it as `running`, so the requester
  cannot tell a pause from a slow step. The executor must really re-read the screen after `resync`; the provider
  cannot check that it did. The first run on a real Windows desktop (PC check ENW-PC-5, 2026-12-22) paused,
  resumed and stopped as designed and found the two faults fixed above. The recheck of the fix began the same day with
  276a52e08: a task of twelve steps in 120 s ended `done`, the provider came back 2.6 s after a gateway restart, and
  Ctrl-C and closing the window both removed its registration. The steps with a long pause need a person at the mouse
  and are still to come.
- Long tasks (ENW-PC-5): a step in flight is not interrupted when the task is cancelled or its lease lapses; the
  executor is told at its next gate call. The lease compares the gateway's heartbeat times with the provider's
  clock, so clocks that differ by more than a few seconds shorten or lengthen a lease by that much. An executor
  that stays inside one step for more than 90 s after the gateway has already ended the task (cancelled, expired)
  gives no sign of life in that time; the provider is then dropped and comes back under a new id.
- Coming back after a drop gives the provider a new id; a requester that kept the old one has to look the body up
  again. Tasks that were queued for the old id are not moved over.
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
| task `stopped` with `lease_lapsed` | the requester did not beat within the lease. With a provider built before 2026-12-22 it also happened after any gap of more than a lease between two steps (a pause, a slow step); update the provider |
| task `stopped` with `provider_gone` | the gateway had no sign of life from the provider for 90 s, or its offer ended. With a provider or gateway built before 2026-12-22 it also happened to every task longer than 90 s; update both |
| `p2phands serve` prints "registered again as hp_…" | the gateway had dropped the provider (sleep, network outage, gateway restart); it is offered again under the new id for the rest of `--offer-s` |
| task `refused` or `stopped` with `requester_not_allowed` | the key that signed the scope is not in `--requesters`, or not (or no longer) on the provider's device list. Sign with the machine's identity key; sync the list on the provider (`p2pnode --fleet-op sync`) |
| `p2phands serve` says "no task is taken: ..." | its device list cannot be used any more (damaged file, changed rights, this machine was removed); the rest of the line says which |
| `p2phands serve` ends with "the offer has ended" | the time given with `--offer-s` (2 hours by default) is over; run it again to offer the body again |
| `p2phands serve` fails to register with 429 right after an earlier `serve` was killed | a key may have two providers; one that was killed outright stays listed until the gateway drops it after 90 s. Stop `serve` with Ctrl-C or a stop signal, which removes the registration at once |
| task `refused` with `capability_not_offered` | the owner's local policy does not switch that capability on |

## 8. Test evidence

- `P2P-AI-Gateways/Go/internal/gateway/embodied_hands_test.go`, `embodied_hands_e2e_test.go`,
  `P2P-AI-Nodes/Go/embodiedhands/embodiedhands_test.go`; run folder listed in the plan's evidence section.
- Long tasks, long pauses and coming back (ENW-PC-5): `TestHandsE2ELongStep`, `TestHandsE2ELongPause`,
  `TestHandsE2EPauseEnds`, `TestHandsE2EComesBack`, `TestTrustE2ELongRehearsal`,
  `TestHandsWorkingProviderStaysLive` (gateway package); `watch_test.go`, `serve_test.go` (`embodiedhands`);
  `TestSessionAlive` (`embodiedscope`); `TestServeOfferRange`, `TestDryExecWaits` (`cmd/p2phands`); and with the
  real programs `scripts/embodied_hands_long_smoke.sh`. Evidence:
  [2026-12-22_133139Z_embodied-long-tasks_0ab6358](../../HistoryTest/runs/2026-12-22_133139Z_embodied-long-tasks_0ab6358/RUN.md) (tests) and
  [2026-12-22_133536Z_embodied-long-smoke_0ab6358](../../HistoryTest/runs/2026-12-22_133536Z_embodied-long-smoke_0ab6358/RUN.md) (real programs).
- Only your own machines (ENW-37), 2026-12-26: [2026-12-26_142146Z_embodied-own-machines_6fb645c](../../HistoryTest/runs/2026-12-26_142146Z_embodied-own-machines_6fb645c/RUN.md), tests with the race detector and the
  real programs: a listed laptop is served, a stranger and the laptop after its removal are refused. Dry executor, one computer.
