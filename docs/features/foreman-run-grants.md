# Foreman run grants for tools nodes (NR-10)

Status: **built** (opt-in on both sides). Part 1, 2026-12-05: gateway grants and model calls (`GATEWAY_FOREMAN=on`).
Part 2, 2026-12-06: grants carry a goal and an optional project; the Go node runs the loop (`"foreman": true`). Plan: [restructure NR-10](../restructure/NEXUS-NODES-RESTRUCTURE.md); design:
[brainstorm/07 TN-1](../brainstorm/07-tool-only-nodes-and-sync.md).

## 1. Overview

Today the gateway runs every agent loop and sends tool calls to a tools node. A *foreman* tools node runs the loop
itself, next to its sandbox, so heavy builds and test suites load a CPU volunteer instead of the control plane. It
still makes every model call **through the gateway**, under a scoped *run grant*, so the scheduler, trust levels,
licence rules, quotas and run routes (NR-5/NR-6) apply to every call, and model nodes keep their single signed link
to the gateway (ADR-001).

## 2. How it works

```mermaid
sequenceDiagram
  participant U as user key
  participant G as gateway
  participant T as tools node (role tools)
  participant M as model node
  U->>G: POST /v1/foreman/grants {model, goal, project_id?, max_calls, max_tokens, width, ttl_s, trust?}
  G->>T: signed command run_grant {grant_id, model, budgets, expires_at, goal, workspace_id?}
  loop each step of the node's loop
    T->>G: POST /v1/node/model_call {grant_id, messages, tools?, options?}
    G->>M: signed run_inference (normal routing)
    M-->>G: answer
    G-->>T: {message, done_reason, usage, job_id}
    T->>T: allow-listed file tools on the project copy
  end
  T->>G: POST /v1/node/foreman_report {grant_id, status, steps, summary}
  U->>G: GET or DELETE /v1/foreman/grants/{id}
  G->>T: run_grant_revoke (on DELETE)
```

* **Choice of node:** an approved, online node with `role: tools` that lists `foreman_v1` (its operator opted in) and
  whose trust level meets the grant's floor; the least busy wins. With `project_id` it must be the node holding the
  project's ready copy (copy first with `POST /v1/projects/{id}/workspace/sync`); viewers may not start one.
* **The node's loop (Go node, `foreman.go`):** system prompt plus the goal; each step is one model call; tool calls run
  only `list_files`, `read_file`, `search_text`, `find_files` and `write_file` (not in read-only mode) of the
  fs-workspace toolkit, through the same checks as the signed `workspace_tool` command, on the grant's copy. Results go
  back marked untrusted and size-capped; history is trimmed to 512 KiB. It ends on an answer without tool calls
  (`done`), a spent budget (`budget`), revoke, expiry or node stop (`stopped`), or an error (`failed`), and reports.
  Changes stay in the node's copy; collect them with the existing delta flow (`workspace/delta`).
* **Budgets:** `max_calls` (1..2000, default 100), `max_tokens` (1000..20,000,000, default 1,000,000; prompt plus
  completion), `width` (concurrent calls, 1..8, default 1), `ttl_s` (60..21600, default 1800). A malformed call is
  refused before anything is counted; a call that never reached a model node gives its call back.
* **Accounting:** usage is charged to the grant owner's key, and the owner's rate limit and monthly quota apply to
  every call.

* **Board tasks (NR-11 step 3, `foreman_boards.go`):** with `GATEWAY_FABRIC_BOARDS` on, an admin key can add
  `"board_task": {"board": "roadmap", "task": "readme"}` to a grant. The gateway claims the task: `assignee` is set to
  `<grant id>@<board writer id>`, `status` to `doing` and `grant` to the grant id.
  * The node's report writes only its status word. `done` keeps the claim. `failed`, `stopped`, `budget` and a revoke
    release the task: `assignee` is cleared, `status` becomes `open` and `last_result` is set.
  * A task someone else holds is refused with 409 `task_claimed`. The exception is a claim held by one of this
    gateway's own grants that ended without a report, which can be taken over.
  * Only the grant that the board names as the holder can finish or release the task. After an exchange in which another
    gateway's claim won, the report or the revoke of the grant that lost changes nothing on the board (since 2026-12-26).
    Its run is not stopped by that. Until the first exchange each gateway sees only its own claim, so a run that ends
    before it can still release the task.
  * On a shared board, the claim reaches the other Dev-Orchestrators through the hub
    ([sync fabric](sync-fabric.md)).

* **Grant-scoped test runs (2026-12-07, `foreman_tests.go`):** a grant may ask for `"max_test_runs": N` (0..50,
  default 0 = no tests). It needs `project_id`, the editor role on the project, `GATEWAY_EXEC` covering the owner key and
  `GATEWAY_WORKSPACE_TOOLS` on; all four are checked when the grant is made and again on every run. The node's loop then
  also offers the model `run_tests {framework, cwd?}` (framework `cargo` | `go` | `make` | `npm` | `pytest` |
  `unittest`). The node forwards only those two arguments to `POST /v1/node/foreman_test {grant_id, framework, cwd?}`;
  the gateway runs the exec-sandbox `run_tests` tool on the grant's copy exactly as a direct call by the owner would (it
  builds the fixed argv, signs the `run_job`, the runner verifies it and runs it without network on a snapshot) and
  answers `{object:"foreman.test_run", grant_id, result}` with the untrusted evidence. One run at a time per grant,
  120 s each, plus the owner key's run slots. A copy replaced since the grant was made is refused (409
  `copy_changed`). `GET /v1/foreman/grants/{id}` shows `max_test_runs` and `test_runs`.
* **Shard pairing (2026-12-07, `foreman_pairing.go`):** with `GATEWAY_AUTO_CLUSTERS=engine|total`, a grant's model
  calls start in the model shard paired with its tools node's shard (the inverse of NR-6 tools pairing: same trust
  class, same tier first, lowest number first; a "both" or total-mode shard is its own home). It only reorders inside
  a tier, like NR-6 run stickiness, and the home is dropped when the grant ends.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Another node uses a grant | A grant is bound to the session peer it was issued to; other nodes get 404 | CWE-639, NIST AC-3 |
| The node picks another model, reads the owner's files | Model fixed by the grant; `model`, `workspace_id`, `session_id` and file ids refused | CWE-639, CWE-200, CWE-862 |
| Malformed or oversized messages | Same validators as `/api/chat` (`parseOllama`: messages, tools, allow-listed options), body limit | CWE-20, CWE-770 |
| Runaway loop | Calls, tokens, width and expiry checked on every call; owner can revoke at once (410 afterwards) | NIST AC-6, CWE-770 |
| Trust bypass | Grant floor is the stricter of the request and the owner key's level; node choice and every model call use it | NIST AC-4 |
| Deleted or over-quota owner | Owner key looked up per call; missing key ends the grant (410); `enforce` applies rate and quota | CWE-636 |
| State exhaustion | At most 256 live grants, 8 per key; ended grants pruned | CWE-770 |
| A model's tool call escapes the project or runs commands | Five allow-listed file tools only, run through `runWorkspaceTool` (path, size and read-only checks) and the toolkit's own checks, in the grant's workspace only; no shell or run tool | CWE-22, CWE-78, NIST AC-6 |
| Prompt injection through file contents | Tool results are wrapped as untrusted data; the fixed system prompt says so; the summary returns marked untrusted | OWASP LLM01 |
| A node runs loops its operator did not want | Node config `foreman` defaults to false; the gateway only picks nodes listing `foreman_v1` | NIST CM-7 |
| A grant takes work another orchestrator or person holds | Board tasks need an admin key; the task must exist and be unclaimed, or be held by an ended grant of this same gateway | NIST AC-3, AC-4 |
| A node's summary spreads prompt injection through a shared board | Only the fixed status word is written to the board, never the summary | OWASP LLM01 |
| A grant runs arbitrary programs | Test runs are off unless the owner asks; the node sends only a framework from a fixed list and a folder; the gateway builds the fixed argv and signs the job; the runner has no network and works on a snapshot | CWE-78, CWE-88, NIST AC-6, CM-7 |
| Rights taken away after the grant | Exec, workspace tools, project role and owner key re-checked on every test run | NIST AC-3, CWE-636 |
| Tests on a folder the loop never saw | Run refused when the project copy changed since the grant (409 `copy_changed`) | CWE-367 |
| Test-run flood | At most `max_test_runs` (<= 50) per grant, one at a time, the owner's run slots, 120 s each; the node counts too | CWE-770 |
| Shard pairing crosses trust classes | Pairing only among shards of the same trust class; reorder inside a tier only | NIST AC-4 |
| Leaks in logs | Grant ids and counts only; prompts and answers are never logged | CWE-532 |

Standards: NIST SP 800-218 PW.1/PW.5; SP 800-53 AC-3, AC-4, AC-6; OWASP API1/API4. Not a formal compliance assessment.

## 4. How to use it

1. Set `GATEWAY_FOREMAN=on` and restart the gateway ([nexus-fabric settings](../configuration/nexus-fabric.md)).
2. Attach a tools node (`role: tools`, ADR-037) and approve it.
3. Create a grant:
   `curl -s -H "Authorization: Bearer $KEY" -d '{"model":"qwen2.5-coder:7b","max_calls":50,"width":2}' $GW/v1/foreman/grants`
4. On the tools node set `"foreman": true` (and `"role": "tools"`) in its config and restart it. It then runs the loop
   for each grant and reports at the end.
5. Watch usage with `GET /v1/foreman/grants/{id}`; stop with `DELETE`.

## 5. Dependencies

Go standard library only. No new module.

## 6. Limitations and known risks

* Grants live in memory: a gateway restart ends them (fail closed). Shared (Redis) mode keeps them per replica.
* The grant binds the project's copy on one node, not a version number; a newer copy started meanwhile replaces the
  folder under the loop (the workspace lock keeps each tool call consistent).
* The loop runs only the project's own tests (six frameworks), never other commands. The tests are the project's
  code, so only owners who trust the project should grant test runs (same rule as `GATEWAY_EXEC`). Only the Go node
  implements the loop.
* Shard pairing needs automatic clusters; without them the first model call picks the home as before.

## 7. Troubleshooting

| Error | Meaning |
|---|---|
| 404 on `/v1/foreman/grants` | `GATEWAY_FOREMAN` is off or the node listener is not configured |
| 503 `no_capacity` | No approved tools node at the grant's trust level is online |
| 410 `grant_ended` | Revoked, expired, or the owner key was deleted |
| 429 `budget_exhausted` / `concurrency_limit` | Calls or tokens spent / `width` calls already running |
| 409 `task_claimed` | The board task is held by a person, another gateway, or a live grant |
| 403 on `board_task` | Board tasks need an admin key |
| 403 `test_runs_not_granted` / `exec_not_allowed` | The grant has no `max_test_runs`, or `GATEWAY_EXEC` does not cover the owner key |
| 409 `copy_changed` | The project's copy was replaced since the grant was made; make a new grant |

## 8. Test evidence

Grant-scoped test runs and shard pairing (2026-12-07): gateway `foreman_tests_test.go` (hostile bodies including
`argv`, bad framework, `cwd` escape and a bad grant id never reach the runner; a real run signs the fixed `go test`
argv on the grant's copy; budget of 2 then 429; revoke 410; no `max_test_runs` 403; four bad create values; another
node 404; `GATEWAY_EXEC=admin` refuses a user key) and `foreman_pairing_test.go` (paired model shard per tools shard,
model shard is its own home, no cross-trust pairing, nothing seeded with auto clusters off, home dropped at grant
end); node `TestForemanGrantScopedTestRuns` (only `grant_id`, `framework`, `cwd` forwarded, node-side budget, six
tools offered, five bad grants refused). Run: `HistoryTest/runs/2026-12-07_072954Z_gateway_c4d139c` (full gateway and Go node suites, pass).

`foreman_test.go`: grant command to the tools node, routed model call, another node refused, six hostile bodies,
budget exhaustion, usage view, other user's key refused, seven bad create requests, trust floor with no eligible node,
revoke (410 and `run_grant_revoke`), off by default; part 2: goal delivered, four bad reports, another node's report,
one report only, finished state, no opted-in node, no copy (409), outsider (404), grant bound to the copy's node.
Node `foreman_test.go` (real fs-workspace toolkit): write, refused `delete_path`, path escape refused, report `done`
after 4 steps; opt-in and five bad grants; revoke during a call ends `stopped`. Runs: `HistoryTest/runs/2026-12-06_201122Z_node-go_b172e9c` (Go node suite,
pass), `HistoryTest/runs/2026-12-06_201217Z_gateway_b172e9c` (gateway suite, pass). Archived run: `HistoryTest/runs/2026-12-05_200400Z_gateway_717cc2f` (full gateway suite and `go vet`, pass).

NR-11 step 3 (`foreman_boards_test.go`): claim, second grant refused, user key refused, three bad `board_task`
shapes, report keeps the claim and keeps the summary off the board, failed and revoke release, expired grant's claim
taken over, a person's claim kept. Run: `HistoryTest/runs/2026-12-07_033759Z_gateway_cb67e5b` (full gateway and syncfabric suites, pass).
