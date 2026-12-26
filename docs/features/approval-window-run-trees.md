# Approval window, run trees and helper agents (ADR-060)

Status: **built** on the Go gateway (2026-12-07, phases BW1 + BW2). The chat app part (BW3) lives in
the private master repository. Design and the maintainer's answers: [chat-bypass-subagents-design.md](chat-bypass-subagents-design.md);
decision: ADR-060 in [DECISIONS.md](../DECISIONS.md).

## 1. Overview

* **Approval window.** Long agent runs stop at every write for a person's Approve. A project's owner or editors can
  open a window of 15, 30 or 60 minutes (2 or 4 hours when the operator allows it). During the window the gateway
  approves that key's own runs' workspace writes in that project and, by default, the project's check commands, with
  an audit line and a run event for each. Internet tools, connector calls, compose tests, protected paths and
  credential-looking content still wait for the person.
* **Run trees.** Runs carry a `parent`: the Autopilot mission that started them, or another run of the same key
  (`parent_run`). Clients list a parent's runs and stop a whole tree.
* **Helper agents (opt-in).** With `GATEWAY_SPAWN_AGENT=on` a run that names `spawn_agent` may start up to 4 helper
  runs for sub-tasks, one level deep, sharing the parent's steps, tool calls and time.

## 2. How it works

```mermaid
sequenceDiagram
  participant App as Chat app (key K)
  participant GW as Gateway
  participant Run as Agent run of K in project P
  App->>GW: POST /v1/projects/P/approval-window {minutes: 30}
  GW-->>App: open, ends_at
  Run->>GW: write_file needs an approval
  GW->>GW: windowTry: window of (K, P)? role still editor/owner? hold rules?
  alt allowed
    GW-->>Run: approved (event tool.window_approved, audit line)
  else held
    GW-->>App: approval card as usual (event tool.window_held with the reason)
  end
```

### 2.1 Approval window (`approval_window.go`)

* One window per key and project, in memory only: a gateway restart closes every window.
* Modes (B1): `writes_checks` (default) approves writes and `run_command` calls whose argv equals a check command of the
  project; `writes_only`; `any_command` approves any sandbox command and is offered only with
  `GATEWAY_APPROVAL_WINDOW_ANY_COMMAND=on`.
* Check commands are every `run` list of the project's flow file stages ([flow-file.md](../files/flow-file.md)) plus
  [`.p2p/checks.json`](../files/project-checks.md), read from the project's main version, at most 32. Only
  the project's owner can change them. A window keeps to the list it was opened with: when the list changes, check commands wait for
  a person (`checks_changed`) until a new window is opened.
* Who (B3): owner and editors; `PUT …/approval-window/settings {"owner_only": true}` limits it to the owner.
* At every approval the gateway looks the key up again and checks its role; a key that was deleted or lost its role
  (or a project switched to owner-only) closes the window and the call goes to the person.
* Calls that already waited when the window opened are decided right away by the same rules.

### 2.2 Run trees and helpers (`run_tree.go`)

* `parent: {kind: "mission"|"run", id}` on the run view. Autopilot sets `mission`; `POST /v1/agents/runs` accepts
  `parent_run` (a run of the same key).
* `GET /v1/agents/runs?parent=<id>` lists the key's runs under that parent; `POST /v1/agents/runs/{id}/cancel?tree=1`
  also stops its children.
* `spawn_agent {task, tools?}`: the helper run gets the parent's model, trust level, engine filter, licence constraint,
  approval timeout and a subset of its workspace tools (never `spawn_agent` or connector tools). It gets only the
  steps, tool calls and time the parent has left; afterwards its steps count against the parent's `max_steps`
  (`child_steps`) and its calls against the parent's `max_tool_calls`. The parent waits; ending the parent ends the
  helper. The helper's answer returns to the parent's model as data. A helper that read web pages or connector data
  marks the parent the same way.
* Events on the parent: `run.child_started`, `run.child_finished`, and `run.child_waiting {child_run, approval_id,
  tool}` each time a helper shows a new approval card. The card itself (with arguments) is read and decided on the
  helper's run: `GET|POST /v1/agents/runs/{child_run}/approvals`, with the usual key check.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Unreviewed changes for too long | Off by default; 60 minutes at most (4 h only behind an operator switch); one key, one project; memory only | NIST CM-7, AC-12; OWASP LLM06 |
| Writes to sensitive files | Autopilot guard: CI files, VCS internals, `.env`, credential-looking content always go to a person; restoring or dropping versions too | CWE-732, CWE-798 |
| Arbitrary commands | Only argv lists equal to a project check, compared element by element; any-command mode only behind an operator switch. The list is the owner's, and a list that changes during a window is not used by it | CWE-78, CWE-88, CWE-269, CWE-367 |
| Data leaving or prompt injection | Internet and connector calls, and every call of a run that holds web or connector content, always ask | NIST AC-4; OWASP LLM01 |
| Role changes during a window | Key and role checked at every approval; loss closes the window | NIST AC-3, CWE-613, CWE-639 |
| Not knowing what was approved | Audit line (key, run, tool, digest; never arguments) and run event per call; the window counts them | NIST AU-2, AU-3, AU-12; CWE-532 |
| Linking or stopping another key's runs | `parent_run` and `?tree=1` only for the key's own runs | CWE-639, OWASP API1 |
| Runaway helpers | 4 per run, one level, one at a time, parent's remaining limits, charged back | CWE-770, OWASP LLM10 |

Formal compliance needs an assessment.

## 4. How to use it

```sh
# Operator: turn the features on (all off by default).
export GATEWAY_AGENT_RUNS=on GATEWAY_APPROVAL_WINDOW=true
# Optional: GATEWAY_APPROVAL_WINDOW_LONG=true GATEWAY_APPROVAL_WINDOW_ANY_COMMAND=true GATEWAY_SPAWN_AGENT=true

# Open a 30-minute window for your key in project P (owner or editor):
curl -sS -X POST -H "Authorization: Bearer $P2P_API_KEY" -H 'content-type: application/json' \
  -d '{"minutes":30}' https://gateway.example/v1/projects/P/approval-window
# See it, then end it early:
curl -sS -H "Authorization: Bearer $P2P_API_KEY" https://gateway.example/v1/projects/P/approval-window
curl -sS -X DELETE -H "Authorization: Bearer $P2P_API_KEY" https://gateway.example/v1/projects/P/approval-window

# A run with a helper agent:
curl -sS -X POST -H "Authorization: Bearer $P2P_API_KEY" -H 'content-type: application/json' \
  -d '{"project_id":"P","model":"m","messages":[{"role":"user","content":"Fix the tests"}],
       "tools":["read_file","write_file","run_tests","spawn_agent"]}' https://gateway.example/v1/agents/runs
# Its helpers:
curl -sS -H "Authorization: Bearer $P2P_API_KEY" "https://gateway.example/v1/agents/runs?parent=run_..."
```

Settings: `GATEWAY_APPROVAL_WINDOW`, `GATEWAY_APPROVAL_WINDOW_ANY_COMMAND`, `GATEWAY_APPROVAL_WINDOW_LONG`,
`GATEWAY_SPAWN_AGENT` in [gateway-compose.md](../configuration/gateway-compose.md). Routes in
[api/gateway.md](../api/gateway.md).

## 5. Dependencies

Go standard library and the repository's own `internal/flow` package. No new third-party code.

## 6. Limitations and known risks

* The window trusts the guard's list of sensitive paths; a project that keeps secrets in unusual places should not
  use it.
* Check commands still run model-proposed working directories (`cwd`) inside the workspace; they use CPU for their time
  limit.
* `any_command` lets a model run what it likes in the sandbox for the window's length: the sandbox is then the only
  barrier.
* Helper runs share the key's active-run limit; a helper that cannot start is reported to the parent's model.
* Helper token use is shown on the parent (`child_tokens`) but billed on the helper run as usual.

## 7. Troubleshooting

* `window_off` (409): the operator has not set `GATEWAY_APPROVAL_WINDOW`.
* `forbidden_role` (403): only the owner or editors (or only the owner when `owner_only` is set) can open a window.
* `window_too_long` / `mode_not_allowed`: the operator has not set `GATEWAY_APPROVAL_WINDOW_LONG` /
  `GATEWAY_APPROVAL_WINDOW_ANY_COMMAND`.
* A write still asks during a window: the run's events show `tool.window_held` with the reason (`guard`, `command`,
  `checks_changed`, `net`, `connector`, `web_content`, `versions`, ...).
* `spawn_off` (403): `GATEWAY_SPAWN_AGENT` is off. `budget_exhausted` in a tool result: the parent has no steps, calls
  or time left for a helper. `child_limit`: 4 helpers already ran.
* A helper seems stuck: it is waiting for an approval. The parent's events show `run.child_waiting`; decide the card
  on the helper's run id, not the parent's.

## 8. Test evidence

- [2026-12-07_115400Z_gateway_8f647b7](../../HistoryTest/runs/2026-12-07_115400Z_gateway_8f647b7/RUN.md): go vet, all 8 Go gateway packages pass, including the new window and run-tree tests; API docs 0 missing.
- [2026-12-07_120130Z_gateway_98ab348](../../HistoryTest/runs/2026-12-07_120130Z_gateway_98ab348/RUN.md): go vet, 8/8 Go gateway packages pass, including `TestSpawnChildWaiting` (helper approval cards announced on the parent).
- [2026-12-26_203020Z_gateway_95a45be](../../HistoryTest/runs/2026-12-26_203020Z_gateway_95a45be/RUN.md): the owner's check list and `checks_changed`.
