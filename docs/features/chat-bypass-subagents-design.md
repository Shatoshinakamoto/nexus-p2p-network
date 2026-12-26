# Time-boxed approval window and run trees for the chat app (design, ADR-060)

Status: **accepted** (2026-12-07; B1-B4 answered by the maintainer, section 9). **BW1 and BW2 built** on the Go gateway
(2026-12-07, guide [approval-window-run-trees.md](approval-window-run-trees.md)); BW3 (chat app) is in the private master repository. It is the gateway part of the private master's chat
frontend phase PRV-23g part 2 (plan items A9 "bypass window" and A4 "subagents under their parent"). The maintainer
asked on 2026-12-07 to work on it after scheduled prompts (ADR-059). Building starts after the maintainer answers
the choices in section 9; the recommended answers are shown as the planned behaviour.

## 1. Overview

* **Approval window (A9).** Long agent runs stop at every write for a person's Approve. Coding tools offer a
  "bypass permissions" mode for a short time. Here the same idea is kept narrow: for 15, 30 or 60 minutes, in one
  project, the gateway itself approves that key's workspace writes and allow-listed check commands, with a red banner
  in the app and an audit line for every call. Internet tools, connectors and person-only actions still ask.
* **Run trees (A4).** Autopilot missions and best-of-N attempts start several agent runs, and the app cannot show
  which run belongs to which. Runs get a `parent` link (a mission or another run), so the Agents view can show a
  tree and stop a whole branch.

## 2. How it works

### 2.1 Approval window

* **Off by default:** `GATEWAY_APPROVAL_WINDOW=on`; needs `GATEWAY_AGENT_RUNS`.
* `POST /v1/projects/{id}/approval-window {minutes: 15|30|60}` opens a window for **this key in this project**. Only
  the project's owner or editors may open one (B3). One window per key and project; opening again replaces it.
  `DELETE` closes it at once; `GET` shows `{open, ends_at, approved_calls}`.
* While open, when a run of this key in this project reaches an approval, the gateway approves it itself if:
  * the access class is `write` (workspace) and the Autopilot guard (`missions_approve_guard.go`) passes: no CI
    configuration, VCS internals, credential or key files, `.env`, no content that looks like a credential; or
  * (B1) the call is `run_command` in the sandbox runner and its argv matches the project's check list
    (`.p2p/checks.json` or the P2P-AI.md flow file's checks, ADR-035), never a shell string.
* Never approved by the window: `net` tools, connector calls (ADR-058), local commits or pushes on the owner's
  machine, anything with an unknown access class (fail closed).
* The window ends at `ends_at`, on `DELETE`, when the key is revoked or loses its role, or on gateway restart (not
  restored: fail closed). Approvals in flight at the end go back to the person.
* Every auto-approved call writes an audit line (`window_approved`: run, step, tool, path or argv digest, key id) and
  an event on the run, so the app can list them.

### 2.2 Run trees

* Agent runs get `parent: {kind: "mission"|"run", id}` (empty for runs a person starts). The gateway sets it for
  Autopilot cycles and best-of-N attempts; a person's `POST /v1/agents/runs` may name `parent_run` only for a run of
  the same key (B4).
* `GET /v1/agents/runs?parent=<id>` lists children; `POST /v1/agents/runs/{id}/cancel?tree=1` cancels a run and its
  children (owner only).
* (B4 option B, not recommended now) a `spawn_agent` tool that lets a run start a child run: depth 1, at most 4
  children, each child inherits the parent's tools, limits and trust floor and counts toward the parent's caps.

### 2.3 Chat app (the private master repository, after the gateway)

* Tools view: **Approve checks for…** 15 / 30 / 60 min button per project, then a red banner with the time left,
  the count of approved calls and **End now**.
* Agents view: runs shown as a tree under their mission or parent; **Stop all** on a parent.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Unreviewed changes for too long | 60 minutes at most, one project, one key; ends on revoke, role loss or restart | OWASP LLM06, NIST AC-6, AC-12 |
| Writes to sensitive files during the window | Autopilot guard reused: CI files, VCS internals, keys, `.env`, credential-looking content go to a person | CWE-732, CWE-798 |
| Arbitrary commands | Only argv lists from the project's check list in the sandbox runner; no shell strings | CWE-78, ADR-035 |
| Data leaving | `net` and connector calls always ask | NIST AC-4 |
| Opening a window on someone else's project | Owner or editor role checked on open and on every approval | NIST AC-3, CWE-639 |
| Not knowing what was approved | Audit line and run event per approval; red banner in the app | NIST AU-2, AU-12 |
| Linking runs across keys | `parent_run` must belong to the same key; children inherit the parent's limits | CWE-639, CWE-770 |

Formal compliance needs an assessment.

## 4. How to use it (when built)

```sh
export GATEWAY_AGENT_RUNS=on GATEWAY_APPROVAL_WINDOW=on
curl -sS -X POST -H "Authorization: Bearer $P2P_API_KEY" -H 'content-type: application/json' \
  -d '{"minutes":30}' https://gateway.example/v1/projects/p1/approval-window
```

## 5. Dependencies

Go standard library only.

## 6. Limitations and known risks

* The window trusts the guard's list of sensitive paths; a project with secrets in unusual places should not use it.
* Check commands run in the sandbox but can still use CPU for their time limit.

## 7. Phases

| Phase | What | Repo |
|---|---|---|
| BW1 | Window store, routes, auto-approval with guard and check list, audit | P2P-AI |
| BW2 | Run `parent` links, child listing, tree cancel | P2P-AI |
| BW3 | Chat app banner, window buttons, run tree (PRV-23g part 2) | The private master repository |

## 8. Troubleshooting (planned messages)

* `the approval window is off on this gateway`: the operator has not set `GATEWAY_APPROVAL_WINDOW`.
* `only the project's owner or editors can open a window`.
* A write still asks during a window: the guard held it (sensitive path or credential-like content).

## 9. Choices (all answered 2026-12-07)

The maintainer answered in words, in card order. "A but include support for B" means A is the default and B is
offered as an option (the same reading as ADR-058 and ADR-059).

* **B1 what the window approves:** ANSWERED ("A but include support for B and C"): by default workspace writes plus
  check commands from the project's list; options per window: `writes_only`, and `any_command` (any sandbox command)
  only when the operator sets `GATEWAY_APPROVAL_WINDOW_ANY_COMMAND=on`; the app warns before opening such a window.
* **B2 longest window:** ANSWERED ("A but include support for B"): 15, 30 or 60 minutes by default; 2 and 4 hours
  only when the operator sets `GATEWAY_APPROVAL_WINDOW_LONG=on`.
* **B3 who may open one:** ANSWERED ("A but include support for B"): the owner and editors by default; a per-project
  setting `approval_window_owner_only` limits it to the owner.
* **B4 subagents:** ANSWERED ("A but include support for B"): parent links by default (runs the gateway starts and a
  same-key `parent_run`); a `spawn_agent` tool as an opt-in (`GATEWAY_SPAWN_AGENT=on` plus the tool named in the
  run): at most 4 children, one level deep, sharing the parent's step, call, token and time limits.

## 10. Test evidence

See [approval-window-run-trees.md](approval-window-run-trees.md) section 8.
