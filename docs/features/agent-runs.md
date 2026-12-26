# Agent runs (Go gateway)

Code: `P2P-AI-Gateways/Go/internal/gateway/agent_runs.go` (run records, event logs, limits, retention),
`agent_runs_exec.go` (the executor: model calls, tool policy, limits), `agent_runs_api.go` (the HTTP routes and the
event stream), `agent_runs_approvals.go` (approvals of write calls), `agent_runs_artifacts.go` (the files a run keeps);
the tool table and the shared tool runner in `node_workspace_tools.go`. Tests: `agent_runs_test.go`,
`agent_runs_approvals_test.go`, `agent_runs_artifacts_test.go`.
Spec: `docs/GO_FILE_AGENT_HERMES_API.md` section 9. Design context:
[files-workspaces-agents-mcp-design.md](files-workspaces-agents-mcp-design.md), decision D9, slices E1, E2 and E3.

## 1. Overview

A chat completion is one model call. An agent run is a model working on a project for several steps: the gateway
asks the model, runs the workspace tools the model asks for on the project's node copy, gives it the results, and
asks again, until the model answers without a tool call. The run lives on the gateway, not in the client: the client
starts it, can go away, and later reads the state, the answer and an event log that it can replay.

Runs can also use the gateway's own read-only toolkits (`GET /v1/toolkits`, kind `gateway`): with `GATEWAY_CONTEXT_POOL` on,
`context_search`, `context_outline` and `context_chunk` search a project's whole content ([context-pool.md](context-pool.md); a run caps
`max_results` at 8 and `max_entries` at 100). They run inside the gateway, need no approval and their results are marked untrusted.

Runs can use the tools of the `fs-workspace` toolkit. The read tools (`list_files`, `stat_file`, `read_file`,
`search_text`, and since toolkit 1.1.0 `find_files`, `file_info`, `extract_text`,
[text-extraction-and-search.md](text-extraction-and-search.md)) run at once (slice E1). The write tools (`write_file`, `make_directory`, `move_path`, `delete_path`)
need the editor role, and every write call waits until the run's owner approves it ([approvals](#approvals), slice
E2). Writes change the project's node copy; an editor brings them into the project with the delta
([node-workspace-sync.md](node-workspace-sync.md#bringing-changes-back)). The files a run writes are also kept as
artifacts of the run, which its key can list, download and export ([artifacts](#artifacts), slice E3). MCP
clients such as Hermes use the same tools through the remote MCP endpoint ([remote-mcp-endpoint.md](remote-mcp-endpoint.md), slice G).

Runs are off by default (`GATEWAY_AGENT_RUNS`). Tools in a run also need workspace tools on
(`GATEWAY_WORKSPACE_TOOLS`, which needs `GATEWAY_WORKSPACE_SYNC`) and a copy of the project on a node
([node-workspace-sync.md](node-workspace-sync.md)).

## 2. How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway (run executor)
    participant N as Node (model)
    participant T as Node holding the project copy (tools)
    C->>G: POST /v1/agents/runs {project_id, model, messages, tools}
    G-->>C: 202 {id, state: queued}
    loop each step (at most max_steps)
        G->>G: key still exists? project role? rate limit
        G->>N: run_inference {messages, tool definitions}
        N-->>G: answer, maybe with tool calls
        alt no tool calls
            G->>G: run completed, answer stored
        else tool calls
            G->>G: each call: enabled for this run? valid arguments?
            opt write tool
                G-->>C: event tool.approval_required
                C->>G: GET …/approvals, then POST …/approvals {approve, arguments_sha256}
                G->>G: editor role and access checked again
            end
            G->>T: signed workspace_tool
            T-->>G: result (untrusted)
            G->>G: result wrapped {"untrusted": true} and added to the conversation
        end
    end
    C->>G: GET /v1/agents/runs/{id}/events (SSE, Last-Event-ID)
    G-->>C: run.created, inference.*, tool.*, artifact.created, run.completed
    C->>G: GET /v1/agents/runs/{id}/artifacts, then GET /v1/artifacts/{id}/download
```

### A run's life

| State | Meaning |
|---|---|
| `queued` | Stored; the executor has not started yet. |
| `running` | The executor is working on it. |
| `completed` | The model answered without a tool call; `result` holds the answer. |
| `failed` | It stopped early; `error.code` says why (table below). |
| `cancelled` | The client cancelled it. |

At most 2 runs per key and 32 per gateway are `queued` or `running` at once.

Each step:

1. The run's key is looked up again (a deleted key stops the run), the key's project role is checked again (a removed
   member stops the run), and the key's rate limit and monthly quota apply, as for the client's own requests. A rate
   limit or a busy gateway makes the run wait and retry (up to 30 times, at most 1 s each).
2. The model is called like `/v1/chat/completions` without streaming: the key's model allow-list, the gateway's
   output cap (`GATEWAY_MAX_OUTPUT_TOKENS`), the key's concurrency slots, routing and failover, a job id
   (`GET /v1/jobs/{id}`), and the tokens charged to the key. Lower tiers are not used. Only nodes at or above the
   run's trust level serve it (see "Trust levels" below).
3. No tool calls: the run is `completed` with the answer (at most 64 KiB; a longer answer is cut on a character
   boundary and `result_truncated` is true).
4. Tool calls: at most 8 per step and 64 per run, otherwise the run fails with `tool_call_limit`. Each call is
   checked (section 3). A write call then waits for an approval ([approvals](#approvals)). An allowed call runs on
   the project's node copy like `POST …/workspace/tools/{tool}` (only when the copy's node is at or above the run's
   trust level), with the same one-call-per-project rule (a busy project makes the run wait and retry). Read sizes are lowered for runs:
   `read_file` length at most 32 KiB, `list_files` at most 200 entries, `search_text` at most 50 results, `extract_text`
   at most 12 000 characters, `find_files` at most 200 results. A result
   larger than 48 KiB is replaced by a `result_too_large` error, so the model can ask for less.
5. The conversation must stay within 2 MiB and `GATEWAY_CONTEXT_BUDGET_TOKENS`; otherwise the run fails with
   `context_limit`.

The model sees, in order: a system message from the gateway saying that tool results are untrusted data (only in
runs with tools), the client's messages, then its own tool calls and one `tool` message per call. A tool message's
content is JSON: `{"tool": "read_file", "is_error": false, "untrusted": true, "result": {…}}`, or
`{"tool": …, "is_error": true, "untrusted": true, "error": {"code": …, "message": …}}` for a call that was refused or
failed.

### Approvals

Every write call the model proposes waits for a decision of the key that started the run:

1. The gateway checks the call as for any tool (enabled for this run, valid arguments, canonical paths) and checks
   that the key still has the editor role. A call that fails a check is refused at once and never waits.
   Two rules of `apply_patch` ([edit-toolkit.md](edit-toolkit.md)) belong here: a call with `dry_run: true` writes
   nothing and waits for no approval, and a patch that does not fit the files is answered at once (the gateway runs
   the tool's own dry run before it asks), so the owner is never asked to approve a change that cannot be applied.
2. It records the approval: event `tool.approval_required` (with `approval_id` and `expires_at`), and
   `pending_approval` on the run (`GET /v1/agents/runs/{id}`).
3. The run's key reads the call with `GET /v1/agents/runs/{id}/approvals`: tool, `arguments` (as the node will get
   them, file text included) and `arguments_sha256`.
4. It decides with `POST /v1/agents/runs/{id}/approvals`:
   `{"approval_id": "apr_…", "decision": "approve", "arguments_sha256": "<from the GET>"}`, or
   `{"approval_id": "apr_…", "decision": "reject"}`.
5. Approved: the key, its project access, its editor role and its rate limit are checked again, then the call runs
   (`tool.started` with `approval: "approved"`). Rejected: the model gets the error `approval_rejected` and the run
   goes on. No decision before `approval_timeout_s` (default half of the run's time, at most 600 s): the model gets `approval_timeout`.

Only one call waits at a time (a run's calls are made one after another). The wait counts against the run's
deadline; cancel, the deadline or a gateway stop end the wait and the run. Only the run's own key sees and decides
its approvals: admins can read and cancel the run but get 403 here, and other keys (project members included) get 404.

Connector tools (`connectors` in the request, ADR-058 CN2) use the same approvals with `access: "connector"` and the
fields `connector`, `connector_name`, `remote_tool` and `connector_access` (`read` or `write`). Every connector write
waits; reads wait once per connector and run (`reads_once`) or every time (`every_call`). They need no editor role
(they act on the person's account at the service, not on the project), and Auto-approve never decides them. See
[chat-connectors.md](chat-connectors.md).

**Internet tools** (`web_fetch`, [web-fetch.md](web-fetch.md)) use the same approvals with their own rule
(`approval: "new_host"` in `GET /v1/toolkits`): the first request of a run to a host that is not in
`GATEWAY_NET_ALLOWED_HOSTS` waits, with `access: "net"` and the full address in the approval; once approved the host
is listed in the run's `net_hosts` and is not asked for again in that run (at most 32 hosts, then `net_host_limit`).
They need no editor role, because they change nothing in the project, and `GATEWAY_NET_TOOLS` must cover the key at
the start, at every call and after the approval (`net_not_allowed`). After a page reached the run, its view says
`web_content: true`, and Autopilot's Auto-approve approves nothing more for it. `web_browse`
([web-browse.md](web-browse.md)) has the rule `new_host_or_input`: besides the new-host rule, **every call with a
`type` or `select` step waits for the owner**, even on a listed host, with the exact steps in the approval, because
typed text goes to the site. Auto-approve never approves an internet tool call.

### Artifacts

A run that may use `write_file` keeps the files it writes as artifacts of the run, unless it was started with
`"keep_artifacts": false`:

1. When an approved `write_file` call succeeds on the node, the gateway compares the node's answer with the call it
   sent: the same path, the same length and the same SHA-256 as the text (or decoded base64) of the call. Only then
   does it keep the file.
2. It stores those bytes in the artifact registry ([artifacts-and-exports.md](artifacts-and-exports.md)) as an
   artifact owned by the run's key, with the run id as `job_id`, the node's `peer_id`, the run's `model_id` and the
   file's base name as `filename`. The upload checks apply: the type allow-list and the whole-file check of Office
   and OpenDocument files ([upload-sessions.md](upload-sessions.md)), the size cap, the key's storage quota
   (`GATEWAY_UPLOAD_OWNER_QUOTA_BYTES`), the malware scan when clamd is set, and the artifact retention
   (`GATEWAY_ARTIFACT_RETENTION_SEC`).
3. A later `write_file` of the same path in the same run replaces the artifact: a run keeps one artifact per path,
   the last content it wrote there, and at most 64 paths. Moves and deletions do not change artifacts.
4. The call's `tool.completed` event gets `artifact_id`, and an `artifact.created` event follows. When the file is
   not kept, `tool.completed` gets `artifact_skipped` with the reason instead; the call and the run go on as usual.

| `artifact_skipped` | Why |
|---|---|
| `content_mismatch` | The node's answer does not name the same path, length and SHA-256 as the call (a node bug or a hostile node). |
| `type_not_allowed` | The file's extension is not in the upload allow-list, or an Office or OpenDocument file failed the whole-file check. |
| `quota_exceeded` | The run's key would go over its storage quota. |
| `too_large` | The file is larger than `GATEWAY_UPLOAD_MAX_FILE_BYTES`. |
| `invalid_name` | The base name is not a valid file name. |
| `artifact_limit` | The run already keeps 64 paths. |
| `store_failed` | The gateway could not store the file (see its log). |

`GET /v1/agents/runs/{id}/artifacts` lists the files the run kept that still exist, in the order they were kept,
each with its workspace `path`, `step` and `call`. `GET /v1/jobs/{run id}/files` and `GET /v1/artifacts?job_id={run
id}` list the same files. Download them with `GET /v1/artifacts/{id}/download` and pack them with `POST /v1/exports`.
They belong to the run's key: only that key lists and downloads them, as for every file. Admins see the count
(`artifacts` on the run) but not the files.

Artifacts are separate from the project: they are what the run wrote, kept even when the node copy is copied again or
the project changes. To bring the changes into the project, run the delta as before.

### Trust levels

A run keeps the trust level ([gateway-trust-levels.md](gateway-trust-levels.md)) of the request that started it: the
key's `min_trust`, raised by an `X-P2P-Trust` header on `POST /v1/agents/runs` (a lower header value is ignored; an
unknown or repeated one is a 400). The level is shown as `trust` on the run. Every model call and every tool call of
the run uses the stricter of that level and the key's level at that moment:

- A model call with no node at the level fails the run with `no_eligible_node`; it never falls back to a lower node.
- A tool call whose copy is on a node below the level (for example, an admin lowered the node during the run) is
  refused with `no_eligible_node` before the node sees it, also when it is a write call that was approved while the
  node was lowered. The model is told, as for any failed call.

### Failure codes

| `error.code` | Why |
|---|---|
| `max_steps` | The model was still calling tools after `max_steps` model calls. |
| `tool_call_limit` | More than 8 tool calls in one step, or more than 64 in the run. |
| `context_limit` | The conversation grew past 2 MiB or `GATEWAY_CONTEXT_BUDGET_TOKENS`. |
| `deadline_exceeded` | `timeout_s` passed. |
| `key_revoked` | The run's key was deleted. |
| `access_revoked` | The run's key is no longer a member of the project. |
| `quota_exceeded`, `rate_limit_exceeded` | The key's monthly quota is used up, or its rate limit stayed exceeded through every retry. |
| `model_not_found`, `no_capacity` | The model is not allowed for the key, or no node serves it now. |
| `no_eligible_node` | Nodes serve the model, but none at the run's trust level (see "Trust levels"). |
| `client_closed`, `upstream_error`, `unavailable`, … | The model call failed (the same codes as `/v1/chat/completions`). |
| `gateway_stopping` | The gateway was stopped cleanly (for example `docker compose restart gateway`) while the run was active. |
| `gateway_restarted` | The gateway stopped without a clean shutdown (a crash, or `SIGKILL`) while the run was active; the next start finds the run and fails it. The prompt is not stored, so a run cannot go on. |
| `internal` | A bug; the gateway log has a line `agent runs: run_… stopped by an internal error`. |

### Events

Each run has an append-only event log. Every event has the envelope of spec section 9:

```json
{"event_id": "run_…-5", "run_id": "run_…", "sequence": 5, "timestamp": 1794178559123, "type": "tool.started",
 "job_id": "", "model_id": "llama3.2:1b", "payload": {"step": 1, "call": 1, "tool": "read_file"}}
```

`sequence` counts from 1, `timestamp` is unix milliseconds. `job_id` is set on `inference.completed`.

| Type | Payload |
|---|---|
| `run.created` | `project_id`, `tools`, `max_steps`, `timeout_s`, `messages` (the number of messages, not their text) |
| `context.injected` | `hits` (number of pool hits added before step 1; `context: {"pool":"auto"}` only) |
| `inference.started` | `step` |
| `inference.completed` | `step`, `prompt_tokens`, `completion_tokens`, `tool_calls` (count), `node_changed` (bool: the step ran on another node than the step before, so the node had to read the whole conversation again), `prefill_s` (node-reported prompt evaluation seconds, when the node sends it). The node is never named. See "Node affinity" |
| `tools.shortlisted` | `step`, `offered`, `of` (how many of the run's tools the model is offered from this step on; only for small models, see "Tool shortlist for small models") |
| `run.small_model` | `examples` (true), `temperature` (what the run uses); once, at the start of a run with tools whose model is below 8 billion parameters |
| `run.environment` | `environment` (where the run's commands and tests execute, as the node reports it), `others` (how many other environments exist), `single` (true when there is no other); once, at the start of a run that can run code, see "Where the code runs" |
| `run.os_baseline` | `requested` (`macos`), `tested_on` (`linux`); once, at the start of a run that names `"os": "macos"`, see "macOS runs are a Linux baseline" |
| `tool.proposed` | `step`, `call`, `tool` (`invalid` when the name is not a tool name), `access` (`read` or `write`, for known tools) |
| `tool.cleaned` | `step`, `call`, `tool`, `fields` (names of the arguments the gateway repaired, for example `"5"` to `5` or `src/` to `src`; never values); for a `write_file` text whose backslash-n sequences were written as line breaks also `fix` (`literal_newlines`) and `line_breaks` (how many), see [edit-toolkit.md](edit-toolkit.md), "The write guard" |
| `tool.repair` | `step`, `tool`: this step's model call is constrained to that tool's schema, after a call whose arguments did not fit (at most 2 per run) |
| `tool.auto_test` | `step`: Autopilot runs with `GATEWAY_AUTOPILOT_AUTO_TEST` only. After this step changed a file, the executor ran `run_tests` with the mission's tests check (the usual `tool.*` events and approval follow) and added the result to the step's last write result |
| `route.climbed` | `step`, `call`, `tool`, `direction` (`up` or `down`), `tier`: runs started with `X-P2P-Route: until-solved`, `until-solved-index` or `ladder-bounce` under `GATEWAY_ENGINE_ROUTING=auto` only. A test result moved the run's ladder rung; later model calls prefer that tier ([engine routing](engine-routing-and-auto-clusters.md), NR-5) |
| `tool.approval_required` | `step`, `call`, `tool`, `approval_id`, `expires_at` (unix seconds) |
| `tool.started` | `step`, `call`, `tool`, `approval` (`approved`, write calls only) |
| `tool.completed` | `step`, `call`, `tool`, `is_error`, `bytes`, `too_large`; for `write_file` in runs that keep artifacts, `artifact_id` or `artifact_skipped`; with `GATEWAY_TOOL_OUTPUT_REDUCERS`, `reduced_bytes` (tool-output bytes kept out of the conversation) and `reduce_fallback: true` when the fail-safe sent the original ([tool-output-reducers.md](tool-output-reducers.md)) |
| `tool.failed` | `step`, `call`, `tool`, `code` (`policy_denied`, `invalid_arguments` (then also `field`, the argument at fault), `text_breaks_syntax` (the write guard refused a `write_file` text that cannot parse; nothing was written and no approval was asked), `forbidden_role`, `approval_rejected`, `approval_timeout`, `net_not_allowed`, `net_host_limit`, or the tool route's code such as `tool_in_progress`, `copy_stale`, `timeout`) |
| `artifact.created` | `step`, `call`, `artifact_id`, `bytes`, `sha256`, `replaced` (true when it replaced the artifact of an earlier write of the same path); never the path |
| `run.completed`, `run.failed`, `run.cancelled` | `steps`, `tool_calls`, `code` (failed only) |

Events never hold the prompt, the model's text, tool arguments, tool results or file paths. The arguments of a pending write
call are shown only to the run's key, by `GET …/approvals`, and are kept in memory only.

### Storage

`GATEWAY_WORKSPACE_DIR/agent-runs/` (folder 0700, files 0600):

- `run_<32 hex>.json`: the record (state, counters, usage, the final answer, a pending approval's id, tool, step and
  times, never its arguments, and the kept artifacts' ids, workspace paths, sizes and digests, never their content),
  replaced atomically;
- `run_<32 hex>.events`: the event log, one JSON object per line.

The prompt and tool results are kept in memory only. At start the gateway reads every record back; a run that was
`queued` or `running` is marked `failed` with `gateway_restarted`, an event log that ends in a partial line (a crash
mid-write) is cut back to the last whole line, event logs without a record and temporary files are removed, and a
record that cannot be read stops the start (fail closed). Finished runs are removed 7 days after they ended (checked
at start and every hour), and a key keeps at most 200 runs (starting a new one removes the oldest finished one).

### Tool budget and read cache (T5)

`max_tool_calls` (1 to 64, optional) limits the calls that reach a tool. Past it each call returns the tool error `tool_budget_exhausted` and the model can finish. Identical read-only calls (same tool and arguments) in one run are answered from memory (`cached: true` on the events) and do not count; any write, exec or sandbox call empties the cache, and errors are not cached.

## 3. How it is secure

Threat model (STRIDE): the client's messages and the model's output are untrusted; the model may be steered by
prompt injection from workspace files; the node holding the copy and the node running the model may be wrong or
hostile; other keys may try to read or steer runs; a client may try to exhaust the gateway.

| Threat | Control | Standard |
|---|---|---|
| A model that tries tools it was not given or invents tools | Tool calls are proposals: each name is looked up in the run's own tool set (fixed at creation, from the gateway's table); only tools of the host kind (the node toolkit) and the gateway kind (read-only tools that run inside the gateway, no node involved; ADR-019) can be in a run, checked at creation and again before each call; anything else is refused with `policy_denied`, recorded, and told to the model as an error | spec section 9, NIST AC-3, AC-6, CWE-863, OWASP LLM06 |
| A model (perhaps steered by a file) that changes or deletes files | Write tools need the editor role at creation; every write call waits for an explicit approve of the run's own key for that exact call; the role and access are checked again before asking and after the approval; reject and expiry are told to the model as errors | spec section 9 ("writes and deletes require approval"), NIST AC-3, AC-6, CWE-862, OWASP LLM06 |
| Approving something other than what was shown | The approve must carry the SHA-256 of the arguments the GET showed; a mismatch gets 409 `arguments_mismatch`; an approval is decided once, under a lock, and expires | CWE-345, CWE-367, CWE-362 |
| A kept artifact that is not what the workspace holds | A file is kept only when the node's answer names the same path, length and SHA-256 as the bytes the gateway sent; otherwise `content_mismatch` and nothing is kept | NIST SI-7, CWE-345 |
| Hostile content kept as an artifact | Kept files pass the upload type allow-list (with the whole-file check of Office and OpenDocument files), size cap and malware scan, and are downloaded with the hardened download headers | CWE-434, NIST SI-3 |
| A run filling the gateway's disk through artifacts | One artifact per path (a rewrite replaces it and deletes the old one), at most 64 paths per run, the key's storage quota and the artifact retention | CWE-400, CWE-770 |
| Another key reading a run's files | Artifacts belong to the run's key: only it lists them through the run (admins get 403, other keys 404) and downloads them | CWE-639, OWASP API1 |
| Someone else deciding a run's writes | Only the run's own key reads or decides approvals; admins get 403, other keys (project members included) 404; deciding counts against the key's rate limit and is logged (`agent runs: key … approved call 1 (write_file) of run_…`) | CWE-639, NIST AC-6, AU-2 |
| Hostile tool arguments | Arguments must be an object (or a JSON string of one, at most 2 MiB); every path argument goes through the tool route's checks (canonical workspace path, reserved prefix) before anything reaches a node; read sizes lowered; the node and the toolkit check again | CWE-20, CWE-22, CWE-400 |
| Prompt injection through file content | A gateway system message names the trust boundary; results are wrapped as JSON with `untrusted: true`; the tool policy above, not the model, limits what can happen | OWASP LLM01 |
| Another key reading, replaying or cancelling a run | Every route checks the run's owner key (admins may read and cancel); other keys, project members included, get the same 404 as an unknown id; ids are 128 random bits | CWE-639, OWASP API1 |
| A key deleted or a member removed during a run | Key and project role re-checked at every step and before every tool call | NIST AC-3 (on every access), CWE-613 |
| Spoofed conversation turns | The client may send only `system`, `user` and `assistant` messages with string content; tool messages and tool calls are made by the gateway | CWE-20 |
| A run's prompt, file reads or write arguments reaching a node below the caller's level | The run keeps the start request's level (`min_trust`, raised by `X-P2P-Trust`); every model call and tool call uses at least it and the key's current level; no node at the level fails closed with `no_eligible_node`; an unknown stored level counts as `private` | NIST AC-4, SC-24, CWE-636, CWE-1188 |
| Exhaustion | Caps on active runs (2 per key, 32 per gateway), steps (1-32), deadline (10 s to 1 h), tool calls (8 per step, 64 per run), conversation (2 MiB and the token budget), input (256 messages, 256 KiB), tool results (48 KiB), answer (64 KiB), events (1024 per run, 4 KiB each), streams (4 per key, 64 per gateway, 30 min each), stored runs (200 per key, 7 days); the key's rate limit, quota and concurrency slots apply to every model and tool call; starting and cancelling count as writes | CWE-400, CWE-770, NIST SC-5, OWASP API4 |
| Privacy of prompts and files | The prompt, tool arguments and tool results are never written to disk or logs; events and logs carry metadata only (step, tool name, codes, sizes, key and run ids, decisions) | NIST AU-3, CWE-532, spec section 12 |
| Tampering with or losing run data | Owner-only files in an owner-only folder; records replaced with fsync and rename; a new run's log is created exclusively; damaged logs repaired, unreadable records stop the start | CWE-377, CWE-636, NIST SI-7 |
| A bug in one run | A panic fails only that run (`internal`); fixed error codes, never internal error text | CWE-755, CWE-209 |
| Cancellation that does not stop work | Cancel, the deadline and gateway shutdown cancel the run's context; a waiting model call sends `cancel_job` to its node; a waiting tool call is abandoned (the node ends it by its own deadline) | CWE-404 |

| An operator cannot see every run, or sees too much | `GET /v1/admin/agents/runs` (2026-11-17, admin key only; 401 without a key, 403 for a user key) lists every key's runs newest first with the run's public fields and `key_id`, but never `result` or tool arguments; `limit` 1 to 1000 or 400; 404 when agent runs are off. Used by the desktop app's Agent runs page | NIST AC-6, AU-6, CWE-200 |

These are engineering controls. Following them does not by itself make a deployment compliant with any standard;
that needs an assessment.

## 4. How to use it

### Gateway configuration (Go gateway)

| Variable | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_AGENT_RUNS` | boolean | `false` | `1`, `true`, `yes`, `on` (any case) turn it on | no | Turns on `/v1/agents/runs`. Runs use the key's own limits and project access. Tools in a run also need `GATEWAY_WORKSPACE_TOOLS`; write tools need the editor role, and each write call waits for the approval of the run's key. Keep it off unless you want model-driven multi-step work on this gateway. |

The limits in section 2 are fixed in this version. Runs are stored under `GATEWAY_WORKSPACE_DIR`, which must be on
persistent, owner-only storage.

```sh
GATEWAY_NODE_LISTEN=0.0.0.0:8090 GATEWAY_WORKSPACE_SYNC=true GATEWAY_WORKSPACE_TOOLS=true GATEWAY_AGENT_RUNS=true ./gateway
```

### Routes

| Method | Path | Body or query | Answer |
|---|---|---|---|
| `POST` | `/v1/agents/runs` | see below | 202 `agent.run` |
| `GET` | `/v1/agents/runs` | `limit` (1-200, default 50) | the key's own runs, newest first, without `result` |
| `GET` | `/v1/agents/bundles` | | `{"object": "list", "data": [...]}`: each tool bundle (`agent.bundle`: `name`, `version`, `title`, `tools`, `available` for this key on this gateway, `skipped` with reasons; [tool-bundles.md](tool-bundles.md)) |
| `GET` | `/v1/agents/runs/{id}` | | `agent.run` with `result` when completed |
| `GET` | `/v1/agents/runs/{id}/events` | `Last-Event-ID` header or `after` (0-1024) | `text/event-stream`: `id: <sequence>`, `event: <type>`, `data: <event JSON>`; `: keep-alive` every 15 s; ends when the run has finished and every event was sent, or after 30 min (reconnect with `Last-Event-ID`) |
| `POST` | `/v1/agents/runs/{id}/cancel` | | 202 `agent.run` (usually already `cancelled`); 409 `run_finished` |
| `GET` | `/v1/agents/runs/{id}/tools` | | `agent.run.tools`: `policy` (each tool, `access`, `approval`: `auto` for read tools, `required` for write tools) and `calls` (each proposed call with its last state, code, `approval_id`, `approval`, and `artifact_id` or `artifact_skipped`) |
| `GET` | `/v1/agents/runs/{id}/artifacts` | | the run's key only: `{"object": "list", "run_id": …, "data": [...]}`, each an `artifact` ([artifacts-and-exports.md](artifacts-and-exports.md)) with `run_id`, `path`, `step` and `call`; 403 for admins |
| `GET` | `/v1/agents/runs/{id}/approvals` | | the run's key only: `{"object": "list", "data": [...]}` with the pending `agent.run.approval` (`id`, `tool`, `step`, `call`, `access`, `arguments`, `arguments_sha256`, `created_at`, `expires_at`, `state: "pending"`), or an empty list |
| `POST` | `/v1/agents/runs/{id}/approvals` | `{approval_id, decision: "approve" \| "reject", arguments_sha256}` (the digest is required to approve) | the run's key only: 200 with the decision (`state` `approved` or `rejected`, no arguments); 409 `arguments_mismatch` or `approval_not_pending` (decided, expired or the run finished); 403 for admins |

Start body:

| Field | Type | Required | Allowed | Default |
|---|---|---|---|---|
| `project_id` | string | yes | a project the key is a member of (any role) | |
| `model` | string | yes | a model name the key may use | |
| `messages` | list | yes | 1-256 objects with only `role` (`system`, `user`, `assistant`) and `content` (string); at least one `user`; at most 256 KiB; within `GATEWAY_CONTEXT_BUDGET_TOKENS` | |
| `tools` | list of strings | no | up to 16 distinct tools of the toolkit: the read tools `list_files`, `stat_file`, `read_file`, `search_text`, `find_files`, `file_info`, `extract_text` (any member), and the write tools `write_file`, `make_directory`, `move_path`, `delete_path` (editor or owner; each call needs an approval) | none |
| `bundle` | string | no | a bundle name from `GET /v1/agents/bundles` (`dev-core`, `dev-services`, `dev-multi-os`, `review`, `desktop-commander`): its tools this key may use in this project are added before `tools`, at most 16 together; the run view shows `bundle` with the skipped tools ([tool-bundles.md](tool-bundles.md)) | none |
| `os` | string | no | `linux`, `windows` or `macos` (added 2026-11-12; `macos` later the same day): the operating system the run's work needs. The run starts only when the project's copy is on that system: `windows` needs a copy made with `POST /v1/projects/{id}/workspace/sync` `{"os": "windows"}` on a probe-confirmed Windows runner, `linux` a copy anywhere else; otherwise 409 `copy_os_mismatch` with the request that moves the copy. There is no macOS environment, so `macos` runs on the same copy as `linux` as a **labelled baseline** (see "Where the code runs"). The run view shows `os`, and for `macos` also `os_baseline` ([volunteer-windows-vm.md](volunteer-windows-vm.md)) | none |
| `approval_timeout_s` | whole number | no | 10-3600; only with a tool that can wait for an approval (a write tool, `run_command`, `web_fetch`) | half of `timeout_s`, at most 600 (300 for a run with the default time), so that an unanswered question ends as `approval_timeout` and not with the run |
| `keep_artifacts` | boolean | no | `true` only with `write_file` in `tools` | `true` when `tools` has `write_file` |
| `context` | object | no | exactly `{"pool": "auto"}`; needs the context pool on | none |
| `max_steps` | whole number | no | 1-32 | 8 |
| `timeout_s` | whole number | no | 10-3600 | 600 |
| `temperature` | number | no | 0-2 | the model's |
| `max_tokens` | whole number | no | 1-`GATEWAY_MAX_OUTPUT_TOKENS` | `GATEWAY_MAX_OUTPUT_TOKENS` |

Any other field is refused with 400.

### Example

```sh
GW=https://gateway.example.org; KEY=…; P=<project id>
curl -sS -H "Authorization: Bearer $KEY" -X POST "$GW/v1/projects/$P/workspace/sync"     # copy the project to a node
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d '{
  "project_id": "'"$P"'", "model": "llama3.2:1b", "tools": ["list_files", "read_file", "search_text"],
  "messages": [{"role": "user", "content": "What does this project do? Read the README first."}]}' \
  "$GW/v1/agents/runs"
# {"object":"agent.run","id":"run_5f0c…","state":"queued","max_steps":8,"timeout_s":600,…}
curl -sS -N -H "Authorization: Bearer $KEY" "$GW/v1/agents/runs/run_5f0c…/events"       # follow it
curl -sS -H "Authorization: Bearer $KEY" "$GW/v1/agents/runs/run_5f0c…"                 # the answer
curl -sS -H "Authorization: Bearer $KEY" -X POST "$GW/v1/agents/runs/run_5f0c…/cancel"  # stop it
```

```json
{"object": "agent.run", "id": "run_5f0c…", "project_id": "…", "model": "llama3.2:1b",
 "tools": ["list_files", "read_file", "search_text"], "state": "completed", "max_steps": 8, "timeout_s": 600, "trust": "trusted",
 "steps": 3, "tool_calls": 2, "events": 12, "created_at": 1794178559, "started_at": 1794178559,
 "finished_at": 1794178571, "usage": {"prompt_tokens": 2311, "completion_tokens": 187, "total_tokens": 2498},
 "result": "The project is …", "result_truncated": false}
```

A run's answer is model output: treat it as untrusted data.

A run with a write tool (the key must be an editor or the owner of the project):

```sh
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d '{
  "project_id": "'"$P"'", "model": "llama3.2:1b", "tools": ["read_file", "write_file"], "approval_timeout_s": 900,
  "messages": [{"role": "user", "content": "Add a short CHANGES.md that sums up README.md."}]}' "$GW/v1/agents/runs"
curl -sS -H "Authorization: Bearer $KEY" "$GW/v1/agents/runs/run_7a1d…/approvals"   # what the model wants to write
# {"object":"list","data":[{"object":"agent.run.approval","id":"apr_3e9b…","tool":"write_file","step":2,"call":1,
#   "arguments":{"path":"CHANGES.md","text":"# Changes\n…"},"arguments_sha256":"9f2c…","expires_at":1794179459,…}]}
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"approval_id":"apr_3e9b…","decision":"approve","arguments_sha256":"9f2c…"}' "$GW/v1/agents/runs/run_7a1d…/approvals"
curl -sS -H "Authorization: Bearer $KEY" -X POST "$GW/v1/projects/$P/workspace/sync/delta"   # keep the change
curl -sS -H "Authorization: Bearer $KEY" "$GW/v1/agents/runs/run_7a1d…/artifacts"   # the files the run wrote
# {"object":"list","run_id":"run_7a1d…","data":[{"object":"artifact","id":"4c1e…","filename":"CHANGES.md",
#   "path":"CHANGES.md","step":2,"call":1,"job_id":"run_7a1d…","bytes":812,"sha256":"…",
#   "download_url":"/v1/artifacts/4c1e…/download",…}]}
curl -sS -H "Authorization: Bearer $KEY" -o CHANGES.md "$GW/v1/artifacts/4c1e…/download"
```

### Running the tests

```sh
cd P2P-AI-Gateways/Go && go test ./internal/gateway/ -run 'AgentRun|WrittenContent' -race -count=1   # TestAgentRunTrust* for trust levels, TestAgentRunArtifact* for artifacts
```

### Sandbox tools in runs (T4 policy)

A run may name the sandbox tools `run_command`, `run_tests` and `git_status`, `git_diff`, `git_log` ([sandbox-workspace-tools.md](sandbox-workspace-tools.md)).
The policy is the one of the project tool route plus an approval: the operator must allow the key with `GATEWAY_EXEC` (403 `exec_not_allowed`
otherwise) and the key needs the editor role on the project, checked at the start, at every call and again after an approval. `run_command` and
`run_tests` run caller-chosen code, so every call waits for the run owner's approval exactly like a write call (the approval shows the arguments,
their SHA-256 and `access: "exec"`); the fixed read-only git tools run at once. Rejected or expired calls never reach the sandbox. MCP sessions
have no approval path, so sandbox tools stay out of MCP. `run_tests` also returns `structured.tests` (`framework`, `parsed`, `passed`, `failed`,
`skipped`, `total`, `failures[{name, message}]`) read from the framework's output (pytest, unittest, go, cargo, npm with jest or node:test styles);
`parsed: false` carries no numbers.

### Inline tool use in chat completions (T3)

`POST /v1/chat/completions` and `/api/chat` accept `"p2p": {"project_id", "tools", "max_steps", "context"}`. The gateway runs a bounded
agent run with the same checks as `POST /v1/agents/runs` and answers with the final text as a normal, non-streamed completion; the
answer's `p2p` object has `run_id`, `steps` and `tool_calls` (read the run's events with the run id). Limits: read tools only (a write tool
is a 400, because a chat request has no approval path), `max_steps` 1-8 (default 8), 120 s deadline, `stream: true` and request-side
`tools` definitions are refused, `/api/generate` is not supported. If the client disconnects, the run is cancelled. A failed run answers
502 `tool_run_failed` with the run's fixed reason code.

```
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' "$GW/v1/chat/completions" -d '{
  "model":"llama3.2:1b","messages":[{"role":"user","content":"Where is the bearer token checked?"}],
  "p2p":{"project_id":"'"$PID"'","tools":["context_search","read_file"],"context":{"pool":"auto"}}}'
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library | the module's Go toolchain | everything | no new module dependency; run `govulncheck ./...` |

## 6. Limitations and known risks

- On a gateway run natively on Windows (not in a container), the run folder and files get no POSIX modes (0700 and
  0600 elsewhere): protect the gateway's data folder with an owner-only ACL, as for the gateway's key files. Do it before anything secret is in the folder.

  Command Prompt:

  ```bat
  icacls <dir> /reset /t
  icacls <dir> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"
  icacls <dir>
  ```

  PowerShell (it does not fill in `%USERNAME%`, and the braces are needed):

  ```powershell
  icacls <dir> /reset /t
  icacls <dir> /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F"
  icacls <dir>
  ```

  The last command may list only your account.
- By default every write call needs an approval, and only the run's own key can decide (no hand-over to another
  project member). Three opt-in features approve without a question: approval windows
  ([approval-window-run-trees.md](approval-window-run-trees.md)), Autopilot
  ([autopilot-and-auto-improve.md](autopilot-and-auto-improve.md)) and scheduled automatic runs
  ([gateway-scheduler.md](gateway-scheduler.md)).
- Approved writes change the node copy only. The project gets them when an editor runs the delta
  (`POST /v1/projects/{id}/workspace/sync/delta`); copying the project to the node again throws them away.
- An approval shows the arguments as they are, file text included (up to the tool argument cap); a client should
  show them in full before approving.
- Only `write_file` produces artifacts. A file the run changes another way (`move_path`, or a later tool kind) is not
  kept; the artifact of a moved or deleted path still holds what the run wrote there.
- Kept files count toward the run key's storage quota, separately from the project's files. A run that writes many
  large files can use up the quota; start it with `"keep_artifacts": false` when the delta is all you need.
- Files with an extension outside the upload allow-list (for example `.sh` or `.bin`) are not kept
  (`type_not_allowed`); the write itself still happens on the node copy.
- Artifacts outlive their run record: when a finished run is removed (after 7 days, or as a key's oldest run), its
  artifacts stay until their own retention and remain listed by `GET /v1/jobs/{run id}/files`.
- Runs are local to one gateway replica: with `GATEWAY_REDIS_URL` and several replicas, a run is visible only on the
  replica that started it. Put a sticky route in front of `/v1/agents/runs` or run agent runs on one replica.
- A run cannot survive a gateway restart (the prompt is not stored by design); it fails with `gateway_restarted`.
- The model's answers are not streamed; the event log shows progress per step and per tool call.
- A cancelled tool call keeps running on the node until its own deadline (at most 30 s).
- When the gateway stops or crashes during a model call, the node is not told: it finishes that generation (within
  the output cap) and the answer is dropped. A cancel or deadline while the gateway runs does stop the node's model
  call (`cancel_job`).
- The key's model allow-list is checked at every step against the key as stored now; keys cannot be changed in
  place in this version, so this is defense in depth.
- The system note is a mitigation for prompt injection, not a guarantee; the tool policy is what bounds a steered
  model. A steered model can still give a wrong answer.
- The limits are constants. If your models need more steps or a larger context, a later version can make them
  configurable.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| 503 `service_unavailable` "agent runs are not enabled" | Set `GATEWAY_AGENT_RUNS=true`. |
| 503 `service_unavailable` "workspace tools are not enabled" when naming tools | Set `GATEWAY_WORKSPACE_TOOLS=true` and `GATEWAY_WORKSPACE_SYNC=true`, or start the run without tools. |
| 400 `tool_not_allowed` | The tool's kind cannot be used in runs. Runs may use workspace (`fs-workspace`), gateway-kind and sandbox-kind tools (see "Sandbox tools in runs"). |
| 403 `exec_not_allowed` | A sandbox tool was named and `GATEWAY_EXEC` does not let this key run code. |
| 403 `forbidden` when starting with a write tool | The key is a viewer of the project; write tools need the editor role. |
| The run stays `running` with `pending_approval` | A write call waits for a decision: `GET …/approvals`, then `POST …/approvals`. |
| 403 `forbidden` on `…/approvals` | Only the key that started the run can see and decide its approvals (admins cannot). |
| 409 `arguments_mismatch` | The digest is not the one of the pending call: read `GET …/approvals` again and send its `arguments_sha256`. |
| 409 `copy_os_mismatch` when starting | The run names an `os` and the project's copy is on the other system: copy it with `POST /v1/projects/{id}/workspace/sync` and `{"os": "windows"}` (for `windows`) or no body (for `linux` and `macos`), wait for `ready`, then start the run again |
| 400 `os must be "linux", "windows" or "macos"` | The value is spelled another way (`macOS`, `darwin`, `Windows`): use one of the three lower-case values |
| 409 `approval_not_pending` | The approval was decided already, expired (`approval_timeout_s`), or the run finished. |
| `tool.completed` has `artifact_skipped` | The written file was not kept; the table in [Artifacts](#artifacts) says why. `content_mismatch` points at the node (check its log and toolkit version). |
| 403 `forbidden` on `…/artifacts` | Only the key that started the run lists its files (admins cannot). |
| 400 "keep_artifacts needs write_file in tools" | Only runs that may use `write_file` keep files; drop the field or add the tool. |
| Tool calls fail with `forbidden_role` | The key lost the editor role after the run started; reads still work. |
| 400 "the messages are longer than the gateway's context budget" | Shorten the messages or raise `GATEWAY_CONTEXT_BUDGET_TOKENS`. |
| 429 `agent_run_limit` | The key has 2 active runs; wait for one to finish or cancel it. |
| 503 `busy` | The gateway has 32 active runs (or is stopping); retry after `Retry-After`. |
| 429 `too_many_streams` | Close other event streams of this key (4 at most). |
| Every tool call fails with `no_copy` or `copy_stale` | Copy the project to a node first (`POST /v1/projects/{id}/workspace/sync`), again after the node restarted. |
| Tool calls fail with `tool_in_progress` | Another tool call on the project ran for a long time; the run retried and gave up. |
| A run fails with `no_eligible_node`, or its tool calls do | No node at the run's trust level serves the model, or the copy's node is below it. Raise a node (`POST /v1/admin/nodes/{id}/trust`), copy the project again with this key, or start the run without a raising `X-P2P-Trust`. |
| A run fails with `max_steps` | The model kept calling tools; raise `max_steps` (up to 32) or ask a narrower question. |
| A run fails with `context_limit` | The tool results filled the context; ask for smaller reads or raise `GATEWAY_CONTEXT_BUDGET_TOKENS`. |
| A run fails with `gateway_stopping` or `gateway_restarted` | The gateway was stopped or crashed during the run; start the run again. |
| Gateway does not start: `agent runs: invalid agent run file …` | A record under `GATEWAY_WORKSPACE_DIR/agent-runs/` is damaged. Move it away (keep it for review) and start again. |

## Argument clean-up and helpful refusals

Small models often get the shape of a call wrong while meaning the right thing. Before a call is checked, the gateway
repairs slips that have exactly one reading (`agent_args.go`):

| Slip | Becomes | Condition |
|---|---|---|
| `"length": "100"` | `100` | the schema wants an integer or a number and the text converts exactly |
| `"recursive": "true"` | `true` | the schema wants a boolean; only `true` and `false` |
| `"path": ["a.txt"]` | `"a.txt"` | the schema wants a string and the list has one string |
| `"path": "./src/"` | `"src"` | path arguments only: leading `./` and trailing `/`; `.` is the root where the tool accepts the root |

Nothing else is changed and a missing value is never filled in. The approval prompt shows the repaired arguments, which
are the ones that run. The call is then checked against the tool's schema. A call that does not fit is answered, without
reaching a node, with

```json
{"tool": "read_file", "is_error": true, "untrusted": true,
 "error": {"code": "invalid_arguments", "message": "this tool has no argument with that name; use only the arguments in the signature",
           "hint": {"field": "file", "signature": "read_file(path: string, encoding?: \"utf8\"|\"base64\", length?: integer, offset?: integer)"}}}
```

`hint.allowed` lists the allowed values when the schema has them. `hint.example` is one valid call of that tool (`{"name", "arguments"}`), written by the gateway. **Security:** the text comes from the gateway's schema
only; the model's values are never repeated, and an odd field name is shown as `?` (OWASP LLM01, CWE-20). The check only
refuses more than before: path rules, role, exec policy, approval and the toolkit's own validation still apply.

## Tool shortlist for small models

A model of a few billion parameters picks the wrong tool more often as the list grows. For a model below 8 billion
parameters (read from its name, for example `qwen2.5:3b`, or from `GATEWAY_AUTOPILOT_MODEL_SIZES`) a run with more than
`GATEWAY_AGENT_TOOL_SHORTLIST` tools (default 8, `0` = off) offers only that many per step (`agent_shortlist.go`):

1. tools the run has already called, `suggest_tools` when the run has it, and in Autopilot runs `run_tests` and one
   write tool (these are kept even past the limit);
2. the best word matches between the tool's name and description and the run's user messages, plus the task text of
   the model's own `suggest_tools` calls;
3. the run's own order.

Event `tools.shortlisted` reports `offered` and `of` when the list changes. A model whose size is unknown gets all
tools, as before.

**Security:** the shortlist is a subset of the run's tools and changes only what is offered. The run's policy is the
same: a tool of the run that is not offered can still be called, a tool outside the run is still refused with
`policy_denied`, and approvals, roles and budgets apply unchanged (NIST AC-3, AC-6, OWASP LLM06). Untrusted text (the
task, the model's `suggest_tools` request) can only reorder that subset; at most 128 words are kept (CWE-770).

## Shorter tool output for the model (opt-in)

With `GATEWAY_TOOL_OUTPUT_REDUCERS` (default `off`), the model reads a shortened copy of what `run_tests`,
`run_command`, `run_python` and `git_status` return. Passing-test, progress and repeated lines are dropped, and every
error and failure line is kept; a fail-safe sends the original when one would be lost. The result gets
`output_reduced`, and the run counts `reduced_tool_bytes` in its run object. On a corpus of real output this cut the
tokens of those results by 56%. Details, the per-tool rules and the evidence:
[tool-output-reducers.md](tool-output-reducers.md).

## Node affinity: keep a run's prompt cached

An agent step re-sends the whole conversation. The node that served the previous step still holds it in its KV
cache and reads only the new tail; any other node reads everything again, about 18 s for a 12k-token run on an
RTX 3060 (arena-nexus-engine `P2P-AI/09-agent-locality-exact-decoding-escalation-and-credit.md`, finding F3).

With `GATEWAY_RUN_AFFINITY=true` (default) the gateway remembers which node served each run's last model call
(`run_affinity.go`). On the next call that node goes first **inside its own tier**, but only while it can start now:
in service, under `GATEWAY_NODE_MAX_INFLIGHT` and inside the free slots it reported (ADR-039). A busy node gives no
preference, so a run never waits for its old node. The step's `inference.completed` event reports `node_changed` and
`prefill_s`, so a move, or a changed tool shortlist (which also changes the top of the prompt), shows up as a
prefill spike.

**Security:** ordering only, applied after every trust, licence and engine filter; it never adds a node or crosses
a tier (NIST AC-4, AC-6). The state is at most 4,096 runs, pruned after the run TTL and dropped when the run ends
(CWE-770). The event never names the node (CWE-200). The node-reported duration is ignored unless it is a finite
number from 0 to 3,600 s (CWE-20).

## Where the code runs

A run with a tool that executes on the sandbox (`run_command`, `run_tests`, `diagnostics`, the git tools) is told, in
the gateway's system note, where that code runs and whether another operating-system environment exists
(`agent_environment.go`, event `run.environment`):

```text
ENVIRONMENT (reported by the node, data): the commands and tests of this run execute on linux debian 12 amd64
(image p2p-ai/sandbox:dev) and nowhere else. No other operating-system environment is available, so nothing can be
tested on another system. Write portable code where a portable way exists (paths, line endings, no shell-specific
commands). In your answer name the system the work was tested on, and do not claim it works on systems it was not
tested on.
```

When other environments exist on the network the second sentence lists them instead ("but this run cannot test on
them"). The environment is the one of the sandbox runner next to the node that holds the project copy; it is unknown
before the first copy, and then nothing is added. Autopilot missions carry the same line in their prompt
([autopilot-and-auto-improve.md](autopilot-and-auto-improve.md)), so their runs do not get it twice. The
`environments` tool gives the same facts on request ([toolkit-orchestration.md](toolkit-orchestration.md)).

Security: the text is built from capability fields that are checked against strict patterns when a node reports them
(lower-case words, versions, image names), cleaned and bounded again, and labelled as data (OWASP LLM01). Only nodes at
or above the run's trust level are described, and no node name, peer id or address is shown (NIST AC-3, CWE-200).
Since 2026-11-12 the tool `test_matrix` runs the tests on every Linux environment of the network, one result each
([test-matrix.md](test-matrix.md)); it counts as a test for the finish guard, like `run_tests`.

### macOS runs are a Linux baseline

There is no macOS environment on the network: a macOS VM is licensed only on Apple hardware, and the volunteer stack
has none ([volunteer-all-in-one.md](volunteer-all-in-one.md)). A run that names `"os": "macos"` therefore works on the
project's Linux copy, the same copy a `linux` run needs, and is labelled so that nobody takes its result for a macOS
result (added 2026-11-12, `agent_runs_api.go` `runOSBaseline`, `agent_runs_exec.go` `agentMacOSNote`):

1. **The model is told.** The run's system note (with tools or without) ends with this fixed line:

   ```text
   This run is about macOS, but no macOS environment exists on this network (macOS runs only on Apple hardware). Any
   command or test of this run executes on Linux as a labelled baseline. Linux cannot show macOS behaviour: BSD
   command flags, the case-insensitive file system, Homebrew paths, launchd and code signing differ. Prefer portable
   code, and in your answer say that the work was tested on Linux as a baseline for macOS and not on macOS.
   ```

2. **The run view says so.** Next to `"os": "macos"` the view has

   ```json
   "os_baseline": {"tested_on": "linux", "requested": "macos", "requested_os_tested": false,
                   "reason": "no_macos_environment"}
   ```

   Runs that name `linux` or `windows`, or no `os`, have no `os_baseline`: they run on the system they name.
3. **The event log records it** (`run.os_baseline`, once at the start).
4. **A Windows copy is refused.** A `macos` run on a project copied to a Windows runner gets 409 `copy_os_mismatch`
   with the request that moves the copy back to Linux, so it never gets the Windows copy's tools.

Security: `os` stays an allow-list of three exact values (`macOS`, `darwin` and every other spelling are a 400,
CWE-20). The baseline adds no tool and no system: the run's tools, roles, approvals and the copy check at every call
are those of a `linux` run (NIST AC-3, CM-7). The note and the view are fixed text with no request data and no node
name (CWE-200), and they exist so that the run reports honestly what was tested (OWASP LLM09).

Test evidence: [targeted tests](../../HistoryTest/runs/2026-11-12_214720Z_agent-run-os_f2a75ba/RUN.md) (pass),
[full Go gateway module](../../HistoryTest/runs/2026-11-12_214739Z_gateway-go_f2a75ba/RUN.md) (pass),
[docs checks](../../HistoryTest/runs/2026-11-12_214921Z_agent-run-os-docs_f2a75ba/RUN.md) (pass).

## Examples and settings for small models

For a model below 8 billion parameters, a run with tools also (`agent_examples.go`, event `run.small_model`):

- adds one valid example to the description of each offered tool that has required arguments, for instance
  `Example arguments (use your own values): {"path":"src/main.py"}`. A small model copies a pattern more reliably than
  it reads a schema. The schema itself is unchanged.
- uses **temperature 0** when the request set no `temperature` (Ollama's advice for tool calling). A `temperature` in
  the request always wins.

**Security:** the examples are fixed text written by the maintainers, with made-up relative paths and no secrets; a test
proves each one passes the same checks as a real call, so an example cannot teach a refused call (CWE-20, CWE-200).

## Repair step with a forced schema

Research on small models ("The Constraint Tax", "Repair, Not Improvement", see
[tool-capability-plan.md](tool-capability-plan.md)) finds that forcing a JSON schema from the first token costs accuracy
and hurts the decision not to call a tool, while a grammar is good at giving back well-formed output. So a run is
unconstrained until a model has picked a tool and got its arguments wrong (`agent_repair.go`):

1. A step with exactly one call, to a tool of the run, is refused with `invalid_arguments` (with the hint above).
2. The next model call carries `format`: `{"name": <that tool>, "arguments": <the tool's schema, structural keywords only>}`,
   at temperature 0. Event `tool.repair`.
3. Ollama answers with that JSON as message content, which the run reads as a call and checks like any other.

At most 2 repair calls per run; each takes the place of a normal step, so `max_steps`, token and time limits are
unchanged. Checked on the PC on 2026-11-11 (Ollama 0.40.16, `qwen2.5:3b`): `format` together with `tools` is accepted
and the answer is JSON content without `tool_calls`.

**Security:** the grammar is not a validator. The constrained answer passes the same policy, argument, path, role,
approval and budget checks (a test sends `../../etc/passwd` through a repair and it is refused). The schema is built
from the gateway's tool table only, without descriptions or bounds, and nodes bound it again (16 KiB, depth 8; CWE-400).
`format` cannot be set through the public API. **Limits:** only the Go and Python nodes forward `format`; with another
node the step is an ordinary retry. Not yet run end to end with a real model through a node.
