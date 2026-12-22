# Remote MCP endpoint (Go gateway)

Code: `P2P-AI-Gateways/Go/internal/gateway/mcp_endpoint.go`, tests `mcp_endpoint_test.go`. Spec:
[GO_FILE_AGENT_HERMES_API.md](../GO_FILE_AGENT_HERMES_API.md) sections 3 ("Hermes uses P2P project tools") and 11. Design
record: [files-workspaces-agents-mcp-design.md](files-workspaces-agents-mcp-design.md) (D10, D11, slice G).

## 1. Overview

An MCP client, such as Hermes, can use a project's workspace tools ([node-workspace-tools.md](node-workspace-tools.md))
on the project's node copy. The client connects to the gateway, never to a node:

```
https://<gateway>/v1/projects/<project id>/mcp               read tools
https://<gateway>/v1/projects/<project id>/mcp?access=write  read and write tools (editors)
```

The endpoint speaks the MCP Streamable HTTP transport (protocol versions `2025-06-18` and `2025-03-26`). It offers
tools only: `initialize`, `ping`, `tools/list` and `tools/call`, plus the notifications `notifications/initialized`
and `notifications/cancelled`. It is off unless `GATEWAY_MCP_ENDPOINT` is on.

This is mode 2 of the spec ("Hermes uses P2P project tools"). Mode 1, where Hermes uses the gateway as its model
provider (`/v1/chat/completions`, `/v1/models`), is configured separately and works without this endpoint
([gateway-api-routes.md](gateway-api-routes.md)).

## 2. How it works

```mermaid
sequenceDiagram
    participant H as MCP client (Hermes)
    participant G as Go gateway
    participant N as Go node (project copy, fs-workspace tool host)
    H->>G: POST /v1/projects/{id}/mcp initialize (Authorization: Bearer key)
    G->>G: key, project membership, role (write session: editor), trust level
    G-->>H: result + Mcp-Session-Id
    H->>G: notifications/initialized (202)
    H->>G: tools/list
    G-->>H: the tools this session may call now
    H->>G: tools/call read_file {"path": "README.md"}
    G->>G: membership and role again, tool allowed? arguments valid? rate limit
    G->>N: signed workspace_tool (only to a node at the session's trust level)
    N-->>G: result
    G-->>H: {"content": [{"type": "text", "text": "…"}], "structuredContent": {…}, "isError": false}
    H->>G: DELETE /v1/projects/{id}/mcp (Mcp-Session-Id)
```

- **One message per POST.** The body is one JSON-RPC 2.0 message (batches are refused). A request gets one
  `application/json` answer; a notification gets `202 Accepted` with no body. The gateway sends no requests or
  notifications of its own, so `GET` answers 405.
- **Sessions.** `initialize` (without `Mcp-Session-Id`) opens a session and returns its id in the `Mcp-Session-Id`
  header (`mcp_` and 32 hex digits). Every later message must carry it, and it must be used with the same key,
  project URL and `access` value. An unknown, ended or expired session gets 404, and the client should send
  `initialize` again. `DELETE` with the header ends the session (204).
- **Versions.** The gateway answers `initialize` with the client's `protocolVersion` when it speaks it, else with
  `2025-06-18`. An `MCP-Protocol-Version` header on later messages must match the session's version. In `2025-06-18`
  sessions tool results also carry `structuredContent`.
- **Tools.** `tools/list` returns the workspace tools the session may call now (host kind, plus the gateway-kind `context_search`, `context_outline` and `context_chunk` when `GATEWAY_CONTEXT_POOL` is on, [context-pool.md](context-pool.md)); the host-kind ones are: in a read session
  `extract_text`, `file_info`, `find_files`, `list_files`, `read_file`, `search_text`, `stat_file`
  ([text-extraction-and-search.md](text-extraction-and-search.md)); in a write session of an editor also `delete_path`,
  `make_directory`, `move_path`, `write_file`. Each has the toolkit's description and JSON schema as `inputSchema`,
  and annotations: `readOnlyHint` for read tools, `destructiveHint` for every write tool, `openWorldHint: false`.
- **Calls.** `tools/call` runs the tool on the project's node copy exactly as
  `POST /v1/projects/{id}/workspace/tools/{tool}` does: the same argument checks, the same one-call-per-project rule,
  the same 30 s deadline, the same runner. A refused call is a tool result with `isError: true` and the
  text `{"error": {"code": …, "message": …}}`, so the model can correct itself; an unknown tool name is a JSON-RPC
  error `-32602`. A call the node ran but that failed (for example `not_found`) is also `isError: true`, with the
  tool route's answer as text and `structuredContent`; its `structured.error.code` is the toolkit's code. On a copy
  whose node still runs toolkit 1.0.0, `extract_text`, `file_info` and `find_files` are listed but a call is a tool
  error `tool_unavailable`.
- **Cancellation.** `notifications/cancelled` with the `requestId` of a call in flight cancels it; the call's
  answer is then a JSON-RPC error `-32800`. Ending the session or stopping the gateway cancels its calls too.
- **Trust levels.** A session keeps the level of its `initialize` request (the key's `min_trust`, raised by
  `X-P2P-Trust`); each call uses at least that and the call's own level, and refuses a copy node below it with
  `no_eligible_node` ([gateway-trust-levels.md](gateway-trust-levels.md)).

### Exec sessions: sandbox tools with approvals

Added 2026-11-17 (toolkit phase T4, ADR-019). Off by default (`GATEWAY_MCP_EXEC`). An editor whose key the exec
policy (`GATEWAY_EXEC`) covers opens a session with `?access=exec`. It holds every tool of a write session plus the
project's sandbox tools (`run_command`, `run_tests`, `test_matrix`, `run_python`, the `git` reads, `diagnostics`,
`lookup_docs`, the OS info tools and, where switched on, the shell-session tools). Each tool in `tools/list`
carries `_meta["p2p-ai/approval"]`:

| Rule | Tools | What a call does |
|---|---|---|
| `auto` | read tools, including fixed read-only sandbox tools (`git_status`, `git_diff`, `diagnostics`, …) | Runs at once. Sandbox ones still need the exec policy and the editor role. |
| `session` | write tools (`write_file`, `apply_patch`, …) | Runs at once: opening a write or exec session is the consent, as before. |
| `required` | tools that run code the caller chose: `run_command`, `run_tests`, `test_matrix`, `run_python`, `process_start`, `process_write` | Waits for an approval of the session's key. |

A `required` call works in two steps. The shape is the same as agent-run approvals
([agent-runs.md](agent-runs.md#approvals)), so a client (the P2P-AI IDE) handles both the same way:

```mermaid
sequenceDiagram
  participant M as Model (via MCP client)
  participant C as Client UI (person)
  participant G as Gateway
  participant S as Sandbox runner
  M->>G: tools/call run_tests {framework: pytest}
  G-->>M: isError, approval_pending {approval_id, arguments_sha256, expires_at}
  C->>G: GET /v1/projects/{id}/mcp/approvals (Mcp-Session-Id)
  G-->>C: [{id, tool, arguments, arguments_sha256}]
  C->>G: POST …/mcp/approvals {approval_id, decision: approve, arguments_sha256}
  M->>G: tools/call run_tests {framework: pytest} (same arguments)
  G->>S: signed run_job
  S-->>G: evidence
  G-->>M: result (untrusted)
```

- The first call answers a tool error `approval_pending`. Its `error` object (also in `structuredContent`) holds
  `approval_id`, `arguments_sha256`, `tool`, `expires_at` and `decide` (the approvals path). Nothing runs.
- `GET /v1/projects/{id}/mcp/approvals` with the session's `Mcp-Session-Id` lists its pending calls with their
  arguments (`object: "mcp.session.approval"`, `session_id` in place of a run's `run_id`).
- `POST` the same path with `{"approval_id", "decision": "approve" | "reject", "arguments_sha256"}` (the digest is
  required to approve). Answers: 200 with the decided approval (without arguments); 409 `arguments_mismatch` or
  `approval_not_pending`; 403 `exec_not_allowed` when the key lost the editor role or the exec policy.
- Calling the same tool with the same arguments again uses an approved record once and runs the tool. A rejected
  record answers `approval_rejected` once. Calling again while still pending returns the same `approval_id`.
- Records expire 10 minutes after they are made, and again 10 minutes after an approve if the model has not called
  yet. A session holds at most 8 records; more answer `approval_limit`.

### Limits

| Limit | Value | When reached |
|---|---|---|
| Sessions per key | 8 | The key's least recently used session ends. |
| Sessions per gateway | 256 (expired ones are removed first) | `initialize` answers 503 `busy` with `Retry-After`. |
| Idle time | 30 min since the last message | The session ends (404). |
| Session lifetime | 12 h | The session ends (404). |
| Calls in flight per session | 4 | The call's result is `isError` with code `busy`. |
| Request body | `GATEWAY_MAX_BODY_BYTES` (4 MiB) | 413. |
| Tool arguments | 2 MiB, as for the tool route | `isError` with `invalid_arguments`. |
| Request id | a string of at most 128 bytes, or a whole number of at most 18 digits | 400, JSON-RPC `-32600`. |
| Rate limit | every POST and DELETE counts against the key's rate limit | 429. |

Sessions live in memory only: a gateway restart ends them, and clients initialize again.

## 3. How it is secure

Threat model (STRIDE): MCP clients and the models behind them are untrusted; a model may be steered by prompt
injection in project files; a session id may leak; a web page may try to reach a gateway on the user's network; a
member may lose access during a session; a client may try to exhaust the gateway.

| Threat | Control | Standard |
|---|---|---|
| Another key, project or permission set using a session | Sessions are bound to one key, one project and one access value, checked on every message; misuse gets the same 404 as an unknown id and does not end the owner's session; ids are 128 random bits | CWE-639, OWASP API1 |
| A removed member, a deleted key or a downgraded editor going on | Authentication on every message; project membership re-checked on every message (a removed member's session ends); write tools need the editor role at every list and call | NIST AC-3 (on every access), CWE-613 |
| A model calling tools it should not | Discovery lists only the tools the session may call; an unknown name is a protocol error; write tools only in sessions opened with `?access=write` or `exec` by an editor; sandbox tools only in exec sessions, which need `GATEWAY_MCP_EXEC`, the exec policy for the key and the editor role at `initialize`, at every call and at every decision | spec section 11, NIST AC-3, AC-6, OWASP LLM06 |
| A model running code nobody approved | In an exec session every call that runs caller-chosen code waits for an approve of that exact tool and argument digest by the session's key; an approval is used once; rejected and expired calls never reach a node | OWASP LLM06, CWE-345, CWE-294, CWE-362 |
| Another key or session deciding approvals | The approvals route finds a session only for its own key and project (same 404 as an unknown id); records end with the session and live in memory | CWE-639, CWE-770 |
| Hostile arguments | The tool route's checks: arguments an object of at most 2 MiB, canonical workspace paths, the reserved `.p2p-tmp-` prefix refused; the node and the toolkit check again | CWE-20, CWE-22 |
| Writes the user did not intend | Read-only unless the URL asks for write access; every write tool is marked `destructiveHint` so clients that ask before risky calls ask here; every call is logged | OWASP LLM06, NIST AU-2 |
| Prompt injection through file content | `initialize` tells the client that tool results are untrusted data; the gateway's tool policy, not the model, bounds what a call can do | OWASP LLM01 |
| A web page driving the endpoint (DNS rebinding, CSRF) | Requests with an `Origin` header are refused (403); only `Content-Type: application/json` is accepted; the key is a bearer header, never a cookie | MCP transport security, CWE-346, CWE-352 |
| Malformed or oversized messages | One JSON-RPC message per request, fields allow-listed, ids bounded, body capped; parse errors are generic and never echo input | CWE-20, CWE-400, CWE-209 |
| Exhaustion | Caps on sessions per key and per gateway, lifetimes, calls in flight, the key's rate limit | CWE-400, CWE-770, NIST SC-5, OWASP API4 |
| Files reaching a node below the caller's level | The session's trust level and each call's level; no lower fallback | NIST AC-4, SC-24 |
| Privacy | Logs carry the key, session, project and tool names and the outcome; never arguments, results or the client's self-reported name | NIST AU-3, CWE-532, CWE-117 |
| Contributor nodes exposed to clients | Clients reach only the gateway; the gateway sends signed commands to the node | spec section 3 |

Audit log lines (gateway log):

```
mcp: key k1f09adb338 opened mcp_331e… on project fc2a95… (read access, protocol 2025-06-18)
workspace tools: key k1f09adb338 ran read_file on project fc2a95… for mcp_331e…: ok in 4 ms
mcp: key k1f09adb338 closed mcp_331e… on project fc2a95…
mcp: ended mcp_331e… of key k1f09adb338: no longer a member of project fc2a95…
```

These are engineering controls. Following them does not by itself make a deployment compliant with any standard;
that needs an assessment.

## 4. How to use it

### Gateway configuration (Go gateway)

| Variable | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_MCP_ENDPOINT` | boolean | `false` | `1`, `true`, `yes`, `on` (any case) turn it on | no | Turns on `/v1/projects/{id}/mcp`. Needs `GATEWAY_WORKSPACE_TOOLS` (and so `GATEWAY_WORKSPACE_SYNC`); the gateway refuses to start otherwise. Keep it off unless MCP clients should use project files. |
| `GATEWAY_MCP_EXEC` | boolean | `false` | as above | no | Allows `?access=exec` sessions: sandbox tools, with an approval per call that runs code. Needs `GATEWAY_MCP_ENDPOINT` and `GATEWAY_EXEC` (`admin` or `all`); the gateway refuses to start otherwise. Secure value: `false` unless your MCP client shows approvals to a person (the P2P-AI IDE does). |

```sh
GATEWAY_NODE_LISTEN=0.0.0.0:8090 GATEWAY_WORKSPACE_SYNC=true GATEWAY_WORKSPACE_TOOLS=true GATEWAY_MCP_ENDPOINT=true ./gateway
```

In Compose, set `GATEWAY_MCP_ENDPOINT=true` in `.env` next to the two workspace settings
([configuration/docker-compose.md](../configuration/docker-compose.md),
[configuration/gateway-compose.md](../configuration/gateway-compose.md)). The project needs a ready node copy
(`POST /v1/projects/{id}/workspace/sync`, by an editor) before tool calls work.

### Hermes

Hermes reads MCP servers from `~/.hermes/config.yaml` under `mcp_servers`; a remote server has a `url` and optional
`headers` (Hermes documentation, "MCP" user guide, checked 2026-11-09). A read-only project:

```yaml
mcp_servers:
  p2p_project:
    url: "https://gateway.example.org/v1/projects/0123456789abcdef0123456789abcdef/mcp"
    headers:
      Authorization: "Bearer <a key that is a member of the project>"
```

For write tools, add `?access=write` to the URL and use an editor's key. Hermes also has per-server
`tools.include` / `tools.exclude` lists (for example `exclude: [delete_path]`) and `timeout` /
`connect_timeout` settings; see the Hermes documentation for those and for how it reads secrets from the
environment. Keep the key out of shared or committed files, and give Hermes a key made for this use (with its own
rate limit and quota, and the lowest project role it needs).

The model provider setting (Hermes using the gateway's `/v1` for inference) is separate; set it up as in
[gateway-api-routes.md](gateway-api-routes.md).

### Raw protocol example

```sh
GW=https://gateway.example.org; KEY=…; P=<project id>; U="$GW/v1/projects/$P/mcp"
H=(-H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')
curl -sS -D - "${H[@]}" -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}' "$U"
# HTTP/1.1 200 … Mcp-Session-Id: mcp_5f0c…   {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18",…}}
S=mcp_5f0c…
curl -sS "${H[@]}" -H "Mcp-Session-Id: $S" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$U"   # 202
curl -sS "${H[@]}" -H "Mcp-Session-Id: $S" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' "$U"
curl -sS "${H[@]}" -H "Mcp-Session-Id: $S" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}' "$U"
curl -sS -X DELETE -H "Authorization: Bearer $KEY" -H "Mcp-Session-Id: $S" "$U"                          # 204
```

Exec session example (shell, after `initialize` on `…/mcp?access=exec` gave `$SID`):

```sh
# 1. The model's call answers approval_pending with the id and digest.
curl -sS -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" -H "Mcp-Session-Id: $SID" \
  "$GW/v1/projects/$P/mcp?access=exec" \
  -d '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"run_tests","arguments":{"framework":"pytest"}}}'
# 2. The person looks at the call and approves it with the digest it was shown.
curl -sS -H "Authorization: Bearer $KEY" -H "Mcp-Session-Id: $SID" "$GW/v1/projects/$P/mcp/approvals"
curl -sS -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" -H "Mcp-Session-Id: $SID" \
  "$GW/v1/projects/$P/mcp/approvals" -d '{"approval_id":"apr_…","decision":"approve","arguments_sha256":"…"}'
# 3. The same tools/call again runs the tests once.
```

### Errors

| Answer | Meaning |
|---|---|
| HTTP 400, JSON-RPC `-32700` | The body is not one JSON-RPC message (or has unknown fields). |
| HTTP 400, JSON-RPC `-32600` | A batch, a bad `jsonrpc` or `id`, a response, `initialize` inside a session, a missing `Mcp-Session-Id`, or a different `MCP-Protocol-Version`. |
| HTTP 404, JSON-RPC `-32600` | The session is unknown, ended or expired, or belongs to another key, project or access value. Send `initialize` again. |
| HTTP 200, JSON-RPC `-32601` | A method this endpoint does not offer (for example `resources/list`). |
| HTTP 200, JSON-RPC `-32602` | Bad params: an unknown tool, a `cursor`, `initialize` without `protocolVersion`. |
| HTTP 200, JSON-RPC `-32800` | The call was cancelled. |
| HTTP 200, result with `isError: true` | The tool was refused or failed; `code` as for the tool route (`invalid_arguments`, `forbidden_role`, `no_copy`, `copy_stale`, `tool_in_progress`, `tool_unavailable`, `no_eligible_node`, `busy`, …). In exec sessions also `approval_pending`, `approval_rejected`, `approval_limit` and `exec_not_allowed`. |
| HTTP 401, 403, 404, 405, 406, 413, 415, 429, 503 | Gateway errors in its usual `{"error": …}` form: no or bad key; `Origin` header or a viewer asking for a write session; not a member; `GET`; `Accept` without JSON; body too large; not JSON; rate limit; endpoint off or the session cap reached. |

### Running the tests

```sh
cd P2P-AI-Gateways/Go && go test ./internal/gateway/ -run 'TestMCPEndpoint|TestMCPExec' -race -count=1
```

## 5. Dependencies

Go standard library only (`encoding/json`, `net/http`, `mime`, `context`). No module was added. The MCP protocol
itself is a specification, not a dependency.

The cloud Docker check (2026-11-09) used the official MCP Python SDK, `mcp` 1.30.0 and 2.3.0 from PyPI, as test
clients only. Neither is added to the repository or shipped in an image, and neither was checked for advisories live
(osv.dev was not reachable from the cloud session); run `pip-audit` on the client you use with the gateway.

## 6. Limitations and known risks

- Tools only: no resources, prompts, sampling, elicitation or server-sent event streams. Progress notifications
  are not sent.
- Protocol versions `2025-06-18` and `2025-03-26` only, both with the `initialize` handshake. The newer revisions
  that clients may offer (`2025-11-25`, and `2026-07-28` with its per-request envelope and `server/discover` probe)
  are not implemented: the gateway answers `initialize` with `2025-06-18` and refuses `server/discover` (400), and
  clients that also speak the handshake fall back to it. MCP Python SDK 2.3.0 does this in its default `auto` mode
  (checked in Docker); a client that speaks only `2026-07-28` cannot connect.
- No OAuth: the MCP authorization specification's OAuth flow is not implemented; clients send a gateway API key as
  a bearer header. Protect the key like any API key.
- No gateway approvals for MCP writes: unlike agent runs ([agent-runs.md](agent-runs.md#approvals)), a write call in
  a write session runs at once. The client is responsible for asking its user (Hermes' server `trust` settings
  decide when it asks). Use read sessions unless writes are needed, and `tools.exclude` for tools you never want.
- Exec-session approvals are decided by the session's own key, as run approvals are by the run's key. The gateway
  proves that the client asked for each exact call; it cannot prove that a person, not a program, pressed approve.
  Turn `GATEWAY_MCP_EXEC` on only for clients that show the approval to a person, and give automation its own key
  without the exec policy.
- Sandbox tools run on a snapshot of the copy that is thrown away: files a command writes there do not reach the
  copy. Write files with the write tools; run the delta to keep them.
- The changes stay on the node copy until an editor runs the delta (`POST …/workspace/sync/delta`), as for the tool
  route.
- Sessions are local to one gateway replica and live in memory. Behind a load balancer with several replicas,
  route by `Mcp-Session-Id` (sticky sessions) or run one replica for MCP; otherwise clients get 404 and initialize
  again on each replica change.
- Browser-based MCP clients are not supported (any `Origin` header is refused).
- Tool results are file content: a client that feeds them to a model must treat them as untrusted data.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| 503 "the MCP endpoint is not enabled" | Set `GATEWAY_MCP_ENDPOINT=true` (with `GATEWAY_WORKSPACE_SYNC` and `GATEWAY_WORKSPACE_TOOLS`). |
| Gateway does not start: `GATEWAY_MCP_ENDPOINT needs GATEWAY_WORKSPACE_TOOLS` | Turn the workspace tools on, or the endpoint off. |
| 403 on `initialize` with `?access=write` | The key is a viewer; use an editor's key or a read session. |
| 403 "requests from web pages are not accepted" | The client sends an `Origin` header (a browser). Use a non-browser MCP client. |
| 403 `exec_not_allowed` on `initialize` with `?access=exec` | Set `GATEWAY_MCP_EXEC=true`, make sure `GATEWAY_EXEC` covers the key (`all`, or `admin` with an admin key), and use an editor's key. |
| Every `run_command` answers `approval_pending` | Expected: approve it through `/v1/projects/{id}/mcp/approvals`, then call again with exactly the same arguments. Other arguments need their own approval. |
| `approval_limit` | Eight calls are waiting or approved but unused; decide them or wait 10 minutes. |
| 404 on every message after a while | The session expired (30 min idle, 12 h total), the gateway restarted, or the key opened more than 8 sessions. The client should initialize again. |
| Every tool call fails with `no_copy` or `copy_stale` | Copy the project to a node first (`POST /v1/projects/{id}/workspace/sync`), again after the node restarted. |
| Tool calls fail with `no_eligible_node` | The copy's node is below the session's trust level; raise the node or copy the project again with this key. |
| 415 | Send `Content-Type: application/json`. |
| 429 | The key's rate limit; give the MCP client its own key with a suitable limit. |
| The client fails to connect after a 400 to `server/discover` | The client speaks only the `2026-07-28` revision, which the gateway does not implement. Use a client (or a client mode, such as `auto` or `legacy` in the MCP Python SDK 2.x) that falls back to the `initialize` handshake. |

## 8. Test evidence

- MCP exec sessions (2026-11-17): `TestMCPExecConfigAndAccess`, `TestMCPExecApprovalFlow`,
  `TestMCPExecApprovalLimitsAndReauth` and the whole Go gateway module with `-race`, cloud, pass
  ([run](../../HistoryTest/runs/2026-11-17_084346Z_gateway_6e68237/RUN.md)). Not yet run against a real node and sandbox runner or a real MCP client;
  that is part of the next PC batch.
