# Node workspace sync (Go gateway; Go and Python nodes)

Code: `P2P-AI-Gateways/Go/internal/gateway/node_workspace.go` (sync routes, fetch grants, the node file route),
`node_workspace_prune.go` (the keep-list), `node_workspace_delta.go` (bringing changes back: the delta route, the
node upload route, the checks and the commit), `projects_api.go` and `admin_data_api.go` (drop the node copy when a
project is deleted), `config.go` (`GATEWAY_WORKSPACE_SYNC`); `P2P-AI-Nodes/Go/internal/node/workspace_sync.go`
(`workspace_materialize`, `workspace_drop`, the `WORKSPACE` policy gate), `workspace_prune.go` (`workspace_prune`),
`workspace_delta.go` (`workspace_delta`), `node.go` (dispatch and capabilities). Tests: `node_workspace_test.go`,
`node_workspace_prune_test.go` and `node_workspace_delta_test.go` in the gateway, `workspace_sync_test.go`,
`workspace_prune_test.go` and `workspace_delta_test.go` in the node. Design context:
[files-workspaces-agents-mcp-design.md](files-workspaces-agents-mcp-design.md), decisions D7 and D8, slices D1, D2a
and D2b.
Builds on [projects-and-workspaces.md](projects-and-workspaces.md) and [node-approval.md](node-approval.md). Wire
format: [NODE-SPEC section 3.4](../../P2P-AI-Nodes/spec/NODE-SPEC.md).

## 1. Overview

A project's workspace (slice C) lives on the gateway. Agent runs and tools (slices E and F) will work on files on the
node that runs the job, so the node needs an exact copy of a given workspace version. This feature makes that copy:

- An editor asks the gateway to copy the project's current version to a node.
- The gateway picks an eligible Go node and sends it a signed `workspace_materialize` command listing every file
  with its path, size and SHA-256.
- The node downloads what it does not already have, checks every byte against the signed list, and swaps the
  complete tree in. A file it already holds with the same digest is reused, so a second copy of a slightly changed
  project moves only the changed files.
- An editor can bring the copy's changes back: the node uploads new and changed files and reports deleted ones,
  and the gateway commits them as the next version. A version check makes sure nothing changed on the gateway is
  overwritten: when both sides changed the same path, nothing is committed.
- Deleting the project tells the node to delete its copy (`workspace_drop`). A node that was away when that
  happened, or whose project moved to another node, deletes the copy when it next attaches (the keep-list).

It is **off by default** (`GATEWAY_WORKSPACE_SYNC`), because it sends project files to a contributor's machine.
The workspace tools (slice F) and agent runs with approved write calls (slice E2,
[agent-runs.md](agent-runs.md#approvals)) write into the copy; an editor brings the changes back with the delta
described here.

## 2. How it works

```mermaid
sequenceDiagram
  participant C as Client (editor key)
  participant G as Gateway (API port)
  participant L as Gateway (node port)
  participant N as Go node
  C->>G: POST /v1/projects/{id}/workspace/sync
  G->>G: pick node, make grant (random, 15 min), keep only its hash
  G-->>C: 202 {state: pending, peer_id, version}
  N->>L: POST /v1/node/heartbeat (session)
  L-->>N: signed workspace_materialize {files[path, sha256, bytes, file_id], manifest_sha256, grant}
  loop each file not already held with the same digest
    N->>L: GET /v1/node/files/{file_id} (session + X-P2P-Grant)
    L-->>N: bytes (checked against the granted size and digest first)
  end
  N->>N: verify sizes and SHA-256, build hidden folder, swap in
  N->>L: POST /v1/node/command_result {workspace_id, version, files, bytes, manifest_sha256}
  L->>L: compare with what was sent, end the grant
  C->>G: GET /v1/projects/{id}/workspace/sync
  G-->>C: 200 {state: ready, files_fetched, files_reused}
```

### Choosing a node

A node is eligible when all of these hold:

- it is attached on the node port and has sent capabilities;
- it is approved, when node approval is on (`GATEWAY_NODE_REQUIRE_APPROVAL`);
- its last heartbeat is within `GATEWAY_HEARTBEAT_TIMEOUT_SEC`;
- it advertises `"workspace": {"features": ["sync_v1", ...], ...}` (today only the Go node does);
- the project fits the limits it advertises: file count (`max_files`), total size (`max_bytes`) and largest file
  (`max_file_bytes`).

The node that holds the previous copy is preferred, so unchanged files are reused. Otherwise the gateway takes the
eligible node with the fewest running jobs (ties by peer id). When the copy moves to another node, the gateway also
sends `workspace_drop` to the node that held it, if that node is still attached.

### One copy per kind (ADR-035 U1b, 2026-11-24)

A project can hold two node copies at the same time: the **default** copy (on a node whose runner is not
Windows) and the **Windows** copy (on a node whose runner the probe confirmed as Windows). Each has its own slot,
its own collection (delta) and its own tool lock, so a test on Windows and an edit on Linux do not wait for each
other. The routing rules above still decide which node may hold which kind, so the two never share a node folder
(both are named `prj-<id>` on their own node).

- `POST .../workspace/sync` without `os` makes or refreshes the default copy; with `{"os": "windows"}` the Windows
  copy. Neither moves or drops the other.
- Requests that name a copy: `GET .../workspace/sync?os=windows`, `POST .../workspace/sync/delta` with
  `{"os": "windows"}`, `GET .../workspace/tools?os=windows`, and `"os": "windows"` in a tool call's body.
  Without `os` they mean the default copy when there is one, else the Windows copy (so a project with only a
  Windows copy works as before).
- `GET /v1/projects/{id}/copies` lists every copy with `kind` (`default` or `windows`), `state`, `version`,
  `behind_main` (true when main has moved since the copy was made), `runner_os` and the last `delta`.
- Deleting the project drops every copy on every node that holds one.
- macOS copies (ADR-035 U8) are a later phase; the universal copy is below.

### The universal sandbox copy (ADR-035 U2, 2026-11-30)

A third copy kind, `universal`, lives on a node whose sandbox runner reports `copy_kind: "universal"` (p2psandbox
with `P2P_SANDBOX_COPY_KIND=universal`, the universal sandbox container). It is where a model edits and checks code
before the OS copies prove it.

- `POST .../workspace/sync` with `{"os": "universal"}` makes or refreshes it; `?os=universal` and `"os":
  "universal"` name it elsewhere, and its tools are `universal.<toolkit>.<tool>` (node-workspace-tools.md).
- Placement is exclusive both ways: a universal copy goes only to a universal runner (that takes snapshots and that
  the gateway accepts), and no default or Windows copy goes there, so the node's `prj-<id>` folder is never shared.
- The project must be allowed to use it: `universal` must be in `GATEWAY_FLOW_COPY_KINDS` (default
  `universal,linux`) and in the owner's `copy_kinds` when set; otherwise `copy_kind_not_allowed` (403).
- No universal runner online is `no_capacity` (503).
- The record rule: `copy_kind` is an allow-list (`universal`) and only valid on a Linux container runner (isolation
  `container`, no Windows backend, platform family `linux` when reported).
- On a volunteer machine `setup.sh --universal` (the app's "Universal sandbox" checkbox) starts the runner and its
  node (`compose.universal.yml`, image `universal-lite-debian12`; see
  [configuration/volunteer-compose.md](../configuration/volunteer-compose.md), "Universal sandbox overlay").

### Windows sandbox backends (2026-11-30)

A Windows runner says how it isolates code in its sandbox record, next to `isolation`:

| `backend` | Where code runs | `isolation` |
|---|---|---|
| `vm` | The Windows VM behind the node | `container` |
| `appcontainer` | The desktop, in the AppContainer toolkit | `host-os` |
| `codex-elevated` | The desktop, as the Codex sandbox user with its firewall rules (helper `p2p-winbox-codex.exe`) | `host-os` |
| `codex-restricted` | The desktop, with a restricted token; reads and network are not limited | `host-os` |
| `windows-mxc` | The desktop, in a Microsoft MXC ProcessContainer (built-in native sandbox, helper `p2p-nativebox.exe`, ADR-057) | `host-os` |

`backends` lists every backend the node can serve and must hold `backend`. Both are allow-lists. A record whose
backend does not match its isolation (for example `vm` on the host, or a Codex mode in a container) is invalid, and
the node gets no code. Records from before the field are read as `vm` (container) or `appcontainer` (host-os).

A Linux runner may report `backend: "linux-native"` (built-in native sandbox, [native-sandbox.md](native-sandbox.md)):
steps run on the desktop through `p2p-nativebox` (Landlock, seccomp, namespaces), `isolation: "host-os"`. The gateway
accepts it only from a runner whose platform record says `os.family: linux`, and a Windows backend only from Windows
runners. A Linux copy placed on such a runner records `backend: "linux-native"` in the copies list.

### Linux sandbox backends (2026-12-06)

The Linux (default) copy follows the same rules as a Windows copy, with two backend names: `container` for a runner
that reports no backend (the container runner, or an older host runner that `GATEWAY_ACCEPT_HOST_RUNNERS` let in)
and `linux-native` for the built-in native sandbox. The list is `GATEWAY_FLOW_LINUX_BACKENDS` (default
`container,linux-native`), narrowed by the owner's `linux_backends` setting and by `linux.backends` in the flow file
of main ([files/flow-file.md](../files/flow-file.md)). It is a preference order: with the default, a free container
runner wins and the native runner takes the copy when no container runner can. No allowed backend online is
`no_capacity` (503) naming the list. `linux-native` is a host runner, so it still needs `GATEWAY_ACCEPT_HOST_RUNNERS`.
Tests: `linux_backends_test.go`, `flow_test.go` `TestLinuxBackends`.

Known limit of `codex-elevated` (found by the Codex sandbox thread, 2026-11-30): Codex's tokens let sandboxed code
write wherever the Windows group Everyone may write, so p2psandbox refuses to start in that mode when its work root
is writable by Everyone. Other folders that Everyone may write stay reachable from that mode; prefer `vm` where that matters.

- **Codex restricted never gets code from this gateway**, whatever the origin or switch: such a runner is treated
  as having no runner. It is only for commands a person starts on their own computer (IDE, TandemForge).
- `appcontainer` and `codex-elevated` are host runners, so they get code only with `GATEWAY_ACCEPT_HOST_RUNNERS`,
  and public-network or master code only with `GATEWAY_PUBLIC_HOST_CODE`, as before.
- A Windows copy (`{"os": "windows"}`) goes only to a runner whose backend is in the project's list: the gateway's
  `GATEWAY_FLOW_WINDOWS_BACKENDS`, narrowed by the owner's `windows_backends` setting and by `windows.backends` in
  the flow file of main ([files/flow-file.md](../files/flow-file.md)). The list is a preference order: the first
  backend with a free runner wins, and a copy already on an allowed backend stays where it is.
- No allowed backend online is `no_capacity` (503) naming the allowed list; the gateway never falls back to a
  weaker backend. A flow file that is invalid or asks for more than is allowed stops the copy with 422 and the flow
  error code.
- The sync state and `GET .../copies` show `backend`.

### Copies made from a draft (ADR-035 U4a, 2026-11-24)

A copy can be made from a draft line instead of main ([project-drafts.md](project-drafts.md)):

- `POST .../workspace/sync` with `{"draft_id": "<32 hex>"}` (and optionally `"os": "windows"`) copies that draft's
  current files. The view shows `draft_id`, and `version` is then the **draft's** version. A copy request for the
  same kind without `draft_id` moves that slot back to main.
- A collection from such a copy (`POST .../workspace/sync/delta`) commits into the draft, as the draft's next
  version, with the same merge and conflict rules as main. Main is never touched; only promote changes it. The
  body may name `draft_id`; it must be the copy's own draft (`copy_not_from_draft`, 409, otherwise). The delta view
  shows `draft_id`, and its `base_version` and `version` are the draft's.
- `GET /v1/projects/{id}/copies` shows `behind_draft` for a draft copy instead of `behind_main`, and
  `draft_gone: true` once the draft was promoted or deleted. A collection is then refused with `draft_gone` (409)
  before the node uploads anything; copy the project again.

### Keep-list

Each time a node starts a session and sends its capabilities, a node that advertises `prune_v1` gets one signed
`workspace_prune {keep: [...]}` command. `keep` lists every copy this gateway has sent to that node, in any state.
The node deletes every other copy that workspace sync made: folders named `prj-<32 hex>`, their `.meta-…json` files
and hidden `.sync-`/`.old-` leftovers. It never touches other folders under `workspace_root`, such as job
workspaces, and it skips a copy that is being built or dropped at that moment.

This covers what `workspace_drop` cannot reach: a node that was offline when its project was deleted, a node that
held a copy before the project moved, and copies from before a gateway restart (the gateway's copy state is in
memory, so after a restart the list is empty and nodes delete their copies; the next `POST` copies again). The
keep-list is computed under the same lock that starts copies, so a copy being started is always on it. A list longer
than 10000 ids is not sent. A gateway with `GATEWAY_WORKSPACE_SYNC` off sends an empty list, so turning the feature
off removes the copies from nodes as they reattach.

### Bringing changes back

```mermaid
sequenceDiagram
  participant C as Client (editor key)
  participant G as Gateway (API port)
  participant L as Gateway (node port)
  participant N as Go node
  C->>G: POST /v1/projects/{id}/workspace/sync/delta
  G->>G: copy must be ready on a live session, upload grant (random, 15 min), keep only its hash
  G-->>C: 202 {object: workspace.delta, state: pending, base_version}
  L-->>N: signed workspace_delta {workspace_id, version, manifest_sha256, grant, limits}
  N->>N: walk the copy, hash every file, compare with .meta-<id>.json
  loop each new or changed file
    N->>L: POST /v1/node/files (session, grant, X-Content-SHA256, X-P2P-Path)
    L->>L: hash, type allow-list, quota, store with a 1 h expiry
    L-->>N: 200 {file_id}
  end
  N->>L: command_result {changes[path, file_id], deleted[path], manifest_sha256}
  L->>L: check the answer, wait for the malware scan, commit (version check)
  L->>N: workspace_materialize of the new version (the node reuses its own files)
  C->>G: GET /v1/projects/{id}/workspace/sync
  G-->>C: 200 {..., delta: {state: committed, version, added, modified, deleted}}
```

1. The project needs a `ready` copy on a node whose session is still the one the copy was made on, and that node
   must advertise `delta_v1`. One collection runs per project at a time, and no new copy starts while it runs.
2. The node compares the copy's folder with the manifest it saved when it built the copy. A file that is new, or
   whose size or SHA-256 differs, is uploaded; a manifest file that is gone is reported deleted. Empty folders are not
   sent. A link, device or other special entry anywhere in the copy, a name that cannot be sent (control or Windows
   characters, device names, trailing dots or spaces), two names that differ only in case, or a file that is also a
   folder ignoring case stops the collection with `failed_precondition`, before anything is uploaded.
3. Each upload is hashed on the gateway and must match its `X-Content-SHA256` and `Content-Length`; its path must be a
   valid workspace path; its name and content must pass the upload type allow-list
   (`GATEWAY_UPLOAD_ALLOWED_EXTENSIONS`, [upload-sessions.md](upload-sessions.md)); and it must fit the project
   owner's storage quota. A received file is stored for the project with a one-hour expiry until it is committed.
4. The answer is checked: it must name the copy that was sent (workspace, version, manifest digest); every change
   must be a file this collection received, under the path it was uploaded with, used once; every deletion a path of
   the copy; at most 2000 entries; and the copy's manifest with the changes applied must have the tree digest the
   node reports.
5. With a malware scanner configured, the commit waits until every received file is released; a file found infected
   fails the collection (`file_rejected`).
6. The commit, under the project store lock and with the editor's role checked again:
   - the project is still at the copy's version: the changes become the next version;
   - the project has moved on: for each path the node touched, when the gateway already has the node's result there
     it is skipped, when the path is unchanged since the copy the node's change applies on top of the newer version
     (`merged: true`), otherwise the path conflicts. One conflicting path means nothing is committed (`state:
     conflict`, with up to 20 `conflicts`);
   - nothing left to change: `state: unchanged`, no new version.
7. After a commit the gateway copies the new version to the node, which builds it from the files it already has (the
   new and changed files are its own). Received files that were not committed are deleted, and so are the records the
   new version no longer uses (unless a snapshot keeps them).

### Gateway routes (API port, `Authorization: Bearer <api key>`)

| Method | Path | Role | Success | Errors |
|---|---|---|---|---|
| `POST` | `/v1/projects/{id}/workspace/sync` | editor | 202 copy started (`state: pending`); 200 when the current version is already on a live node (nothing is sent). Optional body `{"os": "windows"}`: the copy goes to a node whose sandbox runner the probe confirmed as Windows, and the view shows `"os": "windows"`; without it the copy never goes to a Windows runner | 400 `invalid_request` (a body with another field or value), 403 viewer, 404 no access, 409 `sync_in_progress`, 413 `too_large` (over 10000 files, or a body over 1 KiB), 503 `service_unavailable` (feature off), `no_capacity` (no eligible node; for Windows: no confirmed Windows runner, or still being probed), `busy` (16 copies running, or the node's command queue is full) |
| `GET` | `/v1/projects/{id}/workspace/sync` | viewer | 200 state of the copy, with `delta` once a collection has run; `?os=windows` names the Windows copy | 400 another `os`, 404 no access, 503 feature off |
| `GET` | `/v1/projects/{id}/copies` | viewer | 200 every copy of the project, one per kind (`kind`, `state`, `version`, `behind_main`, `runner_os`, `delta`) | 404 no access, 503 feature off |
| `POST` | `/v1/projects/{id}/workspace/sync/delta` | editor | Optional body `{"os": "windows"}` collects from the Windows copy; `"confirm_flow_change": true` (owner only) allows changes to flow, instruction and check files, otherwise the collection fails with `flow_change_needs_owner` or `flow_change_needs_confirmation` and main stays as it is. 202 collection started (`object: workspace.delta`, `state: pending`) | 403 viewer, 404 no access, 409 `no_copy` (no ready copy), `sync_in_progress`, `delta_in_progress`, `copy_stale` (the node left or restarted), `delta_unsupported` (the node does not advertise `delta_v1` or is no longer approved), 429 `quota_exceeded` (the owner's quota is used up), 503 `service_unavailable`, `busy` |

The 200 answer to `POST` needs the same version and manifest, a node that is still online and approved, and the
same node session the copy was made on. A node that authenticated again may have restarted with an empty folder, so
its copy is sent again (unchanged files are reused).

State object:

| Field | Type | Meaning |
|---|---|---|
| `object` | string | `workspace.sync` |
| `project_id` | string | The project |
| `state` | string | `none` (never copied), `pending`, `ready`, `failed`, or `stale` (was ready, but the node left or restarted since) |
| `peer_id` | string | Node that holds or receives the copy |
| `workspace_id` | string | Folder name on the node, `prj-<project id>` |
| `version` | integer | Workspace version copied |
| `file_count`, `bytes` | integer | Size of that version |
| `started_at`, `finished_at` | integer | Unix seconds (`finished_at` once not pending) |
| `files_fetched`, `files_reused` | integer | Downloaded and reused files (once not pending) |
| `error` | string | Why it failed or is stale (table below) |

| `error` | Meaning |
|---|---|
| `invalid_argument`, `resource_exhausted`, `permission_denied`, `data_loss`, `unavailable`, `aborted`, `internal` | The node refused or failed (codes in section 7) |
| `node_error` | The node answered with a code outside that list (its text is never shown) |
| `manifest_mismatch` | The node reported a different workspace, version, count, size or manifest digest |
| `node_offline` | The node stopped sending heartbeats |
| `node_restarted` | The node authenticated again (a restart loses a running copy) |
| `timeout` | No answer within 15 minutes |
| `gateway_stopping` | The gateway shut down during the copy |

Delta object (`delta` in the `GET` answer, and the `POST …/delta` answer):

| Field | Type | Meaning |
|---|---|---|
| `object` | string | `workspace.delta` |
| `state` | string | `pending`, `committed`, `unchanged`, `conflict` or `failed` |
| `peer_id` | string | Node that holds the copy |
| `base_version` | integer | Version of the copy the changes were made on |
| `version` | integer | Version committed (`committed` only) |
| `merged` | boolean | The changes were applied on top of a newer version (`committed` only) |
| `added`, `modified`, `deleted` | integer | Paths the node reported (once not pending) |
| `bytes` | integer | Bytes received |
| `conflicts` | list of strings | Up to 20 paths changed on both sides (`conflict` only) |
| `started_at`, `finished_at` | integer | Unix seconds |
| `error` | string | Why it failed (table below), or `version_conflict` |

| `error` | Meaning |
|---|---|
| Node codes as above, plus `not_found` (no copy on the node) and `failed_precondition` (an entry that cannot be sent) | The node refused or failed |
| `manifest_mismatch` | The answer names another copy, or its tree digest does not match the changes |
| `invalid_delta` | The answer names a file that was not received, under another path, twice, deletes a path the copy did not have, or has more than 2000 entries |
| `invalid_path`, `file_type_not_allowed`, `too_large`, `too_many_changes`, `quota_exceeded` | The gateway refused an upload (its own reason, shown instead of the node's) |
| `file_rejected`, `scan_timeout` | The malware scanner rejected a file, or did not finish within 15 minutes |
| `path_conflict` | The result would hold two paths that differ only in case, or a file used as a folder |
| `project_limit` | The result would have more than 10000 files |
| `forbidden`, `project_not_found` | The key that started the collection is no longer an editor, or lost access |
| `node_offline`, `node_restarted`, `timeout`, `gateway_stopping`, `internal` | As for a copy |

### Node port route (`GATEWAY_NODE_LISTEN`)

`GET /v1/node/files/{file_id}` with `Authorization: Bearer <session token>` and `X-P2P-Grant: <grant>`.

| Answer | When |
|---|---|
| 200, `application/octet-stream`, `Content-Length`, `X-Content-SHA256`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` | The grant belongs to this node, has not ended and lists this file id |
| 401 | No or unknown session token |
| 403 `forbidden` | Another node's grant, an ended grant, a file id the grant does not list, or more than `3 × files + 16` fetches on one grant |
| 404 `not_found` | Malformed file id or grant, or the file is gone |
| 409 `conflict` | The stored record no longer has the granted size and digest |
| 429 | The per-IP rate limit (`GATEWAY_IP_RATE_RPS`, `GATEWAY_IP_RATE_BURST`), with `Retry-After` |

The write deadline grows with the file size (60 s plus 1 s per 64 KiB), so large files on slow links finish.

`POST /v1/node/files` (changes coming back) with `Authorization: Bearer <session token>`, `X-P2P-Grant: <upload
grant>`, `X-Content-SHA256: <64 hex>`, `X-P2P-Path: <percent-encoded workspace path>` and `Content-Length`.

| Answer | When |
|---|---|
| 200 `{"file_id": "<32 hex>"}` | Stored for the project (expires in one hour unless committed) |
| 400 `invalid_request` | Malformed grant or digest header, an invalid path, or a body shorter than its length |
| 401 | No or unknown session token |
| 403 `forbidden` | Another node's grant, an ended grant, or more than `2 × 2000 + 16` attempts on one grant |
| 409 `conflict` | The body does not match its digest (the file changed while it was sent) |
| 411 `length_required` | No `Content-Length` |
| 413 `too_large` | More than 2000 files, a file over `GATEWAY_UPLOAD_MAX_FILE_BYTES`, or more bytes than the owner's quota allowed when the collection started |
| 415 `unsupported_media_type` | The name or content is not on the upload type allow-list |
| 503 `busy` | The attachment store is full or unavailable; retry |
| 507 `quota_exceeded` | The owner's quota was used up meanwhile |

The read deadline grows with the file size like the write deadline above.

### On the node

1. The command passes the usual envelope checks (NODE-SPEC section 3.1), then the `WORKSPACE` policy (mode not `DISABLED`,
   trusted gateway, origin allowed by the node's mode).
2. The file list is checked again: canonical relative paths, no control characters, no Windows device names or
   trailing dots or spaces, no duplicate paths even ignoring case, no file used as a directory, digests and ids in
   the right format, sizes within the node's limits, and totals that match `total_bytes` and `manifest_sha256`.
3. The node builds the tree in a new hidden folder `.sync-<workspace id>-<random>` under `workspace_root`. A file the
   current copy holds with the same size and digest is copied locally; any other file is downloaded. A download that
   gets 429 or 503 is tried up to 5 times in all, waiting as `Retry-After` says (at most 30 s each).
4. Every file is written with `O_EXCL` and mode 0600, at most the declared size plus one byte is read, and the
   SHA-256 must match the signed one.
5. Only a complete tree is swapped in (old tree moved to `.old-…`, new tree renamed into place, old tree deleted).
   On any error the old copy stays as it was and the hidden folder is removed. The node also writes
   `.meta-<workspace id>.json` (version, manifest, file list) for slice D2.
6. One materialize or drop runs per workspace at a time; a second one answers `aborted`.
7. `workspace_prune` checks every `keep` entry (`prj-` and 32 lower-case hex, at most 10000) before it deletes
   anything; one malformed entry refuses the whole command with `invalid_argument` and deletes nothing. It answers
   `{removed, kept, busy}`.
8. `workspace_delta` takes the copy's sync lock (a second command answers `aborted`), reads `.meta-<id>.json` (at
   most 32 MiB) and refuses with `aborted` when it does not name exactly the signed version and digest. The walk never
   follows links: each entry must be a regular file, and it must still be the same file (same inode, size) when it is
   opened to hash and to upload. The walk uses the node's own limits; `max_changes`, `max_bytes` and
   `max_file_bytes` come from the command, capped by those limits. Uploads that get 429 or 503 are tried up to 5
   times. It answers `{workspace_id, version, base_manifest_sha256, manifest_sha256, files, bytes, changes:[{path,
   file_id}], deleted:[paths]}`; the copy itself is not changed.

### Python node

Code: `P2P-AI-Nodes/Python/p2pnode/workspace.py` (`Manager`: materialize, drop, prune, snapshot, delta), `node.py`
(dispatch, the `WORKSPACE` policy gate, downloads and delta uploads with the session token and the grant,
capabilities), `httpx.py` (`upload`), `config.py`
(`workspace_root`, `workspace_max_bytes`). Tests: `tests/test_workspace.py`, the two `test_workspace_*` tests in
`tests/test_sandbox.py`. Added 2026-11-17 for TandemForge (ADR-028 phase 5b), whose embedded node keeps copies only
when its user turns this on.

- **Off by default** in the Python node. (The Go node keeps copies by default, in a folder below the temporary folder; since
  2026-12-26 `"workspace_root": ""` switches them off there too. `mcp_host` needs a folder.) Without `workspace_root` the node lists no `workspace` capability and no `workspace_v1`, answers
  the commands `unknown_op`, and refuses a `run_job` or `session_open` with a `workspace` (`failed_precondition`).
- **Same steps as the Go node** (1 to 7 above): the same path rules, totals, staging folder, swap, `.meta-<id>.json`,
  per-copy lock, retries and status mapping, and the same built-in limits.
- **Total cap.** A materialize that would bring all copies together over `workspace_max_bytes` answers
  `resource_exhausted`; the copy being replaced counts at its new size only.
- **Snapshots** (`workspace_v1`): for a `run_job` or `session_open` with a signed `workspace`, the node reads the copy
  without following links, refuses anything but folders and regular files and any file that changed while read, checks
  the signed `max_files` and `max_bytes` before reading content, and passes the files as `workspace_files` (base64, in
  path order) next to the unchanged envelope. The copy itself is never written. A missing copy answers `not_found`
  and nothing reaches the runner.
- **Bringing changes back** (`delta_v1`, 2026-11-17): `workspace_delta` works as on the Go node (section "Bringing
  changes back"): only the signed version and digest of a copy whose manifest the node saved (`entries` in
  `.meta-<id>.json`; a copy made before this change is refused as `not_found` until it is copied again), a walk that
  never follows links and refuses special files, names that are not portable and case-only duplicates, the command's
  limits capped by the node's, each changed file re-read as the same file and re-hashed before it is sent to
  `POST /v1/node/files` (grant, `X-Content-SHA256`, percent-encoded `X-P2P-Path`), and the Go node's status mapping.
- **Result shape fixed (2026-11-17).** Workspace results now go at the top level of the command result, as the Go node
  sends them. Before, they were nested under `result`, and a real Go gateway refused every copy from a Python node as
  `manifest_mismatch`. The mock gateway in the unit tests had accepted the nested shape; the real-stack check
  `scripts/python_node_delta_e2e.py` ([command](../commands/python-node-delta-e2e.md)) found it.
- **Workspace tools** (`tools_v1`, 2026-11-17): `workspace_tool` runs the same pinned fs-workspace toolkit under
  Node.js 22.13+ as the Go node; see [node-workspace-tools.md](node-workspace-tools.md), section "Python node".
- **Not implemented:** `archive_*`.

## 3. How it is secure

Threat model (STRIDE) and controls:

| Threat | Control | Standard |
|---|---|---|
| Information disclosure: project files reach a machine the operator did not choose | Off by default; only approved (when approval is on), online nodes that advertise the feature; editors only can start a copy | CISA Secure by Design defaults, NIST AC-3, AC-6, OWASP API1/API5 |
| Elevation: one node reads files of another project or another node's copy | A grant is random (256 bits), names one peer, one project's records and the exact file ids of one command, ends with the copy or after 15 minutes, and only its SHA-256 is stored | CWE-639, CWE-613, NIST AC-6, IA-5 |
| Spoofing: something other than the node uses a grant | The fetch also needs the node's live session token | CWE-306, NIST IA-2 |
| Tampering in transit or at rest | Sizes and digests travel in the Ed25519-signed command; the node checks every byte; the gateway checks the stored record before sending and compares the node's manifest digest after | NIST SI-7, CWE-345, CWE-354 |
| Tampering on the node: path tricks in names | Paths re-validated on the node (defense in depth); tree built in a folder no command can address; `O_EXCL` 0600 files | CWE-22, CWE-41, CWE-59, CWE-67, CWE-178, CWE-732 |
| Denial of service | Per-node limits checked on both sides; reads capped at the declared size plus one byte; at most 10000 files per command, 16 copies per gateway, one per project; fetches per grant capped; per-IP rate limit | CWE-400, CWE-770, NIST SC-5 |
| Repudiation | Starts, results and refused fetches are logged with key id, project id, peer id and counts, never file names or contents | NIST AU-2, AU-3, CWE-532 |
| Information disclosure through errors | Node error text is dropped; users see only codes from a fixed list | CWE-209 |
| Information left behind: copies of deleted or moved projects on nodes that were away | Keep-list on every new node session; drop sent to the old node when a project moves; only names workspace sync creates are deleted, a malformed list deletes nothing | NIST SI-12, CWE-459 |
| Stale state: a copy reported as present after the node lost it | A copy is tied to the node session; a restart makes it `stale` and the next request copies again | NIST SI-7 |
| Workspace commands bypassing policy | Every `workspace_*` and `archive_*` command now goes through the `WORKSPACE` policy decision (before this change they skipped it) | NIST AC-3 |
| Tampering: a node writes into another project, or adds files it did not upload | An upload grant names one peer and one project, ends with the collection, caps files, bytes and attempts; the answer may only name files received under that grant, under their upload paths; deletions only of paths in the copy; the tree digest must match | CWE-639, CWE-345, NIST AC-6, SI-7 |
| Tampering: a changed file is overwritten silently | Commit only on the copy's version, or on paths unchanged since the copy; one conflicting path commits nothing | CWE-362 |
| Malicious content from a node | Same type allow-list (name and content sniffing) and malware scan as user uploads; committed only once released | NIST SI-3, CWE-434 |
| Tampering on the node: links in the copy pointing outside it | Links and special files stop the collection; files re-checked to be the same file when opened | CWE-59, CWE-367 |
| Denial of service: a node fills the gateway's disk | Room reserved per upload against the grant and the owner's quota; 2000 entries per collection; body read up to its declared length | CWE-400, CWE-770 |
| Information left behind: received files that are never committed | Stored with a one-hour expiry until committed; deleted on any failure, on a conflict, and when the project is deleted | NIST SI-12, CWE-459 |
| Elevation: an editor demoted while a collection runs | The role is checked again at commit time | NIST AC-3 |

Following these controls does not by itself make a deployment compliant with any standard; that needs an assessment.

## 4. How to use it

### Gateway configuration

| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_WORKSPACE_SYNC` | boolean | `false` | `1`, `true`, `yes`, `on` turn it on (any case); anything else is off | no | Lets editors copy project files to attached Go nodes. Needs `GATEWAY_NODE_LISTEN`; the gateway refuses to start otherwise. Keep it off unless the nodes are trusted with the files; turn on `GATEWAY_NODE_REQUIRE_APPROVAL` when nodes belong to other people. |

Related settings: `GATEWAY_NODE_LISTEN`, `GATEWAY_NODE_REQUIRE_APPROVAL` ([node-approval.md](node-approval.md)),
`GATEWAY_HEARTBEAT_TIMEOUT_SEC` (default 30), `GATEWAY_IP_RATE_RPS` and `GATEWAY_IP_RATE_BURST` (default 20 and 40),
`GATEWAY_WORKSPACE_DIR` ([projects-and-workspaces.md](projects-and-workspaces.md)). The Compose files do not set
`GATEWAY_WORKSPACE_SYNC`; add it to the gateway's `environment` to use it there.

### Node configuration

The Go node needs nothing new. `workspace_root` in `node.json` (string, absolute path, default
`<temp dir>/p2pnode-workspaces`, created with mode 0700) is where copies go. In the Docker images the default is on
the `/tmp` tmpfs, so copies disappear when the container restarts; the gateway then reports `stale` and copies again.
Node limits are the built-in workspace limits: 5000 files, 512 MiB per workspace, 32 MiB per file.

The Python node takes copies only when `workspace_root` is set (absolute path; empty, the default, keeps copies off).
`workspace_max_bytes` (default 2147483648 = 2 GiB, 1 MiB to 1 TiB) caps all copies together:

```json
{ "workspace_root": "/var/lib/p2pnode/workspaces", "workspace_max_bytes": 2147483648 }
```

### Copy a project to a node

```bash
# Placeholders: $GW is the gateway API URL, $KEY an editor's API key, $P a project id.
curl -sS -H "Authorization: Bearer $KEY" -X POST "$GW/v1/projects/$P/workspace/sync"
# 202 {"object":"workspace.sync","state":"pending","peer_id":"…","workspace_id":"prj-…","version":3,…}

# Poll until it is not pending.
curl -sS -H "Authorization: Bearer $KEY" "$GW/v1/projects/$P/workspace/sync"
# 200 {"state":"ready","version":3,"file_count":2,"bytes":36,"files_fetched":2,"files_reused":0,…}

# Asking again for the same version answers at once and sends nothing.
curl -sS -H "Authorization: Bearer $KEY" -X POST "$GW/v1/projects/$P/workspace/sync"
# 200 {"state":"ready",…}
```

After a new commit, the same `POST` copies the new version; unchanged files are reused (`files_reused`).

Copy to the Windows VM of the all-in-one volunteer stack's "with Windows" release instead
([volunteer-windows-vm.md](volunteer-windows-vm.md)). Only `run_command` and the process tools run there; the other
sandbox tools run Linux commands and answer 409 `tool_unavailable` on a Windows copy. A later `POST` without the body
makes or refreshes the default copy and leaves the Windows copy where it is (one copy per kind, above).

```bash
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
     -X POST "$GW/v1/projects/$P/workspace/sync" -d '{"os": "windows"}'
# 202 {"object":"workspace.sync","state":"pending","os":"windows",…}
```

Bring the copy's changes back:

```bash
curl -sS -H "Authorization: Bearer $KEY" -X POST "$GW/v1/projects/$P/workspace/sync/delta"
# 202 {"object":"workspace.delta","state":"pending","base_version":3,"peer_id":"…",…}

curl -sS -H "Authorization: Bearer $KEY" "$GW/v1/projects/$P/workspace/sync"
# 200 {"state":"pending",…,"delta":{"state":"committed","version":4,"merged":false,"added":1,"modified":2,"deleted":0,…}}
# (the copy itself is being moved to version 4; it is "ready" again shortly)

# When someone committed to the same paths meanwhile:
# "delta":{"state":"conflict","error":"version_conflict","conflicts":["src/main.go"],…}
```

A conflict leaves the node's copy as it is. To keep the node's version, make the conflicting paths on the gateway
equal to the copy's version again (for example restore a snapshot of that version, which agent runs will take
before they start) and collect again; to drop the node's changes, copy the project again. Deleting the
project (`DELETE /v1/projects/{id}`, or the operator purge in
[retention-and-data-deletion.md](retention-and-data-deletion.md)) sends `workspace_drop` to the node that holds the
copy. A node that was offline then deletes it when it next attaches.

### Local check with the real binaries

The gateway with `GATEWAY_NODE_LISTEN=127.0.0.1:18190`, `GATEWAY_WORKSPACE_SYNC=true`, `GATEWAY_ENROLL_TOKEN`,
`GATEWAY_NODE_KEY_FILE` and `GATEWAY_NODE_PUBKEY_FILE`, and a Go node whose `node.json` has `gateway_url`
`http://127.0.0.1:18190`, `gateway_public_key_hex` from the pubkey file, `enroll_token_file` and `workspace_root`.
Then the commands above; the node's copy is at `<workspace_root>/prj-<project id>/` with files in mode 0600. To see
the keep-list, copy two projects, restart the gateway with the same `GATEWAY_STATE_FILE` and node key file, and watch
the node log `workspace sync: prune removed 2 copy(ies)` once it reattaches.

## 5. Dependencies

Go standard library only, in both the gateway and the node (`crypto/sha256`, `net/http`, `os`, `regexp`). No module
was added; both `go.mod` files are unchanged. CVE status: no new third-party code. The Go toolchain itself should be
checked with `govulncheck ./...` in `P2P-AI-Gateways/Go` and `P2P-AI-Nodes/Go`; that check could not run in the cloud
session (vuln.go.dev is not reachable there) and was not performed for this change.

## 6. Limitations and known risks

- **Go node, and the Python node in part.** The Python node (since 2026-11-17) takes copies, sends snapshots and brings
  changes back (`delta_v1`), and since 2026-11-17 runs the workspace tools (`tools_v1`) when `mcp_host` is on and
  Node.js 22.13+ is present. The Rust, TypeScript and C++ nodes do not
  advertise `sync_v1`, so they are never chosen.
- **Windows copies** (2026-11-12) need a runner whose probe confirmed Windows; on them only `run_command` and the
  process tools of the sandbox run, while the node's own file tools work as on Linux. A copy refreshed after a delta
  stays on Windows.
- **Copies on nodes that stay attached.** A node that stays attached but stops being eligible (for example its
  approval is revoked) keeps its copy until the project moves to another node or it starts a new session. A node
  operator can delete `prj-*` folders and `.meta-*.json` files under `workspace_root` at any time; the gateway copies
  again when needed.
- **State is in gateway memory.** A gateway restart forgets copy state, so reattaching nodes delete their copies
  (keep-list) and the next `POST` downloads every file again. With several replicas, each replica knows only the
  copies it started; a node that moves to another replica deletes copies the first one made.
- **Collect when nothing writes to the copy.** A change made after the node walked the folder is either refused (the
  upload's digest no longer matches, `aborted`) or lost when the new version is copied back after the commit. Agent
  runs with write tools (slice E2) change the copy the same way: run the delta after the run has finished. A `workspace_write` to the folder while a copy runs is also lost
  when the new tree is swapped in.
- **Conflicts are resolved by hand.** The merge works per path; two changes to the same file are a conflict, never
  merged line by line.
- **What can come back.** At most 2000 changed plus deleted paths per collection; only names and contents on the
  upload type allow-list (a file without an allowed extension, such as `Makefile`, stops the collection with
  `file_type_not_allowed`); no empty folders and no links.
- **A crash between keeping and committing.** Received files lose their expiry just before the commit, so a gateway
  crash at that moment can leave unreferenced records (counted in the owner's quota) until an operator purge; it
  never deletes committed content.
- **Rate limit.** File fetches share the per-IP rate limit (20 requests per second by default) with heartbeats, so a
  workspace of thousands of small files takes minutes. The node retries on 429.
- **The node operator can read the files.** That is inherent in running work on someone else's machine: enable this
  only for nodes you trust with the data, and use node approval.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| 503 `service_unavailable` | `GATEWAY_WORKSPACE_SYNC` is off | Set it to `true` (needs `GATEWAY_NODE_LISTEN`) |
| Gateway exits: `GATEWAY_WORKSPACE_SYNC needs GATEWAY_NODE_LISTEN` | Sync on without the node port | Set `GATEWAY_NODE_LISTEN`, or turn sync off |
| 409 `tool_in_progress` on a copy or a delta | A workspace tool call on the copy is running ([node-workspace-tools.md](node-workspace-tools.md#calling-tools-through-the-gateway)) | Retry when it has finished |
| 503 `no_capacity` | No attached, approved, online Go node whose limits fit | Check `GET /v1/admin/nodes/attached`; approve the node; split very large projects |
| 409 `sync_in_progress` | A copy of this project is running | Poll `GET …/workspace/sync` |
| `failed`, `data_loss` | A downloaded file did not match its digest | Retry; if it repeats, check the gateway's `GATEWAY_ATTACHMENT_DIR` disk |
| `failed`, `aborted` | The project changed during the copy (409/404 on a fetch), or another copy of the same workspace was running on the node | Retry |
| `failed`, `permission_denied` | The node's policy refused (`DISABLED` mode, untrusted gateway, or an origin its mode does not allow), or the gateway refused a fetch | Check the node's `mode` and `gateway_id` |
| `failed`, `resource_exhausted` | The project is larger than the node allows | Use a node with larger limits |
| `failed`, `unavailable` | The node could not reach the gateway's node port, or its session expired | Check connectivity; retry |
| `stale`, `node_restarted` | The node restarted after the copy | `POST` again |
| Node log `workspace sync: prune removed N copy(ies)` after a gateway restart | Expected: the restarted gateway lists no copies | `POST` again for the projects you need on the node |
| Gateway log `keep-list for peer … not sent` | More than 10000 copies on one node | Delete unused projects; the node keeps all copies until then |
| Node log `workspace sync: workspace … copied but its manifest was not saved` | Disk full or read-only `workspace_root` | Free space; the copy itself is in place |
| 409 `no_copy` or `copy_stale` on `POST …/delta` | No ready copy on a live node session | `POST …/workspace/sync`, make the changes, then collect |
| 409 `delta_unsupported` | The node that holds the copy is an older Go node or another language | Update the Go node |
| `delta` `failed`, `not_found` | The node has no copy or no `.meta-…json` for it (deleted by hand) | Copy again |
| `delta` `failed`, `failed_precondition` | A link, special file or name that cannot be sent in the copy | Remove it on the node; the node log does not name it, so look for links and unusual names under `prj-<id>` |
| `delta` `failed`, `file_type_not_allowed` | A new or changed file's extension or content is not on the allow-list, or an Office or OpenDocument file failed the whole-file check (macros, OLE objects, external content, wrong type for its extension; [upload-sessions.md](upload-sessions.md#office-and-opendocument-files)) | Rename or remove it, or extend `GATEWAY_UPLOAD_ALLOWED_EXTENSIONS` if the type is safe; the whole delta is refused, so remove the file from the copy and run the delta again |
| `delta` `failed`, `too_large` or `quota_exceeded` | A file over the upload size limit, or the owner's quota | Delete files or raise `GATEWAY_UPLOAD_OWNER_QUOTA_BYTES` |
| `delta` `failed`, `aborted` | A file changed while it was sent, or the copy was busy | Collect again once nothing writes to it |
| `delta` `conflict` | Someone committed to the same paths since the copy | See "Bring the copy's changes back" above |

## 8. Test evidence

- Python node delta (`delta_v1`) and the result-shape fix (2026-11-17), cloud:
  [real Go gateway, 14 passed, 0 failed](../../HistoryTest/runs/2026-11-17_084353Z_node-python_24eb9fd/RUN.md) (copy, edit on the node,
  delta committed with the edit, the new file and the deletion, copy back, a second delta unchanged);
  [Python node suite, 923 passed, 9 skipped](../../HistoryTest/runs/2026-11-17_084400Z_node-python_24eb9fd/RUN.md);
  [Bandit and Semgrep, triaged](../../HistoryTest/runs/2026-11-17_084638Z_node-python_24eb9fd/RUN.md).
- Python node copies and snapshots (2026-11-17), cloud:
  [HistoryTest/runs/2026-11-17_042949Z_node-python_9465a2d](../../HistoryTest/runs/2026-11-17_042949Z_node-python_9465a2d/RUN.md), **pass**: the full Python node suite, 907 passed,
  7 skipped (existing platform skips), including `tests/test_workspace.py` and the node tests in `tests/test_sandbox.py`.

The copy and delta routes were built before the `HistoryTest/` archive began (2026-11-11); their evidence is in their pull
requests. Runs since then:

- Windows copies (`{"os": "windows"}`, 2026-11-12), cloud, on main:
  [HistoryTest/runs/2026-11-12_195338Z_gateway-windows-copies_d8058fb](../../HistoryTest/runs/2026-11-12_195338Z_gateway-windows-copies_d8058fb/RUN.md), **pass**: the body's allow-list, placement only on a
  confirmed Windows runner, a copy without it never there, the refresh after a delta stays on Windows, and a mutation
  for each rule.
