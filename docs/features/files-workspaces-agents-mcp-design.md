# Design record: files, artifacts, workspaces, agent runs and MCP (Go gateway and node)

Status: accepted 2026-11-08. Scope: [MASTER-TODO.md](../MASTER-TODO.md) section 4, following
[GO_FILE_AGENT_HERMES_API.md](../GO_FILE_AGENT_HERMES_API.md) sections 4 to 16 and the MCP toolkits in
[platform-roadmap.md](../platform-roadmap.md) section 7. This page records the decisions and the order of the
work; each delivered slice gets its own feature page (the first is [upload-sessions.md](upload-sessions.md)).

## 1. Context

The Go gateway already had a small owner-scoped file store (`POST/GET/DELETE /v1/files`, files up to
`GATEWAY_MAX_ATTACHMENT_BYTES`, default 8 MiB, buffered in memory) and workspace metadata records
(`/v1/workspaces`). Chat requests can reference stored files, which the gateway gzips and sends to the node.
The Go node has a workspace manager with traversal and ZIP-bomb defenses, but nothing on the gateway drives it.

Missing: large and resumable uploads, quotas, type checking, quarantine and scanning, artifacts produced by jobs,
ZIP export, durable project workspaces, agent runs with approvals, and the MCP tool host. The other gateway thread
("Complete gateway API routes") edits the same Go package, so this work lives in new files and a new package and
touches shared files (`server.go`, `config.go`) only to register routes and settings.

## 2. Decisions

### D1. Storage: filesystem blobs behind small interfaces, one replica for now

Blobs are files named by random 128-bit ids under `GATEWAY_ATTACHMENT_DIR`, with a JSON index written atomically
(temp file and rename, mode 0600). This matches the existing store, needs no new dependency, and works on the
current Docker volume. Upload staging lives under the same volume (`<attachment dir>/staging`) so finalizing a file
is a rename, not a copy.

Consequence: files are per replica. A multi-replica deployment needs shared storage first; an object-store backend
(S3-compatible, or PostgreSQL metadata plus object storage) is a later slice behind the same method set
(`AddFile`, `ContentPath`, `Delete`, `UsedBytes`). Redis is never used for file bytes (spec section 13).

### D2. Owner is the API key; projects come with the workspace slice

Every file, upload session and (later) artifact is owned by the authenticated API key id, and every route checks it.
Another key's id answers 404, the same as a missing id (OWASP API1, CWE-639). Project-level sharing arrives with
D6, where a project record lists the keys allowed to use it. Per-user keys for the web app are tracked separately
(MASTER-TODO section 7); until then the web app's service key is the owner of everything the web app uploads.

### D3. Upload protocol: server-chosen fixed parts, digests required

`POST /v1/uploads` declares name, size and SHA-256; the gateway answers with a fixed part size and part count.
Each part is a raw `PUT` with its own SHA-256 header and must be exactly its expected size. Completion re-reads the
parts, checks size and digest of the whole file and the type policy, then stores the file. This keeps every write
bounded and verifiable, makes retries idempotent (same part, same digest) and makes conflicting writes an error.
We did not adopt tus or the S3 multipart protocol: either would add a dependency or a much larger surface for the
same guarantees. The routes are the ones in spec section 4.

### D4. File types: allow-list of extensions bound to content sniffing

A built-in table maps each allowed extension to the type that content sniffing must report (text and source files,
PDF, PNG, JPEG, GIF, WebP, ZIP, and since slice H2 docx, xlsx, pptx, odt, ods, odp). Configuration can only narrow
it. HTML, SVG, XML and macro-enabled or legacy Office formats are excluded: downloads are always attachments with
`nosniff`, but active content is left out entirely in case a future client renders a file inline (CWE-79,
CWE-434). The six document types pass only a whole-file ZIP structure check that proves the type and refuses
macros, ActiveX, OLE objects and external content other than hyperlinks (slice H2,
[upload-sessions.md](upload-sessions.md#office-and-opendocument-files)); `Policy.Check`, which sees only the first
bytes, refuses them, so no route can store one unchecked.

### D5. Quarantine and scanning: optional clamd, fail closed

With `GATEWAY_SCAN_CLAMD_ADDR` set, new files are stored `quarantined` and are only served or sent to a node after
clamd reports them clean. Infected files are rejected and their bytes deleted. Scanner errors keep the file
quarantined and it is scanned again at the next start. Without a scanner, files are `available` and marked
`not_scanned`, so clients and operators can see the difference. The clamd client is ~100 lines over the documented
INSTREAM protocol, so no ClamAV library is added.

### D6. Artifacts and ZIP export (next slice)

Artifacts are records in the same store with `source=generated` and provenance (`job_id`, `run_id`, node peer id,
model digest). Nodes return artifacts through the existing signed result path as hash-verified uploads, bounded by
the same quotas. `GET /v1/jobs/{id}/files`, `GET /v1/artifacts/{id}` and `GET/HEAD /v1/artifacts/{id}/download`
reuse the hardened download (Range, ETag, attachment disposition, sandbox CSP). `POST /v1/exports` (selected file
ids; `POST /v1/projects/{id}/exports` for a project's workspace or snapshot) builds a ZIP on the gateway with `archive/zip`: entries come from file records, never from filesystem walks, so
symlinks and host paths cannot enter, and entry count and total size are capped. The web app gets a download
button that streams through its own server route (the browser never holds a gateway key).

### D7. Projects and workspaces

The gateway is authoritative: a project has a manifest (path to file id and digest, version number) and immutable
snapshots stored as blobs. A job gets a signed, expiring workspace command naming the manifest version and the
file ids it may read. The node materializes them into a fresh job directory using its existing safe path code and
returns a delta; the gateway commits the delta only if the base version still matches (optimistic locking, no
silent overwrite). As built in slice D2b, "matches" is judged per path: when the project has moved on, the delta is
applied on top of the newer version only if none of the paths it touches changed since the copy; one path changed
on both sides commits nothing and is reported as a conflict. Node loss means the run resumes from the last
committed version on another eligible node.
Node affinity (prefer the node that already has the snapshot cached) is a scheduler hint, not a requirement.

### D8. Signed gateway-to-node commands

Workspace, archive and artifact commands use the Ed25519 node-command key the gateway already holds for attached
nodes (`GATEWAY_NODE_KEY_FILE`), with expiry, a nonce and a job binding, verified by the node the same way as
inference commands. File references inside a command carry digest and byte cap, so a node can refuse anything that
does not match before writing it.

### D9. Durable agent runs

A run is a record plus a bounded append-only event log (JSON lines, one file per run, sequence numbers). Event types
follow spec section 9. `GET /v1/agents/runs/{id}/events` is SSE with `Last-Event-ID` replay. Cancellation and
deadlines propagate to the node job. A tool call proposed by the model is checked against the run's tool policy;
writes, deletes and anything outside the workspace wait for `POST /v1/agents/runs/{id}/approvals`. Logs and events
never contain prompts, file contents or secrets.

As built (slice E1, 2026-11-08, [agent-runs.md](agent-runs.md)): the Go gateway runs the loop itself (model call,
tool calls, results back to the model) in a goroutine per run, off unless `GATEWAY_AGENT_RUNS`. Records
(`run_<32 hex>.json`, replaced atomically) and event logs (`.events`, JSON lines, at most 1024 events of 4 KiB) live
under `GATEWAY_WORKSPACE_DIR/agent-runs/`, owner-only. The prompt and tool results stay in memory, so a run cannot
survive a restart: an active run is marked `failed` with `gateway_restarted` at start. E1 allows only the host read
tools (`list_files`, `stat_file`, `read_file`, `search_text`), checked when the run is created and again before each
call; approvals came with slice E2 (below). Each model call reuses the chat-completion path (model
allow-list, output cap, concurrency slots, routing, a job id, token accounting), and each tool call reuses the F2
runner. Before every step and every tool call the key is looked up again, its project role re-checked, and its rate
limit and quota applied. Tool results reach the model wrapped as `{"untrusted": true, ...}` behind a gateway system
note. Cancellation, the deadline and gateway shutdown cancel the run's context, which cancels a waiting node job.

As built (slice E2, 2026-11-09): a run may name the write tools (`write_file`, `make_directory`, `move_path`,
`delete_path`) when its key is an editor or the owner. Every write call the model proposes is checked like any call,
then waits: event `tool.approval_required`, `pending_approval` on the run, and `GET /v1/agents/runs/{id}/approvals`
shows the run's key the exact arguments and their SHA-256. `POST …/approvals` with `approve` must repeat that
digest, so a stale or swapped view cannot approve another call; `reject` and expiry (`approval_timeout_s`, default
half of the run's time, at most 600 s) go back to the model as tool errors. Only the run's own key decides (admins can cancel, not approve). The key,
its access and its editor role are checked before asking and again after the approval. Arguments stay in memory;
records keep only the approval's id, tool, step and times. There is no rule to approve writes automatically yet.

As built (slice E3, 2026-11-09, [agent-runs.md](agent-runs.md#artifacts)): a run that may use `write_file` keeps
what it writes as artifacts (D6), unless started with `"keep_artifacts": false`. After an approved `write_file`
succeeds, the gateway compares the node's answer with the bytes it sent (path, length, SHA-256) and only then stores
those bytes through `registerArtifact`: owned by the run's key, `job_id` = run id, the node's peer id and the run's
model as provenance, and the same type allow-list, size cap, quota, scan and retention as any artifact. A rewrite of
the same path replaces the artifact (one per path, at most 64 per run); the record lists ids and workspace paths, the
events `artifact.created` and the call's `artifact_id` or `artifact_skipped`. `GET /v1/agents/runs/{id}/artifacts`
(the run's key only) and `GET /v1/jobs/{run id}/files` list them. The gateway keeps its own copy of the bytes rather
than fetching the file from the node, because it already holds them and a second transfer would add a path to check;
the delta stays the way changes reach the project.

### D10. MCP host on the node, remote MCP endpoint on the gateway

The Go node supervises a separate Node.js MCP host process: pinned runtime and lockfile, no network, a minimal
environment without secrets, its own low-privilege user, stdio JSON-RPC over a private pipe, per-tool timeouts and
output caps, restart on crash. Its tool manifest is fixed and versioned; the first toolkit is `fs-workspace`
(list, stat, read range, write atomically, search, ZIP inspect/extract/create) confined to the job workspace through
the Go node's path checks. `exec-sandbox` (platform-roadmap section 7) is opt-in and builds on the sandbox runner, which exists since 2026-11-08 ([sandbox-runner.md](sandbox-runner.md)): its tools become signed `run_job` commands.
The gateway exposes an authenticated remote MCP endpoint (Streamable HTTP) for Hermes and other clients; a session is
bound to one key, one project and the tools that key may use, and each call becomes a signed node command. Nodes are
never exposed to MCP clients directly.

As built (slice F1, 2026-11-08, [node-workspace-tools.md](node-workspace-tools.md)): the toolkit is a Node.js MCP
server with no npm packages, embedded in the Go node binary and written 0400 into a fresh folder at start; its tool
manifest hash is pinned in `toolkits.go`. Instead of a separate user (which needs root), the process runs under the
Node.js 22.13+ permission model (reads only its own folder and `workspace_root`, writes only `workspace_root`, no
child processes, workers or add-ons), with a two-variable environment and, on Linux, an empty network namespace when
the kernel allows it. The Go node checks every path argument with the workspace-sync rules before forwarding; the
toolkit checks again and never follows links. The workspace of a call travels in MCP request metadata
(`_meta["p2p-ai/workspace_id"]`), never in the model's arguments. Eight tools: list, stat, read range, literal
search, atomic write, mkdir, move, delete; ZIP tools stay with the Go node's existing `archive_*` commands for now.
Because the permission model blocks child processes, `exec-sandbox` and `git` will not run under this launcher: the
roadmap thread will run them through the sandbox runner as a second toolkit kind behind the same gateway route (F2).

As built (slice F2, 2026-11-08): `GET /v1/projects/{id}/workspace/tools` and
`POST /v1/projects/{id}/workspace/tools/{tool}` on the Go gateway (off unless `GATEWAY_WORKSPACE_TOOLS`, which needs
`GATEWAY_WORKSPACE_SYNC`). The gateway keeps its own tool table (name, toolkit, kind, write or read, path
arguments); the project role is checked against it (viewers read tools, editors write tools), never against what a
node reports. Each kind has a runner: `host` sends the signed `workspace_tool` to the node holding the project's
ready copy and waits for its answer; `sandbox` has no runner yet and answers 501 until the sandbox runner registers
one (registered since platform roadmap phase 5: `run_command`, `run_tests`, `git_status`, `git_diff`, `git_log`
on a snapshot of the copy, [sandbox-workspace-tools.md](sandbox-workspace-tools.md)). One call per project at a
time, excluded with copies and deltas of the same project. The node, not the tool
call, still holds the changes until a delta brings them back. The Hermes MCP endpoint (slice G) will call these
runners.

As built (slice F3, 2026-11-08): `deploy/Dockerfile.node.go` copies the static Go node onto the official
`node:22-alpine` image (Node.js 22.23.4, Alpine 3.24.4), pinned by digest, with npm, npx, corepack, yarn, the
base image's entrypoint script and its `node` account removed. One image serves both cases: the tool host stays off
until `P2P_NODE_MCP_NODE_PATH=/usr/local/bin/node`. The Compose files pass `P2P_NODE_MCP_NODE_PATH`,
`P2P_NODE_MCP_READ_ONLY`, `GATEWAY_WORKSPACE_SYNC` and `GATEWAY_WORKSPACE_TOOLS` through from `.env`. The image
grows from about 30 MB to about 250 MB, and its capability record now lists the Node.js runtime.

### D11. Remote MCP endpoint (slice G, as built 2026-11-09)

[remote-mcp-endpoint.md](remote-mcp-endpoint.md). `POST` and `DELETE /v1/projects/{id}/mcp` on the Go gateway, off
unless `GATEWAY_MCP_ENDPOINT` (needs `GATEWAY_WORKSPACE_TOOLS`). Choices:

- **The project is in the URL and the permission set is chosen at connect time.** A session is bound to the key,
  the project of its URL and `access` (`read` by default, `write` with `?access=write`, which needs the editor role).
  MCP clients such as Hermes configure one URL per server, so one server entry is one project with one permission
  set, and a read-only entry cannot reach write tools even if the model asks.
- **Tools only, JSON answers only.** `initialize`, `ping`, `tools/list`, `tools/call` and two notifications; no
  resources, prompts, sampling, elicitation or event streams (`GET` answers 405). Each call goes through the F2
  runner (`execWorkspaceTool`), so the tool route and the MCP endpoint cannot drift apart.
- **No gateway approval step for MCP writes.** An MCP call is synchronous and the client already owns the
  conversation with its user; the gateway marks every write tool `destructiveHint` and keeps sessions read-only by
  default. Agent runs, where the gateway drives the model, keep their approvals (E2).
- **Sessions in memory, bounded.** 8 per key (least recently used ends), 256 per gateway, 30 min idle, 12 h total.
  A lost session is a 404 and the client initializes again, as the transport specifies; no session state is
  written to disk.
- **No OAuth for now.** Clients send a gateway API key as a bearer header; the MCP authorization flow is left for
  later.

### D12. Text extraction and search in the node's toolkit (slice H2, as built 2026-11-09)

[text-extraction-and-search.md](text-extraction-and-search.md). `fs-workspace` 1.1.0 adds `find_files`,
`file_info`, `extract_text` and `include_documents` in `search_text`. Choices:

- **On the node, inside the toolkit.** The files are on the node copy, and the toolkit already runs under the
  Node.js permission model with a bounded heap, no network and no child processes. Parsing hostile documents there
  keeps it off the gateway and inside the sandbox that the other tools have. Documents are parsed one at a time.
- **Own parsers, no packages.** A ZIP reader on `node:zlib`, a small XML scanner and one handler per format, rather
  than npm packages: the toolkit stays dependency-free (no supply chain to pin and patch) and every limit is visible
  in a few hundred lines. The cost is new code without outside review, covered by mutation fuzz tests for now.
- **Explicit formats and codes.** Text, HTML, docx, xlsx, pptx, odt, ods, odp. PDF, legacy Office, EPUB, RTF and
  images are detected but answer `unsupported_format`; encrypted documents `encrypted`; damage `invalid_format`.
  Nothing is guessed from the file name alone.
- **No DTDs.** Office and OpenDocument parts never need one, so any `<!DOCTYPE` or `<!ENTITY` refuses the document
  (no XXE, no entity expansion).
- **Literal search, wildcard file patterns.** No regular expressions from users or models (ReDoS); patterns use a
  linear wildcard matcher.
- **Offsets for citations.** `extract_text` returns the SHA-256 of the bytes it read and character offsets with the
  sheet or slide, and document hits in `search_text` carry the same offsets, so a model can cite and reopen a place.
- **Mixed node versions.** The gateway's tool table lists the new tools; a copy on a 1.0.0 node marks them
  unavailable and refuses calls with `tool_unavailable` before the node sees them.

## 3. Delivery order

| Slice | Content | State |
|---|---|---|
| A | Upload sessions, quotas, part and file digests, type allow-list, quarantine with optional clamd, Range/HEAD/ETag downloads | done, PR #48 ([upload-sessions.md](upload-sessions.md)) |
| B | Artifact registry, job artifact listing, ZIP export with checksum manifest, export expiry ([artifacts-and-exports.md](artifacts-and-exports.md)) | done, PR #57 (web download button moved after per-user web keys) |
| C | Projects, manifests, snapshots, restore, project ACLs, project export, session records ([projects-and-workspaces.md](projects-and-workspaces.md)) | done, PR #67 |
| D1 | Signed `workspace_materialize` / `workspace_drop` to the Go node, fetch grants, digest checks, policy gate on node workspace commands ([node-workspace-sync.md](node-workspace-sync.md)) | done (Go gateway and Go node) |
| D2a | Keep-list on every node session (`workspace_prune`), drop on move, grant helpers for other commands ([node-workspace-sync.md](node-workspace-sync.md)) | done (Go gateway and Go node) |
| D2b | Deltas from the node committed with version checks (`workspace_delta`, upload route on the node port, per-path merge, conflicts commit nothing) ([node-workspace-sync.md](node-workspace-sync.md#bringing-changes-back)) | done (Go gateway and Go node) |
| E1 | Durable agent runs with the read workspace tools: run records, event log with SSE replay, cancellation, deadlines, tool policy, per-step access checks, limits, restart handling ([agent-runs.md](agent-runs.md)) | done (Go gateway) |
| E2 | Write tools in agent runs behind approvals (`GET` and `POST /v1/agents/runs/{id}/approvals`); the writes change the node copy, and the delta brings them back ([agent-runs.md](agent-runs.md#approvals)) | done (Go gateway) |
| E3 | Artifacts of agent runs: what approved `write_file` calls wrote, kept after a digest check against the node's answer, `GET /v1/agents/runs/{id}/artifacts`, event `artifact.created` ([agent-runs.md](agent-runs.md#artifacts)) | done (Go gateway) |
| F1 | Node.js MCP host supervised by the Go node, `fs-workspace` toolkit, signed `workspace_tool` ([node-workspace-tools.md](node-workspace-tools.md)) | done (Go node) |
| F2 | Gateway route for tool calls on a project's node copy (read tools for viewers, write tools for editors; open to a second "sandbox" toolkit kind) ([node-workspace-tools.md](node-workspace-tools.md#calling-tools-through-the-gateway)) | done (Go gateway) |
| F3 | Go node image with a pinned Node.js runtime, so `mcp_host` works in the shipped container; Compose pass-through of the tool settings ([node-workspace-tools.md](node-workspace-tools.md#in-a-container)) | done |
| G | Remote MCP endpoint on the gateway for Hermes (`/v1/projects/{id}/mcp`, Streamable HTTP, tools only) ([remote-mcp-endpoint.md](remote-mcp-endpoint.md)) | done (Go gateway) |
| H1 | Retention of uploads and job outputs, operator view and purge of a key's data, orphaned projects, ownership transfer ([retention-and-data-deletion.md](retention-and-data-deletion.md)) | done (gateway) |
| H2 | Text extraction and search in the node's toolkit: `find_files`, `file_info`, `extract_text`, documents in `search_text` (fs-workspace 1.1.0, [text-extraction-and-search.md](text-extraction-and-search.md)); Office and OpenDocument uploads behind a whole-file check (D4, [upload-sessions.md](upload-sessions.md#office-and-opendocument-files)) | done (Go node and Go gateway) |

Each slice is a separate pull request with unit tests for the hostile cases and a Docker run on the maintainer's PC
where it touches the node or Compose.

## 4. Security summary

Threats considered (STRIDE): another tenant reading or overwriting files (object-level checks, random ids),
path traversal through names or archive entries (names are metadata only; archive entries validated by the node's
existing checks), disk and memory exhaustion (fixed part sizes, quotas, streaming, caps on every count), disguised
or malicious content (type allow-list, quarantine, attachment-only downloads with a sandbox CSP), tampering in
transit or at rest (SHA-256 on every part and file; signed node commands), prompt injection through files or tool
output (always marked as untrusted data, never policy), and a compromised MCP host (no secrets, no network, Go node
re-checks every path). Standards: OWASP API Security Top 10 2023 (API1, API4, API8), OWASP ASVS V5 and V12,
NIST SP 800-53 AC-3, AU-2, SC-5, SI-3, SI-7, SI-10, CWE-22, CWE-79, CWE-400, CWE-434, CWE-639, CWE-770.
Following these controls does not by itself make the system compliant with any standard; that needs an assessment.

## 5. Open questions

- Retention defaults and who pays for storage ([platform-roadmap.md](../platform-roadmap.md) section 10) are not decided. Slice H1 made
  retention configurable and left it off by default, so an operator sets it from their published policy.
- Encryption at rest for blobs is left to the volume (disk encryption) for now; per-blob keys separate from node
  identity keys are a later option.
