# File Input / Output and Agentic Workspace System (Go Gateway + Go Nodes)

## 1. Purpose
This document gathers the complete API and control-plane surface needed to support:
- file upload and downloading generated files,
- persistent per-user/project workspaces,
- file-aware model invocation,
- agentic loops with read/decompression/search/write/zip operations,
- safe Node-side execution,
- eventual connected tools, including MCP-style tools through a bundled Node.js sidecar.

Implementations are intentionally Go-first in `P2P-AI-Gateways/Go` and `P2P-AI-Nodes/Go`.

## 2. Current implementation baseline
Implemented and tested in Go:
- Attachment store and lifecycle API under `/v1/files`, with Range/HEAD/ETag downloads.
- Artifact registry (`/v1/artifacts`, `/v1/jobs/{id}/files`) and ZIP exports (`POST /v1/exports`) ([artifacts-and-exports.md](artifacts-and-exports.md)).
- Resumable upload sessions under `/v1/uploads` with quotas, SHA-256 checks, a file-type allow-list and optional clamd quarantine ([upload-sessions.md](upload-sessions.md)).
- Projects with roles, versioned workspaces, snapshots and project exports under `/v1/projects` ([projects-and-workspaces.md](projects-and-workspaces.md)).
- Workspace metadata/config API under `/v1/workspaces`.
- Chat intake accepts `attachments` and passes compressed, hash-protected file payloads to node execution.
- Node runtime includes a secure workspace manager with traversal, archive, and size defenses.

Not yet implemented (order and decisions: [files-workspaces-agents-mcp-design.md](files-workspaces-agents-mcp-design.md)):
- end-to-end worker workspace mutation during inference,
- signed gateway-to-node workspace/archive commands,
- result-file return and download on the web frontend,
- Node.js / MCP sidecar tool bundling.

## 3. Hermes / OpenAI-compatible model discovery
These endpoints let Hermes and similar clients list and select models dynamically:

| Method | Endpoint | Notes |
|---|---|---|
| `GET` | `/health`, `/ready` | Deployment health. |
| `GET` | `/v1/models` | OpenAI-style model list from all online nodes. |
| `GET` | `/v1/models/{id}` | Optional model details. |
| `GET` | `/api/tags` | Ollama-style compatibility. |
| `GET` | `/api/version` | Version. |
| `POST` | `/v1/chat/completions` | Model invocation; model IDs are exactly those returned by `/v1/models`. |
| `POST` | `/v1/embeddings` | Optional RAG/embedding provider support. |

## 4. Public API: attachment and workspace lifecycle

### Files
| Method | Endpoint | Function |
|---|---|---|
| `POST` | `/v1/files` | Upload an attachment ([limits and storage](upload-sessions.md#9-files-in-one-request)). |
| `GET` | `/v1/files` | List caller-owned attachments. |
| `GET` | `/v1/files/{id}` | Attachment metadata. |
| `GET` | `/v1/files/{id}/content` | Secure binary download. |
| `DELETE` | `/v1/files/{id}` | Remove attachment. |
| `GET` | `/v1/sessions/{id}/workspaces` | Optional session workspace listing. |

### Workspaces
| Method | Endpoint | Function |
|---|---|---|
| `POST` | `/v1/workspaces` | Create/resume a workspace by owner/session. |
| `GET` | `/v1/workspaces` | List caller-owned workspaces. |
| `GET` | `/v1/workspaces/{id}` | Metadata and expiry. |
| `POST` | `/v1/workspaces/{id}/files` | Gateway-side file metadata operation, or storage dispatch later. |
| `POST` | `/v1/workspaces/{id}/archive` | Request output ZIP generation. |
| `GET` | `/v1/workspaces/{id}/artifacts/{id}/content` | Download generated artifact. |
| `POST`/`DELETE` | `/v1/workspaces/{id}/close` | Close/cleanup workspace. |

## 5. Chat request file support
`POST /v1/chat/completions` may include:
- `session_id`
- `workspace_id`
- top-level `attachments`: array of attachment IDs
- message content as:
  - plain text, or
  - OpenAI-style content blocks with `type: text` or `type: file` containing `file_id`.

The gateway must:
1. authenticate the caller,
2. resolve only caller-owned attachments,
3. enforce owner, size, MIME, and count limits,
4. read authorized content,
5. compress each file with gzip,
6. attach `{name, gzip_b64, sha256, workspace_id}` to `nodeBody`,
7. pass `workspace_id` through to the selected node.

Responses should include:
- normal model answer,
- job ID,
- workspace ID,
- optional artifact list when generated files are returned.
- SSE event framing can surface queued/scheduled/token/workspace.updated/artifact.ready/completed/error.

## 6. Node control-plane functions
Go nodes currently expose model commands:

- `load_model`
- `unload_model`
- `run_inference`
- `cancel_job`
- `health_check`

Required additional node command types:
- `workspace_acquire`
- `workspace_list`
- `workspace_read`
- `workspace_write`
- `workspace_patch`
- `workspace_search`
- `archive_extract`
- `archive_create`
- `artifact_export`
- `workspace_release`
- reserved `tool_invoke`

Required node events:
- `queued`
- `scheduled`
- `model_loading`
- `token`
- `tool_calls`
- `file_read`
- `workspace_updated`
- `artifact_ready`
- `completed`
- `error`

## 7. Node workspace filesystem API
Node-local API responsibilities:
- resolve workspace by ID,
- acquire/create if authorized,
- list entries,
- read files with byte caps,
- write or append files,
- patch files only transactionally,
- search filenames/content,
- extract ZIP safely,
- create ZIP safely,
- export artifact metadata,
- remove and clean up workspace.

Security requirements:
- every path canonicalized against one workspace root,
- reject `..`, absolute paths, symlink traversal, and drive letters,
- ZIP-slip protection,
- entry count and compressed/extracted byte limits,
- no raw host path returned to clients,
- no shell execution and no arbitrary command execution.

## 8. Agentic workflow model
Gateway and node should support OpenAI-style tool calling plus an internal multi-turn loop:
1. submit prompt plus attachment IDs and workspace ID,
2. model requests tools,
3. execute only allowlisted workspace tools,
4. return tool results,
5. repeat,
6. return final answer and artifact references.

Nodes must report generated artifact descriptors:
- `artifact_id`
- `filename`
- `mime_type`
- `size`
- `sha256`
- `download_url`
- `expires_at`

## 9. MCP / Node.js tool integration
Node.js MCP support should be a future phase with a sandboxed sidecar:
- explicit server allowlist,
- pinned command and args,
- stdio only by default,
- workspace-scoped filesystem access,
- no node secrets in tool environment,
- stderr capture/sanitization,
- tools reported through node capabilities,
- invocation only through signed commands.

## 10. Hermes integration
Hermes can plug into the gateway as an OpenAI-compatible provider:
- base URL = gateway,
- API key = generated gateway key,
- model IDs exactly from `GET /v1/models`,
- tool calls use the OpenAI tool schema,
- file attachments and artifact output are app-private gateway fields and therefore need frontend or custom client handling beyond current Hermes defaults.

## 11. Security checklist
- validate type, length, format, and ranges at all boundaries,
- owner authorization on every workspace and attachment read/write/delete,
- no path passthrough to users,
- atomic index and file writes,
- bounded uploads and decompression,
- signed enqueued commands,
- TLS on gateway and node control traffic,
- least privilege and non-root containers.

## 12. Next concrete implementation order
1. Connect gateway attachment and workspace state to `chat/completions`.
2. Add gateway-to-node signed workspace/file command dispatch.
3. Add result-file generation and download endpoints.
4. Add agentic dispatch and tool execution.
5. Add bundled Node.js/MCP sidecar.
6. Add end-to-end matrix/tier tests.


## 13. Planned peer capability reporting and image classification

Future capabilities are not implemented yet.

1. Peer capability reporting
- Peers may eventually advertise supported programming languages, toolchains, runtime/container family, execution sandbox support, and artifact compression support.
- Capability records are advisory only and must be signed or attested by the peer.
- The gateway must not route execution or grant privileges solely from peer-supplied capability claims.

2. Rich execution evidence
- Future agentic command results may return exit code, stdout, stderr, generated file metadata, elapsed time, and retained workspace ID.
- This evidence is diagnostic and audit data, not an authorization input.

3. Language-aware peer routing
- Future scheduling may prefer peers by requested language and runtime capability, but scheduling should also consider capacity, queue depth, failure history, and gateway policy.

4. Pre-bundled developer image plan
- Future p2p-node and p2p-gateway images may bundle selected language toolchains.
- Image type and OS family should be treated as security-relevant metadata requiring checksum/signature verification.

5. Public gateway-of-gateways plan
- Future public aggregation may collect admin-authorized network gateways and expose synchronized status through the public website.
- Cross-network trust boundaries, key ownership, audit scope, and artifact retention must be designed before implementation.
