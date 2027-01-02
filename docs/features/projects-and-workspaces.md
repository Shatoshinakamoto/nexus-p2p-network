# Projects and workspaces (Go gateway)

Code: `P2P-AI-Gateways/Go/internal/gateway/projects.go` (store, ACL, path rules),
`projects_api.go` (routes), `portable_names.go` (Windows device names, case folding, Unicode look-alikes).
Design context: [files-workspaces-agents-mcp-design.md](files-workspaces-agents-mcp-design.md), decision D7, slice C.
Builds on [upload-sessions.md](upload-sessions.md) and [artifacts-and-exports.md](artifacts-and-exports.md).

## 1. Overview

A **project** is a durable place to keep files for a piece of work, shared between the API keys you choose. Each
project has:

- a **workspace**: a versioned manifest that maps relative paths (`src/main.go`, `docs/notes.md`) to stored files;
- **snapshots**: immutable copies of a manifest version that can be restored or exported later;
- **members** with a role (`viewer` or `editor`) next to the **owner**;
- **sessions**: named conversations inside the project. For now a session is only a record (id, title, creator).
  Durable agent runs on a project are their own records (slice E1, [agent-runs.md](agent-runs.md)); linking runs to
  a session comes later.

This is the gateway side of the workspace design: nodes will receive signed, read-only workspace commands for a
manifest version and return changes as a new commit (slice D). Until then, clients change workspaces with commits.

## 2. How it works

```mermaid
flowchart LR
  C[Client key] -- POST /v1/files or /v1/uploads --> F[(Caller's files)]
  C -- POST .../workspace/commit {base_version, changes} --> G[Gateway]
  G -- clone each file_id (hard link) --> P[(Records owned by project:&lt;id&gt;)]
  G -- manifest version N+1, atomic write --> M[projects/&lt;id&gt;.json]
  C -- POST .../snapshots --> S[projects/&lt;id&gt;.snapshots/&lt;sid&gt;.json]
  C -- GET .../workspace/files/{path}?download=1 --> P
  C -- POST .../exports --> Z[ZIP artifact owned by the caller]
```

### Data model

- **Records**: a commit copies each named file into a new, immutable record owned by the pseudo-owner
  `project:<id>`. No API key can have that id, so `/v1/files` never reaches workspace records; only project routes do,
  after the membership check. The copy is a hard link when the file system allows it, else a byte copy. Deleting your
  original upload later does not change the workspace.
- **Manifest**: path to `{file_id, bytes, sha256, mime_type, updated_at, updated_by}`, plus a `version` that goes up
  by one with every commit or restore.
- **Snapshots**: the manifest at one version, stored in its own file. Every record a snapshot lists has a reference
  count, so it is kept while any snapshot or the current manifest lists it.
- **Garbage collection**: when a commit, restore or snapshot delete drops a record, the record is deleted if neither
  the current manifest nor any snapshot still lists it.

### Roles

| Action | viewer | editor | owner |
|---|---|---|---|
| Read the project, workspace, files, snapshots, sessions; export | yes | yes | yes |
| Commit, snapshot, restore, delete a snapshot, create a session | no (403) | yes | yes |
| Rename, change the description, add or remove members, delete the project | no (403) | no (403) | yes |

A key that is neither owner nor member gets 404 for every project route, the same as a missing project. Only the
owner sees the member list.

### Routes (all need `Authorization: Bearer <api key>`)

| Method | Path | Role | Body / query | Success |
|---|---|---|---|---|
| `POST` | `/v1/projects` | any key | `name` (1-128 bytes), `description` (optional, up to 2048 bytes) | 201 project |
| `GET` | `/v1/projects` | any key | | 200 list of projects you can access |
| `GET` | `/v1/projects/{id}` | viewer | | 200 project (`role`, `version`, counts; `members` for the owner) |
| `PATCH` | `/v1/projects/{id}` | owner | `name`, `description`, `members` (object: key id to `"editor"`, `"viewer"` or `null` to remove) | 200 project |
| `DELETE` | `/v1/projects/{id}` | owner | | 200; deletes the manifest, snapshots, sessions and every workspace record |
| `GET` | `/v1/projects/{id}/workspace` | viewer | | 200 `{version, file_count, bytes, updated_at}` |
| `GET` | `/v1/projects/{id}/workspace/files` | viewer | `?prefix=` (optional, plain string prefix) | 200 list of entries, sorted by path, with `version` |
| `GET`, `HEAD` | `/v1/projects/{id}/workspace/files/{path}` | viewer | `?download=1` for content | 200 entry metadata; with `download=1` or `HEAD` the content (Range, ETag), same headers as `/v1/files/{id}/content` |
| `POST` | `/v1/projects/{id}/workspace/commit` | editor | `base_version`, `changes` (1-1000), `confirm_flow_change?` (owner, for flow, instruction and check files; [project-drafts.md](project-drafts.md)) | 200 `{version, file_count, bytes}` |
| `POST`, `GET` | `/v1/projects/{id}/workspace/sync` | editor (`POST`), viewer (`GET`) | | Copy the current version to an attached Go node, or its state; off unless `GATEWAY_WORKSPACE_SYNC=true` ([node-workspace-sync.md](node-workspace-sync.md)) |
| `POST` | `/v1/projects/{id}/workspace/sync/delta` | editor | | Bring the node copy's changes back as the next version, with the same `base_version` rule (a conflict commits nothing); state under `delta` in the `GET` above ([node-workspace-sync.md](node-workspace-sync.md#bringing-changes-back)) |
| `GET` | `/v1/projects/{id}/workspace/tools` | viewer | | The workspace tools, whether the copy's node offers each and whether your role allows it; off unless `GATEWAY_WORKSPACE_TOOLS=true` ([node-workspace-tools.md](node-workspace-tools.md#calling-tools-through-the-gateway)) |
| `POST` | `/v1/projects/{id}/workspace/tools/{tool}` | viewer (read tools), editor (write tools) | `arguments` (object), `timeout_ms` (1000-300000) | 200 `workspace.tool_result` (`untrusted: true`); runs the tool on the project's node copy |
| `POST` | `/v1/projects/{id}/snapshots` | editor | `label` (optional, up to 128 bytes) | 201 snapshot |
| `GET` | `/v1/projects/{id}/snapshots` | viewer | | 200 list, newest first |
| `DELETE` | `/v1/projects/{id}/snapshots/{snapshot_id}` | editor | | 200 |
| `POST` | `/v1/projects/{id}/restore` | editor | `snapshot_id`, `base_version`, `confirm_flow_change?` (as for a commit) | 200 `{version, restored_from}` |
| `POST` | `/v1/projects/{id}/exports` | viewer | `snapshot_id` (optional; default the current version), `filename` (optional; default the project name, `.zip` added) | 201 export artifact (see [artifacts-and-exports.md](artifacts-and-exports.md)) |
| `POST` | `/v1/projects/{id}/sessions` | editor | `title` (optional, up to 256 bytes) | 201 session |
| `GET` | `/v1/projects/{id}/sessions` | viewer | | 200 list, newest first |
| `GET` | `/v1/sessions/{id}` | viewer of its project | | 200 session with `project_id` |

Paths in the URL are percent-encoded by the client as usual (`docs/my%20notes.md`); `/` separates directories.

### Commits

```json
{
  "base_version": 4,
  "changes": [
    {"path": "src/main.go", "file_id": "<id of one of your available files>"},
    {"path": "docs/new-name.md", "copy_from": "docs/old-name.md"},
    {"path": "docs/old-name.md", "delete": true}
  ]
}
```

- `base_version` must equal the current version, otherwise 409 `version_conflict` and nothing changes. Reload the
  workspace and send the commit again on the new version.
- Each change has exactly one of `file_id` (add or replace with one of **your** available files), `copy_from` (reuse
  the record at another path of the base version, so a rename is a `copy_from` plus a `delete`) or `delete: true`.
- A path may appear once per commit. All changes apply together or not at all; `copy_from` always reads the base
  version, so the order of changes does not matter.
- The project **owner's** quota (`GATEWAY_UPLOAD_OWNER_QUOTA_BYTES`) is charged for workspace records, also when an
  editor commits. Over quota is 429 `quota_exceeded` and the copies already made are removed.

### Path rules

A workspace path must be safe to create on Linux, macOS and Windows:

- relative, with segments separated by `/`; at most 512 bytes, 32 segments and 255 bytes per segment;
- segments use letters, digits, space and `- _ . ( ) + @ , = ~` only; no `.` or `..`, no empty segments, no leading
  or trailing spaces, no trailing dot;
- no Windows device name in any segment, judged as Windows does: the text before the first dot with trailing spaces
  ignored (`CON`, `nul.tar.gz`, `COM1 .txt`, `LPT¹.log` are all refused);
- no letters that have a second, equivalent Unicode spelling (Kelvin sign, Angstrom sign, Ohm sign, CJK compatibility
  ideographs, conjoining Hangul jamo, the Greek Extended block). Combining marks are not letters, so `é` must be the
  single precomposed character. Ordinary Greek, Cyrillic, CJK and precomposed Hangul are fine.
- no two paths in one manifest may collide on a case-insensitive file system (`Readme.md` and `README.md`, `s.txt`
  and `ſ.txt`), and no path may be both a file and a directory (`docs` and `docs/a.md`).

### Workspace version history

`GET /v1/projects/{id}/workspace/versions[?limit=N]` (viewer; N 1 to 500, default 50) lists versions newest first:
`version`, `at`, `key_id`, `source` (`editor`, `restore`, `draft_main`, `node_sync`), `added`, `changed`, `deleted`.
`.../versions/{n}` adds `paths` (`path`, `op`; at most 200, `paths_truncated` when more). The gateway keeps the last 500
versions per project (`versions.go`, G5, PRC-B-36b); versions made before this feature are not listed (404). No file
content, file ids or hashes are returned. A version-to-version diff is not built: use the paths of each step, or
snapshots and checkpoint patches for content. Tests: `versions_test.go`.

### Snapshots and restore

- A snapshot records the current manifest and version. At most 50 per project; delete old ones to make room.
- Restore replaces the manifest with the snapshot's and counts as a new version, so it also needs `base_version`.
  Files added after the snapshot leave the manifest and are collected unless another snapshot lists them.
- Deleting a snapshot never deletes a record the current manifest or another snapshot still lists.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Reading or changing another key's project | Owner or member check on every request; others get 404, indistinguishable from a missing project | OWASP API1:2023, CWE-639, NIST AC-3 |
| A member doing more than allowed | Three fixed roles, checked under the store lock on every write; only the owner manages members | NIST AC-6, CWE-269 |
| Adding the admin key or a project as a member | Members must be existing user key ids (`k` + 10 hex); the admin key, the caller and pseudo-owners are refused | NIST AC-6 |
| Reaching workspace bytes through `/v1/files` | Records belong to `project:<id>`, an owner no key can have | CWE-639 |
| Committing someone else's file | A commit can only clone the caller's own **available** files; quarantined or rejected files give 409 | CWE-639, NIST SI-3 |
| Path traversal and unsafe names when a node or user materializes a workspace | Allow-list grammar, Windows device names, trailing dots and spaces refused | CWE-22, CWE-41, CWE-67, CWE-73 |
| Two entries landing on one file on Windows or macOS | Case folding that combines lower-casing and Unicode simple folding; letters with a second canonical spelling refused; file-versus-directory check | CWE-178, CWE-176 |
| Lost updates from concurrent writers | `base_version` optimistic concurrency; restore reads its snapshot under the same lock as the change | CWE-362 |
| A tampered or damaged snapshot file | Re-validated on every read (paths, ids, collisions); a bad snapshot gives 500 and changes nothing | CWE-22, NIST SI-7 |
| Deleting bytes still in use | Reference counts for snapshots plus a check against the current manifest before any record is deleted | NIST SI-7 |
| Disk and memory exhaustion | Owner quota covers workspace records; caps on projects per key (100), members (50), files (10000), snapshots (50), sessions (1000), changes per commit (1000), string fields | CWE-400, CWE-770, OWASP API4:2023 |
| Header or log injection through names | Names, descriptions, labels and titles refuse control characters; logs carry only key and project ids | CWE-117, CWE-93 |
| Silent loss of a project or its ACL at start-up | A corrupt or mismatched project file stops the gateway (fail closed) | CWE-636 |
| Audit | Project create and delete, member changes, commits, snapshots, restores and snapshot deletes are logged with key and project ids | NIST AU-2, AU-3 |

Project and snapshot files are written atomically with mode 0600 in 0700 directories. These are engineering
controls, not a compliance claim.

## 4. How to use it

Settings:

| Variable | Type | Default | Required | Description and security impact |
|---|---|---|---|---|
| `GATEWAY_WORKSPACE_DIR` | path | `/data/workspaces` | yes | Projects live in `<dir>/projects`. Keep it on a private volume owned by the gateway user. |
| `GATEWAY_UPLOAD_OWNER_QUOTA_BYTES` | bytes | 10 GiB | no | Also covers the workspace records of projects the key owns ([upload-sessions.md](upload-sessions.md)). |
| `GATEWAY_EXPORT_MAX_FILES`, `GATEWAY_EXPORT_TTL_SEC` | | | no | Apply to project exports too ([artifacts-and-exports.md](artifacts-and-exports.md)). |

The limits in section 3 are fixed in code (`projects.go`).

Example (bash, `jq` installed):

```bash
set -euo pipefail
GW=https://gateway.example.com; KEY_FILE=~/.p2p/api-key
auth=(-H "Authorization: Bearer $(cat "$KEY_FILE")")
json=(-H 'Content-Type: application/json')

P=$(curl -sS --fail-with-body "${auth[@]}" "${json[@]}" -d '{"name":"Demo"}' "$GW/v1/projects" | jq -r .id)
F=$(curl -sS --fail-with-body "${auth[@]}" -F file=@main.go "$GW/v1/files" | jq -r .id)
curl -sS --fail-with-body "${auth[@]}" "${json[@]}" \
  -d "{\"base_version\":0,\"changes\":[{\"path\":\"src/main.go\",\"file_id\":\"$F\"}]}" \
  "$GW/v1/projects/$P/workspace/commit"
S=$(curl -sS --fail-with-body "${auth[@]}" "${json[@]}" -d '{"label":"first"}' "$GW/v1/projects/$P/snapshots" | jq -r .id)

# Share it read-only with another key (the owner needs that key's id, not its secret).
curl -sS --fail-with-body -X PATCH "${auth[@]}" "${json[@]}" -d '{"members":{"k0123456789":"viewer"}}' "$GW/v1/projects/$P"

# Read a file and export the snapshot.
curl -sS --fail-with-body "${auth[@]}" -o main.go.copy "$GW/v1/projects/$P/workspace/files/src/main.go?download=1"
X=$(curl -sS --fail-with-body "${auth[@]}" "${json[@]}" -d "{\"snapshot_id\":\"$S\"}" "$GW/v1/projects/$P/exports")
curl -sS --fail-with-body "${auth[@]}" -o demo.zip "$GW$(jq -r .download_url <<<"$X")"
```

## 5. Dependencies

Go standard library only (`encoding/json`, `unicode`, `crypto/rand` for ids). No new module; `go.mod` is unchanged.
Unicode normalization tables (`golang.org/x/text`) were deliberately not added: refusing the few ambiguous letters
gives the same guarantee for the accepted names. CVE status as in [upload-sessions.md](upload-sessions.md) section 5.

## 6. Limitations and known risks

- **Windows (native gateway)**: project records get no POSIX modes there (0700 and 0600 elsewhere); protect the
  gateway's data folder with an owner-only ACL, as for the gateway's key files.
- **One replica**: projects and records are files on the gateway's volume (design D1). Several replicas need shared
  storage first.
- **Members are API keys**, not web users. The web app uses one service key for everyone until per-user keys exist
  (MASTER-TODO section 7), so it does not use projects yet.
- **Ownership transfer is an operator action**. A project's owner cannot hand it over through the project routes;
  an operator can, with `POST /v1/admin/projects/{id}/owner`, and can list projects whose owner key was deleted and
  purge them ([retention-and-data-deletion.md](retention-and-data-deletion.md)).
- **Quota counts copies**: a workspace record counts against the owner's quota even when it is a hard link of an
  upload that also counts. This overstates disk use, never understates it.
- **Names with combining marks are refused** (for example Devanagari vowel signs). Supporting them needs full Unicode
  normalization; until then use transliterated names.
- **Large listings**: `GET .../workspace/files` returns every matching entry (up to 10000) in one response; use
  `prefix` to narrow it.
- **Sessions are records only**; message history and run events come with slice E. Copying a workspace to a node is slice D1 ([node-workspace-sync.md](node-workspace-sync.md)).
- **Exports are synchronous**, as for `/v1/exports`. A concurrent snapshot delete can make a running export of that
  snapshot fail with 500; retry.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| 404 on a project you created | Wrong key, or the project was deleted | `GET /v1/projects` with the owner key |
| 403 `forbidden` | Your role does not allow the action (see Roles) | Ask the owner to change your role |
| 409 `version_conflict` | Someone committed or restored since you read the version | `GET .../workspace`, then resend with the new `base_version` |
| 400 `invalid workspace path` | The path breaks a rule in "Path rules" | Rename the path; check for device names and trailing dots |
| 400 `... differ only in case` | Two paths collide on a case-insensitive file system | Use one spelling, or delete the old path in the same commit |
| 404 `file not found` on commit | A `file_id` is not yours, or was deleted | Upload the file with the committing key |
| 409 `attachment_not_ready` | A file in the commit or export is still quarantined | Wait for its scan (`GET /v1/files/{id}`) |
| 409 `limit_reached` | Project, member, snapshot or session cap reached | Delete old snapshots or projects |
| 429 `quota_exceeded` | The owner's stored bytes plus the new copies exceed the quota | Delete unused files, snapshots or projects of the owner |
| 500 `snapshot is damaged` | A snapshot file failed validation on read | Treat as an incident (the volume was changed outside the gateway); delete the snapshot |
| Gateway does not start; the error contains `project store: invalid project file` | A project file is corrupt or was edited | Restore it from backup; the gateway refuses to start rather than lose the project's ACL |
