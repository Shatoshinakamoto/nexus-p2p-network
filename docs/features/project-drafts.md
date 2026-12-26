# Project drafts: work on a copy of the project, promote it when it is good

Status: built 2026-11-24 (ADR-035 phase U1a). Go gateway only.

## 1. Overview

A draft is a working line of a project's files. A run (or a person) starts a draft from the current main
version, commits changes to it as often as needed, and then either **promotes** it, which makes it the next main
version in one step, or **deletes** it, which leaves main exactly as it was. Main never sees a half-finished change.

Drafts are the default sync method (`sync.method: drafts`) of the universal sandbox design
([universal-sandbox-and-flows-design.md](universal-sandbox-and-flows-design.md) section 5): the universal copy and
each OS copy (Linux, Windows, macOS) commit to their own draft, and only promote touches main.

## 2. How it works

```mermaid
flowchart LR
  M[main v7] -- POST /drafts --> D[draft d1, base 7, v1]
  D -- POST /drafts/d1/commit --> D2[draft d1 v2]
  D2 -- POST /drafts/d1/promote --> M8[main v8]
  D2 -- DELETE /drafts/d1 --> M
```

- `POST /v1/projects/{id}/drafts` copies main's manifest into a new draft manifest file
  (`<project>.snapshots/<manifest id>.json`) and records a `DraftMeta` in the project: id, label, `base_version`
  (main's version at the start), the draft's own `version`, file count, bytes, who and when.
- `POST .../drafts/{draft_id}/commit` takes the same body as a workspace commit
  (`{base_version, changes[]}`, where `base_version` is the **draft's** version). The change parsing, file placement
  and apply steps are the same functions the workspace commit uses (`parseCommitChanges`, `placeCommitFiles`,
  `applyCommitChanges` in `internal/gateway/projects_api.go`), so a draft accepts exactly what main accepts.
  Each commit writes a **new** manifest id and removes the old one only after the project record is saved, so a
  failed save never leaves the record pointing at a half-written file.
- Files are shared, not copied: each draft adds one reference per file id to the project's `SnapRefs`, the same
  counting snapshots use, so a file stays on disk while main, a snapshot or a draft still needs it.
- `POST .../drafts/{draft_id}/promote` checks that main has not moved (`main.version == draft.base_version`),
  checks flow-control files (below), swaps the draft's manifest in as main, bumps main's version, removes the draft
  and frees the files nothing references any more.
- Responses carry `main_version` and `main_moved` so a client can tell that main has new commits and the draft needs
  rebasing before it can be promoted.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A run or a helper breaks main with a half-done change | Changes go to a draft; only promote touches main | NIST SI-7, CM-3 |
| Promote overwrites commits made on main after the draft started | `version_conflict` (409) unless main's version equals the draft's base | CWE-362 |
| A model or an editor rewrites what steers future runs (`P2P-AI.md`, `AGENTS.md`, `.p2p-ai/`) or names the commands an approval window runs (`.p2p/checks.json`) | Whoever changes those paths (case-insensitive) or the file a flow names under `instructions` must be the owner (`flow_change_needs_owner`, 403) and say `confirm_flow_change: true` (`flow_change_needs_confirmation`, 409). Since 2026-12-26 this holds for every way to write main: promote, a direct commit, a snapshot restore and a node copy's changes (`flow_guard.go`). The owner's first commit into an empty project needs no confirmation | CWE-15, CWE-269, CWE-862, NIST AC-6, CM-5 |
| Path traversal through a draft | Every path goes through the workspace path checks on commit, and the manifest is checked again on every read and promote; a damaged file gives "draft is damaged" | CWE-22 |
| A tampered manifest file on disk | Re-validated on load (paths, file ids, case collisions), logged, refused | CWE-345 |
| Resource exhaustion | At most 16 drafts per project; the project's file and byte limits apply to drafts; label length bounded | CWE-770 |
| Viewers changing files | Create, commit, delete and promote need the editor role; reading needs viewer | NIST AC-3 |
| Files freed while still in use | Reference counting shared with snapshots; garbage collection runs only after the record is saved | CWE-416 (logical analogue) |
| Leaking internals | Errors are short codes and plain text; details go to the gateway log only | CWE-209 |

Every create, commit, promote and delete is logged with the key id, the project and the draft (NIST AU-2, AU-3).

## 4. How to use it

```bash
GW=http://127.0.0.1:8080; KEY="$P2P_AI_API_KEY"   # placeholder; never paste a real key into docs
# Start a draft
curl -s -H "Authorization: Bearer $KEY" -d '{"label":"fix tests"}' $GW/v1/projects/$P/drafts
# {"id":"9b1c…","base_version":7,"version":1,"file_count":12,"main_version":7,"main_moved":false,…}

# Commit a change to it (base_version is the draft's version)
curl -s -H "Authorization: Bearer $KEY" \
  -d '{"base_version":1,"changes":[{"path":"src/calc.py","file_id":"file-…"}]}' \
  $GW/v1/projects/$P/drafts/$D/commit

# Look at it
curl -s -H "Authorization: Bearer $KEY" "$GW/v1/projects/$P/drafts/$D/files?prefix=src/"
curl -s -H "Authorization: Bearer $KEY" "$GW/v1/projects/$P/drafts/$D/files/src/calc.py?download=1"

# Promote it (main must still be at 7)
curl -s -H "Authorization: Bearer $KEY" -d '{"base_version":7}' $GW/v1/projects/$P/drafts/$D/promote

# Or throw it away
curl -s -X DELETE -H "Authorization: Bearer $KEY" $GW/v1/projects/$P/drafts/$D
```

A draft that edits `P2P-AI.md` is promoted by the owner with `{"confirm_flow_change": true}`.

All routes are listed in [docs/api/gateway.md](../api/gateway.md).

### Node copies of a draft (ADR-035 U4a)

`POST /v1/projects/{id}/workspace/sync` with `{"draft_id": "<id>"}` puts the draft's files on a node, and a
collection from that copy commits into the draft, never main. Details and errors (`copy_not_from_draft`,
`draft_gone`) are in [node-workspace-sync.md](node-workspace-sync.md) ("Copies made from a draft").

```bash
curl -s -H "Authorization: Bearer $KEY" -d "{\"draft_id\":\"$D\"}" $GW/v1/projects/$P/workspace/sync
# ... the run edits files on the node ...
curl -s -H "Authorization: Bearer $KEY" -d "{\"draft_id\":\"$D\"}" $GW/v1/projects/$P/workspace/sync/delta
```

## 5. Dependencies

None new. Standard library and the gateway's existing project store.

## 6. Limitations & known risks

- No rebase yet: when `main_moved` is true, start a new draft and re-apply the changes. A rebase route is planned
  with the sync work (U4).
- Drafts are not shown in the desktop app or the IDE yet (U6).
- A promote replaces main with the draft's manifest as a whole; it does not merge.
- Drafts count toward the project's disk use until promoted or deleted.

## 7. Troubleshooting

| Error | Meaning | Fix |
|---|---|---|
| `version_conflict` (409) on commit | The draft's version is not the `base_version` you sent | Read the draft, retry with its `version` |
| `version_conflict` (409) on promote | Main changed since the draft started | Start a new draft from main |
| `flow_change_needs_owner` (403) | The draft, commit, restore or collection changes `P2P-AI.md`, `AGENTS.md`, `.p2p-ai/`, `.p2p/checks.json` or a flow's `instructions` file | Ask the owner to do it, or leave those files out |
| `flow_change_needs_confirmation` (409) | Same, owner did not confirm | Look at the change, then send the same request with `confirm_flow_change: true` |
| `limit_reached` (409) | 16 drafts already, or file limits | Delete old drafts |
| `copy_not_from_draft` (409) on a delta | The node copy was made from main or another draft | Copy the draft with `{"draft_id"}` first |
| `draft_gone` (409) on a delta | The copy's draft was promoted or deleted | Copy the project (or a new draft) again |
| 500 "draft is damaged" | The manifest file failed checks | Delete the draft; check the gateway log |

## 8. Test evidence

`internal/gateway/drafts_sync_test.go`: node copies of a draft, collections into the draft, main untouched,
refusals (cloud run [2026-11-24_055927Z_gateway-drafts_c0e3755](../../HistoryTest/runs/2026-11-24_055927Z_gateway-drafts_c0e3755/RUN.md)). `internal/gateway/drafts_test.go`: lifecycle and roles, promote conflicts and delete, flow files need owner
confirmation, limits, tamper and persistence across a restart. PC runs are listed in
[HistoryTest/README.md](../../HistoryTest/README.md) under area `gateway-drafts`.
