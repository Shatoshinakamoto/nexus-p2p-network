# `git_commit`: save an agent's work as a checkpoint, a patch or a commit on your computer

Status: **checkpoint and patch built 2026-11-23** (toolkit `commit` 0.2.0; ADR-019 T4, roadmap rank 5). The commit
on the person's computer (`local`) is designed here and not built yet. Pheonix chose to support all three ways
(2026-11-23). Related:
[sandbox-workspace-tools.md](sandbox-workspace-tools.md), [node-workspace-sync.md](node-workspace-sync.md),
[projects-and-workspaces.md](projects-and-workspaces.md).

## 1. Overview

An agent works on a copy of the project on a node. Sandbox jobs run on a snapshot of that copy that is thrown away,
so `git commit` inside the sandbox never reaches anything. What a person wants from "commit" is that the agent's
work is saved under a message, can be looked at and undone, and can end up in their own git repository. `git_commit`
gives that in three ways, picked by `mode`:

| `mode` | What happens | Who needs what |
|---|---|---|
| `checkpoint` (default) | The copy's changes come back into the project as a new version (the existing delta collection), and that version is kept as a **named checkpoint** with the message | Nothing extra: works for every client and model |
| `patch` | A checkpoint, plus a `git format-patch` style patch (message and unified diff) of what changed since the previous checkpoint, to download | The person applies it with `git am` |
| `local` | A checkpoint and its patch, plus a **request** to the person's IDE or desktop app, which shows the message and diff and, once the person approves, applies it in their own repository and commits it there | The IDE or desktop app open and signed in |

## 2. How it works

```mermaid
sequenceDiagram
  participant M as Model (agent run or MCP exec session)
  participant G as Gateway
  participant N as Node (project copy)
  participant A as IDE or desktop app
  M->>G: git_commit {message, mode}
  Note over G: write class: editor role + per-call approval
  G->>N: workspace_delta (existing, signed)
  N-->>G: changed files (uploaded, scanned)
  G->>G: commit as version V, checkpoint C {message, V, previous checkpoint}
  opt mode patch or local
    G->>G: build the patch (previous checkpoint -> V), kept with C
  end
  G-->>M: {checkpoint_id, version, added, modified, deleted, patch?}
  opt mode local
    A->>G: GET /v1/projects/{id}/checkpoints?local=pending
    A->>A: show message and diff, the person approves
    A->>A: git apply --index, git commit -m (own repo, own identity)
    A->>G: POST .../checkpoints/{cid}/local {state: committed, commit: <sha>}
  end
```

- **Checkpoint:** a project snapshot (`SnapshotMeta`) with a `message` (up to 4,000 bytes; its first line, up to 200
  bytes, is the label) and the id of the previous checkpoint. Counts toward the 50 snapshots of a project.
- **Patch:** built in the gateway from the two versions' files (text files up to 1 MiB, line diff with a bound on
  work; other files are listed as binary changes), in `git format-patch` form with `From`, `Subject` and the diff,
  so `git am` and `git apply` take it.
- **Local commit:** the app never runs a command the gateway sends: it runs its own fixed `git apply --index` and
  `git commit -F -` with the message on standard input, in the folder the person opened, after the person said yes.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A model saves or publishes changes nobody looked at | Write class: editor role and a per-call approval in runs and MCP sessions; `local` adds the person's own yes in the app | NIST AC-3, OWASP LLM06 |
| A message that injects into a command or a header | The message is data: stored as text, put in the patch's `Subject` and body with line breaks normalised, given to `git commit -F -` on standard input, never on a command line | CWE-77, CWE-88, CWE-93 |
| A patch that writes outside the repository | Paths come from the project manifest (already validated: relative, no `..`); the app also runs `git apply --index` which refuses paths outside the work tree, and checks the paths itself | CWE-22 |
| Changes the node made up | The existing delta checks (hashes, scan, conflicts) decide what becomes the version | NIST SI-7, CWE-345 |
| The app committing somewhere unexpected | Only in the folder the person opened, only after the person saw the diff, with the person's own git identity | NIST AC-3 |
| Huge patches | Size caps on files, lines and the patch; beyond them the patch lists the file as changed without a diff | CWE-400, CWE-770 |

## 4. How to use it

The toolkit is offered when the gateway attaches nodes and has workspace sync and uploads on
(`GATEWAY_WORKSPACE_SYNC=true`, [configuration/docker-compose.md](../configuration/docker-compose.md)). The project
needs a workspace copy on a node (`POST /v1/projects/{id}/workspace/sync`).

1. An agent run (or an MCP exec session, or a direct call by an editor) calls the tool. In runs, the person approves
   the call first.

   ```bash
   curl -sS -X POST "$GW/v1/projects/$PID/workspace/tools/git_commit" -H "Authorization: Bearer $KEY" \
     -H 'Content-Type: application/json' \
     -d '{"arguments": {"message": "Fix the parser\n\nHandle empty lines.", "mode": "patch"}}'
   ```

2. The answer's `structured` part:

   | Field | Meaning |
   |---|---|
   | `committed` | `true` when a checkpoint was made |
   | `checkpoint_id`, `version`, `prev` | the checkpoint, the project version it holds, the checkpoint before it |
   | `added`, `modified`, `deleted`, `merged`, `base_version` | what the delta collection brought back |
   | `subject` | the message's first line (at most 128 bytes) |
   | `patch_url`, `patch_bytes`, `patch_skipped`, `patch` | mode `patch` only; `patch` is inline up to 32 KiB |
   | `reason` (when `committed` is `false`, `is_error` true) | `nothing_to_commit`, `conflict` (with `conflicts`), `still_running`, `snapshot_limit`, `moved_on`, or why the collection failed |

3. Apply the patch in your own repository, at the state of the previous checkpoint:

   ```bash
   curl -sS "$GW/v1/projects/$PID/checkpoints/$CID/patch" -H "Authorization: Bearer $KEY" -o change.patch
   git am change.patch        # or: git apply --index change.patch
   ```

4. Checkpoints are ordinary snapshots: `GET /v1/projects/{id}/snapshots` lists them with `kind`, `message` and
   `prev`; restore and export work as for every snapshot.

The first `git_commit` of a project keeps the project as it was as a "Starting point" checkpoint. Its patch adds
every file (like a root commit); the patches after it show only what changed.

## 5. Dependencies

Standard library only (Go). The tests use the `git` program when it is installed (skipped otherwise). No new
module, so no new CVE check was needed; `govulncheck` covers the module as before.

## 6. Limitations and known risks

- Checkpoints count toward the 50 snapshots of a project. When the list is full, the version is still saved and
  the answer says `snapshot_limit`; delete a snapshot to make checkpoints again.
- Deleting a checkpoint breaks the patch of the one after it (answered 409); restore and export still work.
- If another change lands between the starting point and the first commit, the first patch also holds it.
- Files that are binary, over 1 MiB, over 20,000 lines or need more than 4,000 line edits are listed in the patch
  message as "Not included" instead of diffed; take them from the checkpoint (export).
- The patch's author is "P2P-AI checkpoint"; `git am` records you as the committer. Use `git am --reset-author` or
  `git commit --amend --reset-author` to take authorship.
- `local` (the commit made by the IDE or desktop app) is not built yet.

## 7. Troubleshooting

| Answer | Cause and fix |
|---|---|
| tool not offered | workspace sync or uploads off on this gateway; or the node does not offer the delta collection |
| `nothing_to_commit` | the copy has no changes since the project's version |
| `conflict` | the project changed the same files since the copy was made: copy again and redo the change |
| `still_running` | the call's deadline ended first; check `GET .../workspace/sync` and call again |
| `moved_on` | the project changed again before the checkpoint; the version is saved, call again for a checkpoint |
| 409 on the patch | the previous checkpoint was deleted |
| `git am` fails | your repository is not at the previous checkpoint's state; apply onto that state, or use `git apply -3` |

## 8. Test evidence

- PC (Windows) full Go gateway suite: [run 1](../../HistoryTest/runs/2026-11-23_040404Z_gateway_760fed0/RUN.md) fail (6, fixed), [run 2](../../HistoryTest/runs/2026-11-23_041124Z_gateway_fe4a607/RUN.md) fail (1, fixed), [run 3](../../HistoryTest/runs/2026-11-23_041714Z_gateway_8b023c9/RUN.md) **pass**: real `git am` of a patch with a hostile message body, 150 random diffs through real `git apply`, local-mode reports.
- IDE side: see P2P-AI-IDE `docs/features/agent-commits.md`.

## 9. Status of each part


| Part | Status |
|---|---|
| Checkpoint | built 2026-11-23 (`commit` 0.1.0) |
| Patch | built 2026-11-23 (`commit` 0.2.0) |
| Local commit (IDE, desktop app) | partial (gateway routes built & unit-tested in `P2P-AI-Gateways/Go/internal/gateway/commit_local.go`, `projects_api.go`, `TestGitCommitLocal`; safety guard library + unit tests in `P2P-AI-Gateways/Go/internal/gitcommitguard`: author/DCO trailer check, file/diff byte caps, secret/binary refusal, CWE-22 path checks, argv-only plan with zero execution; IDE/desktop approval UI pending) |
