# Project memory toolkit (`project-memory`)

Persistent, bounded per-project knowledge-graph notes stored in `<GATEWAY_WORKSPACE_DIR>/context-pool/<project_id>/memory.json`.
Implements the `project-memory` gateway toolkit proposed in [tool-capability-plan.md](tool-capability-plan.md).

## Tools

| Tool | Access | Description |
|---|---|---|
| `memory_list` | `read` | Lists entries in the project, optionally filtered by `kind` or case-insensitive substring `query`. |
| `memory_put` | `write` | Creates or updates an entry (`key`, `kind`, `note`, optional `links`). Editor role required; per-call approval required in agent runs. |
| `memory_delete` | `write` | Deletes an entry by `key` and removes dangling links pointing to it. Editor role required; per-call approval required in agent runs. |

## Security and limits

- Off unless `GATEWAY_CONTEXT_POOL` is enabled.
- Keys and link targets must match `^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`; kinds are limited to `fact`, `decision`, `convention`, `entity`, or `warning`.
- Caps: 128 entries per project, 16 outgoing links per entry, 512 bytes per note, 256 KiB total file size.
- Control and bidi characters are stripped on write/read (`poolClean`, CWE-117).
- Returned entries are always marked `"untrusted": true` (OWASP LLM01).
- Writes are atomic (`0600`) and serialized under `g.pool.memMu`; deleting a project clears its memory file with the rest of the pool directory.
