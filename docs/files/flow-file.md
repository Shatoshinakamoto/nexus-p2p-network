# The flow file: `P2P-AI.md` and its other forms

Status: built 2026-11-24 (ADR-035 phases U5a and U5b): the parser, checks, presets, policy merge and conversion
(`P2P-AI-Gateways/Go/internal/flow/`) and the gateway routes that read, check and convert it
(`internal/gateway/flow_api.go`). The run engine that follows the stages comes with the copies and sync phases; see
[universal-sandbox-and-flows-design.md](../features/universal-sandbox-and-flows-design.md) section 6.

## What it is, where it lives, what reads it

A project file that tells the gateway how an agent run moves between the universal sandbox and the Linux, Windows
and macOS copies: which OS copies to use, where to edit first, when to sync, what to run, which approvals apply.
It lives in the project's own files. The Go gateway reads it at the start of a run (planned route) and merges it
with the owner's settings and the gateway's policy. A project has **one** flow source; two or more give
`flow_ambiguous` and the run does not start.

| Form | File | Header | Notes go |
|---|---|---|---|
| A (default) | `P2P-AI.md` | YAML between `---` lines | in the Markdown body |
| B | `P2P-AI.md` | TOML between `+++` lines | in the Markdown body |
| C | `.p2p-ai/flow.yaml` | whole file is YAML | in a file named by `instructions` |
| D | `.p2p-ai/flow.json` | whole file is JSON | in a file named by `instructions` |

No file at all means the default preset (`universal-first`, or the owner's chosen default) with the owner's
defaults, never "everything allowed".

## Format, with examples

Form A:

```markdown
---
p2p_flow: 1
preset: universal-first
targets:
  required: [linux, windows]
  optional: [macos]
sync:
  conflicts: stop
  exclude: ["build/**"]
stages:
  - id: edit
    on: universal
    edit: true
  - id: test
    on: all
    parallel: true
    run:
      linux: ["make", "test"]
      windows: ["pwsh", "-File", "test.ps1"]
  - id: debug
    on: failing
    edit: true
    max_rounds: 3
approvals:
  writes: auto-in-copy
  exec: ask
windows:
  backends: [codex-elevated, vm]
---
# Notes for the model
Keep the public API unchanged. Prefer small commits.
```

Form B is the same keys in TOML between `+++` lines. Forms C and D are the header alone, with
`instructions: .p2p-ai/instructions.md` pointing at the notes.

## Every key

| Key | Type | Default | Allowed values | Security impact |
|---|---|---|---|---|
| `p2p_flow` | int | required | `1` | Unknown versions are refused, never guessed |
| `preset` | string | owner default, else `universal-first` | `universal-first`, `os-direct`, `universal-only`, `matrix-test`, `review`, `port` | Presets hold no rights; policy still applies |
| `targets.required` | list | preset's | `linux`, `windows`, `macos` | A required OS the project may not use is an error (`policy_narrow_only`) |
| `targets.optional` | list | none | same | Not allowed ones are dropped silently, since they never block a run |
| `images` | map kind → name | setup default | name `^[a-z0-9][a-z0-9._-]{0,63}$`, and in the gateway's signed image list | Unsigned or unlisted images are refused (SLSA, NIST SI-7) |
| `sync.method` | string | `drafts` | `drafts`, `shared-volume`, `git` | `shared-volume` needs the owner and is refused for public projects |
| `sync.when` | string | `after-stage` | `after-stage`, `after-write`, `manual` | |
| `sync.conflicts` | string | `stop` | `stop`, `prefer-universal`, `prefer-os`, `ask-model` | `stop` is safest |
| `sync.line_endings` | string | `keep` | `keep`, `native` | |
| `sync.include` / `exclude` | list of globs | built-in excludes (`.git/`, `node_modules`, `target`, `bin`, `obj`, `dist`, `__pycache__`, `.venv`) always apply | `*`, `**`, `?`, no `..`, max 256 chars | Globs cannot reach outside the project (CWE-22) |
| `stages[].id` | string | required | `^[a-z][a-z0-9_-]{0,31}$`, unique | |
| `stages[].on` | string or list | required | `universal`, `linux`, `windows`, `macos`, or `all` / `failing` alone | Only copies the flow targets |
| `stages[].tools` | list | all toolkits of the copy | toolkit names | Narrows tools only |
| `stages[].run` | map kind → argv list | none | at most 32 args, 4096 bytes; argv only, no shell string | No shell parsing (CWE-78); still needs the exec approval |
| `stages[].parallel` / `edit` / `sync_back` | bool | preset's | | `edit: false` stages get read-only tools |
| `stages[].max_rounds` | int | 1 | 1-10 | Bounds model loops (CWE-400) |
| `stages[].rerun` | list | none | earlier stage ids | |
| `models` | map | gateway routing | key `default` or a stage id; value a model name or `same` | Cannot reach models the key may not use |
| `approvals.writes` | string | `ask`, or `auto-in-copy` when the owner allows | `ask`, `auto-in-copy` | Asking for more than the owner allows is an error |
| `approvals.exec` | string | `ask`, or `auto-in-sandbox` when the owner allows | `ask`, `auto-in-sandbox` | Same |
| `limits.max_steps` | int | gateway limit | 1-1000, at most the gateway's | |
| `limits.wall_minutes` | int | gateway limit | 1-1440, at most the gateway's | |
| `persist_universal` | bool | setup default | | |
| `network` | string | `none` | `none`, `registries` | `registries` needs the operator and the owner |
| `instructions` | path | none | `.md` or `.txt` inside the project, no `..` | Text is shown to the model as untrusted project notes |
| `windows.backends` | list | gateway and owner list (default `vm`, `appcontainer`, `codex-elevated`, `windows-mxc`) | `vm`, `appcontainer`, `codex-elevated`, `windows-mxc`, in preference order | Narrow only (`policy_narrow_only`). `codex-restricted` is refused (`flow_invalid`): it limits neither reads nor network. No allowed backend online gives `no_capacity`, never a weaker backend |
| `linux.backends` | list | gateway and owner list (default `container`, `linux-native`); `container` only when neither names one | `container` (the container runner), `linux-native` (built-in native sandbox, ADR-057), in preference order | Narrow only (`policy_narrow_only`); an unknown name is `flow_invalid`. Decides where the Linux (default) copy goes. No allowed backend online gives `no_capacity`, never another backend. Added 2026-12-06 |
| `licence.required` | list | none | the 11 registry flags: `permissive`, `commercial-allowed`, `attribution`, `copyleft`, `share-alike`, `non-commercial`, `use-restrictions`, `rail`, `unknown`, `test-fixture`, `per-voice-dataset-license-varies` | A flag not in the registry is `flow_invalid`. The flow's set must be a subset of the owner's ceiling (`policy_narrow_only`) |
| `licence.accepted` | list | none | licence ids from the 17-id registry (e.g. `apache-2.0`, `mit`) or SPDX expressions whose ids all resolve (e.g. `"Apache-2.0 OR MIT"`) | An id or expression that does not resolve against the registry is `flow_invalid`. The flow's set must be a subset of the owner's ceiling (`policy_narrow_only`) |
| `licence.unknown` | string | `ask` | `ask`, `stop`, `allow-this-request` | The policy for a model whose licence cannot be identified. The flow's value must not be more permissive than the owner's ceiling (`policy_narrow_only`) |
| `licence.deny_use` | list | none | `train`, `redistribute`, `copy-outputs` | Uses the accepted set must permit. The flow's set must be a superset of the owner's ceiling (`policy_narrow_only`) |
| `licence.on_unresolved` | string | `ask` | `ask`, `stop`, `allow-this-request` | The policy for a model whose descriptor is missing altogether. The flow's value must not be more permissive than the owner's ceiling (`policy_narrow_only`) |

Unknown keys are errors with the key path, so typos never pass silently.

## Routes and who sets the ceiling

| Route | Role | What |
|---|---|---|
| `GET /v1/projects/{id}/flow` | viewer | effective flow of the main version; `?name=ci` reads `.p2p-ai/flows/ci.*`; `?preset=review` previews a preset |
| `POST /v1/projects/{id}/flow/validate` | viewer | checks `{text, path or format}` against the project's policy; `convert_to` returns the same flow in another form |
| `GET /v1/projects/{id}/flow/settings` | viewer | owner settings, gateway ceiling, effective result |
| `PUT /v1/projects/{id}/flow/settings` | owner | replaces the owner settings (send every field you want kept) |

The effective rights are the strictest of three layers:

1. **Gateway** (`GATEWAY_FLOW_*`, [configuration/gateway-compose.md](../configuration/gateway-compose.md)): copy kinds,
   sync methods, default preset, registries, step and time limits, image list. Auto exec also needs `GATEWAY_EXEC`.
2. **Owner** (`/flow/settings`): a subset of the gateway's kinds and methods (default `drafts` only), public
   trust, registries, auto writes, auto exec, default preset, keep universal copies.
3. **The file**: can only narrow what is left (`policy_narrow_only` otherwise).

A gateway with `GATEWAY_NODE_TRUST=public` treats every project as public, so `shared-volume` is refused.

```bash
curl -s -H "Authorization: Bearer $P2P_AI_API_KEY" $GW/v1/projects/$P/flow
curl -s -H "Authorization: Bearer $P2P_AI_API_KEY" -d @- $GW/v1/projects/$P/flow/validate <<'JSON'
{"path": "P2P-AI.md", "text": "---\np2p_flow: 1\nsync:\n  method: rsync\n---\n", "convert_to": "json"}
JSON
# 422 {"error":{"code":"flow_invalid","path":"sync.method","line":4,"message":"value not allowed"}}
```

Error codes: `flow_invalid`, `flow_too_large`, `flow_version_unsupported`, `flow_ambiguous` (with `files`),
`flow_not_found` (named flow), `flow_secret_refused`, `flow_unreadable`, `policy_narrow_only`. YAML forms report the
line of the key; TOML and JSON report the key path (and the line for syntax errors).

## Parser limits and refusals

Whole file 256 KiB, header 32 KiB, body 128 KiB; depth 8, 256 keys, lists of 64, strings of 4096 bytes, 16 stages.
YAML anchors, aliases, merge keys, custom tags and multiple documents are refused (billion-laughs, CWE-776). Duplicate
keys are refused in all forms. TOML dates and JSON trailing data are refused. Secret-looking values (API keys, private
key blocks, bearer tokens) in the header or the body are refused with the line number and never echoed
(CWE-798, CWE-532). Parser messages are rewritten so they never quote file content.

## How to change it safely, who approves

- The file is edited like any project file, but only the **project owner** can change `P2P-AI.md`, `AGENTS.md`, anything
  under `.p2p-ai/`, `.p2p/checks.json` or the file a flow names under `instructions`, and only with `confirm_flow_change: true` in the request
  ([project-drafts.md](../features/project-drafts.md)). Since 2026-12-26 this holds for a promote, a direct commit, a snapshot
  restore and the changes collected from a node's copy; the owner's first commit into an empty project needs no
  confirmation. The `git_commit` tool can never confirm, so a model cannot widen its own next run.
- The file can only **narrow** what the owner and the gateway allow; it can never add a right.

## Risks of misconfiguring it

- `sync.method: shared-volume` lets copies on one host see each other's live files; keep it for trusted projects.
- `approvals.exec: auto-in-sandbox` lets the model run commands in the sandbox without asking; the sandbox limits
  still apply, but review the `run` lists.
- `network: registries` lets package installs reach public registries; supply-chain risk (SLSA, NIST SP 800-161).

## Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `go.yaml.in/yaml/v3` | 3.0.6 (already used) | YAML node parsing | OSV query 2026-11-24: no advisories |
| `github.com/pelletier/go-toml/v2` | 2.4.3 (new direct) | TOML header | OSV query 2026-11-24: no advisories |
| `encoding/json` | Go standard library | JSON token walk | n/a |

## Test evidence

`internal/flow/flow_test.go` (four forms equal, about 55 hostile inputs, secrets and line numbers, globs, policy
narrowing, presets isolated, conversion round trips, fuzz target). PC runs are in
[HistoryTest/README.md](../../HistoryTest/README.md) under area `gateway-flow`.
