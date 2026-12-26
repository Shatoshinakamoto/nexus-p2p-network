# Universal sandbox, per-OS copies and the project flow file (design)

Status: **accepted 2026-11-23, ADR-035**. This page is the design; the sandbox runner and project flow files have been built since. Choices S1-S6 answered 2026-11-23 (section 10): every option is supported, with the recommended ones as defaults.
Thread: "Plan universal sandbox and configurable agent flow". Builds on the all-in-one volunteer setup
([volunteer-all-in-one.md](volunteer-all-in-one.md), ADR-025), the bundled setup in the desktop app
([bundled-setup.md](bundled-setup.md), ADR-034), the Nexus Engine plan ([nexus-engine-integration-design.md](nexus-engine-integration-design.md),
ADR-033: one copy per OS, OS-named tools), workspace sync ([node-workspace-sync.md](node-workspace-sync.md)), workspace
tools ([node-workspace-tools.md](node-workspace-tools.md)), agent runs ([agent-runs.md](agent-runs.md)), the sandbox
runner and its sessions ([sandbox-runner.md](sandbox-runner.md), [sandbox-sessions.md](sandbox-sessions.md)), the
developer images ([dev-images.md](dev-images.md)) and the container engine setting ([container-engines.md](container-engines.md)).

## Contents

1. [Overview](#1-overview)
2. [What exists today](#2-what-exists-today)
3. [How it works](#3-how-it-works)
4. [The universal sandbox container](#4-the-universal-sandbox-container)
5. [Copies and sync](#5-copies-and-sync)
6. [The project flow file `P2P-AI.md`](#6-the-project-flow-file-p2p-aimd)
7. [Built-in flows (presets)](#7-built-in-flows-presets)
8. [New and changed containers](#8-new-and-changed-containers)
9. [How it is secure](#9-how-it-is-secure)
10. [Decisions for the maintainer](#10-decisions-for-the-maintainer)
11. [Phases](#11-phases)
12. [How to use it (planned)](#12-how-to-use-it-planned)
13. [Dependencies](#13-dependencies)
14. [Limitations and known risks](#14-limitations-and-known-risks)
15. [Troubleshooting (planned errors)](#15-troubleshooting-planned-errors)
16. [Test evidence](#16-test-evidence)

## 1. Overview

The maintainer asked (2026-11-23) for three things on top of the all-in-one volunteer setup:

1. **A universal sandbox container on by default**, with its own toolkits, that holds the project's files and shares
   them with the Linux, Windows and macOS environments, kept in sync as needed.
2. **A file the user writes to control the default flow**, for example "let the model edit in the universal copy
   first, then sync and build, debug and fix directly inside the Linux, Windows and macOS copies with their own
   toolkits", plus advanced options; new containers are fine where needed.
3. Nexus Engine kept in step (docs, goals, tasks, references), and a wider brainstorm of what the network can do
   ([network-capabilities-brainstorm.md](network-capabilities-brainstorm.md)).

The design in one paragraph: every project gets a **universal copy** in a new hardened container with OS-neutral
tools (editors' tools, git without remotes, language servers, formatters, linters, unit tests, scanners, cross
compilers). The Linux, Windows and later macOS environments hold **OS copies**. By default copies never share a
writable folder; they sync through **draft lines** on the gateway (two more sync methods are opt-in, section 5.5), which are signed, content-addressed working versions that do not
touch the project's main version until the owner promotes them. A Markdown file with a small, strict YAML header,
**`P2P-AI.md`** at the project root, picks a flow (stages, which copy each stage edits, when to sync, how conflicts
end, which models and approvals) and gives the model plain-language instructions. The file can only narrow what the
gateway and the project owner allow; it can never widen it.

## 2. What exists today

| Piece | State on `main` (f90d67d) | Used here for |
|---|---|---|
| `deploy/volunteer/compose.yml` | Go node, optional Go gateway, host Ollama via `ollama-guard`, Linux sandbox runner (profile `linux`, `network_mode: none`, tmpfs `/work`), web tools, headless browser | the universal service sits beside the Linux sandbox with the same hardening |
| `compose.windows.yml` | Windows 11 VM (dockur, needs KVM) with `p2psandbox.exe` runners, `windows-bridge`, its own Go node `p2p-node-windows` | the Windows copy |
| Projects | versioned manifest on the gateway, snapshots, roles, portable-name checks (`portable_names.go`) | source of truth; draft lines are a new kind of manifest |
| Workspace sync | signed `workspace_materialize`, digest reuse, delta back with a version check, keep-list | sync between copies reuses it |
| Workspace tools | `fs-workspace` MCP toolkit in the Go node, signed `workspace_tool` | the same toolkit inside the universal container |
| Agent runs | gateway-run tool loop, approvals for writes, run `os` field (`linux`, `windows`, `macos` baseline) | the flow engine extends the run executor |
| ADR-033 plan (N5) | one copy per OS per project, tools named `linux.filesystem.read_file`, strict routing | adds the `universal` prefix |
| Developer images | `dev-core`, `dev-systems`, `dev-data`, `dev-web`, `dev-all` (Debian 12), UBI 9 and Ubuntu 26.04 variants | base of the universal image |
| Options list | `deploy/volunteer/options.json` (desktop app checkboxes, `setup.sh` flags) | new `universal` options |

Gaps this design closes: one copy per project at a time; the node copy and the sandbox `/work` are separate and the
model has no persistent, tool-rich place to edit; no way for a user to say how a run should move between OSes.

## 3. How it works

```mermaid
flowchart LR
  subgraph GW[Go gateway: source of truth]
    MAIN[(main version N)]
    D[(draft line run-42: D1, D2, ...)]
    FE[Flow engine in the run executor]
  end
  subgraph V[Volunteer machine: all-in-one setup]
    U[universal container<br/>universal copy + toolkits]
    L[Linux sandbox + Go node<br/>linux copy]
    W[Windows VM + p2p-node-windows<br/>windows copy]
  end
  M[Mac volunteer: macOS VM<br/>macos copy, later]
  MAIN -- materialize --> U
  U -- delta push --> D
  D -- materialize changed files --> L
  D -- materialize changed files --> W
  D -- materialize --> M
  L -- delta push (fixes) --> D
  W -- delta push (fixes) --> D
  D -- pull --> U
  D -- promote (owner approval, version check) --> MAIN
  FE -. stage-scoped tools .-> U & L & W & M
```

A run with the default flow (`universal-first`, section 7):

1. **Prepare.** The gateway reads the flow from `P2P-AI.md` in the project's main version (or a preset named in the
   run request), checks it against the gateway and owner policy, creates a draft line `run-<id>` at main version N,
   and materializes it to the copies the flow names (`targets`). Copies on the same machine fill from the node's
   content-addressed cache, so only missing files move.
2. **Edit (universal).** The model gets only `universal.*` tools: read, search, write, git status/diff, language
   server answers, format, lint, unit tests. Writes follow the project's approval rules.
3. **Sync out.** `universal.sync.push` (or the flow's automatic step) uploads the universal copy's changes as draft
   D1; every OS copy then materializes D1 (changed files only).
4. **Build and test (each OS, in parallel).** The model, or the flow's fixed `run` commands, builds and tests with
   `linux.build.*` and `windows.build.*`. Results come back as untrusted tool output.
5. **Debug (only the failing OSes).** The model gets the failing OS's tools (`windows.filesystem.*`,
   `windows.shell.*`), fixes directly there, re-runs, at most `max_rounds` times.
6. **Sync back.** The OS copy's fix becomes draft D2 against base D1. If the universal copy (or another OS copy)
   changed the same path since D1, the flow's `conflicts` rule applies (default `stop`: the run pauses and shows both
   diffs). The universal copy and the other OS copies pull D2, and their tests run again.
7. **Converge.** When every required target passes on the same draft version, the run proposes **promote**. The owner
   approves; the gateway commits the draft as main version N+1 with the normal version check (and, when asked, one
   of the three `git_commit` modes from [git-commit-tool.md](git-commit-tool.md)).

The flow engine is part of the Go gateway's run executor, not a new service: the gateway already runs every tool
loop (ADR-033 point 3), checks keys, roles, trust levels and approvals, and holds the projects.

## 4. The universal sandbox container

### 4.1 What it is

A new compose service `universal` (profile `universal`, **on by default**) running a new runner mode of `p2psandbox`:
a **persistent workspace runner**. It differs from the Linux sandbox in one way: `/work` is a named volume that keeps
project copies between steps (`/work/<workspace_id>/`, size quota per project), instead of a tmpfs cleared per job.
Everything else keeps the sandbox runner's hardening (section 9).

The Go node talks to it over a Unix socket, exactly as with the Linux sandbox: the gateway sends signed commands to
the node, the node forwards the unchanged envelope, the runner checks the Ed25519 signature again.

### 4.2 Why a separate container and not the Linux sandbox

| | Universal | Linux OS copy |
|---|---|---|
| Purpose | edit, understand, check code in an OS-neutral place | prove the code works on that OS |
| Life | the whole run (and kept, opt-in, between runs) | per run |
| Tools | language servers, formatters, linters, scanners, cross compilers | the OS's own toolchain, shell, services |
| Image | larger, changes with toolkits | small, matches what users run |

Keeping them apart means a heavy toolkit never changes the "is it really Linux like users have it" answer, and the
Linux copy can be any of the existing images (Debian 12, UBI 9, Ubuntu 26.04).

### 4.3 Toolkits inside the universal container

Each toolkit is an MCP server started by the runner's tool host under the same limits as `fs-workspace`
([node-workspace-tools.md](node-workspace-tools.md)). Tool names follow ADR-033: `universal.<toolkit>.<tool>`, shown
as `universal:<toolkit>`.

| Toolkit | Tools (first set) | Notes |
|---|---|---|
| `filesystem` | the `fs-workspace` 1.1 tools | same code, run inside the container |
| `git` | `status`, `diff`, `log`, `show`, `blame`, `commit_local`, `branch_local` | no remotes, no hooks, no credentials (section 9.4) |
| `code` | `definition`, `references`, `symbols`, `diagnostics`, `rename_preview`, `hover` | language servers: gopls, rust-analyzer, pyright, typescript-language-server, clangd |
| `quality` | `format`, `lint`, `typecheck` | the existing quality toolkit ([quality-toolkit.md](quality-toolkit.md)) moved here |
| `build` | `run` (argument list, no shell), `test`, `bench` | runs in the container with no network; wall and output caps |
| `security` | `secrets_scan` (gitleaks), `deps_scan` (osv-scanner, offline database), `sast` (semgrep, pinned rules) | results are advisory, never block on their own |
| `cross` | `build_for` (Windows via mingw-w64 or zig cc; Linux arm64 via zig cc) | macOS needs Apple's SDK: not bundled (licence), section 14 |
| `sync` | `status`, `diff_to`, `push`, `pull`, `targets` | section 5 |

### 4.4 Sizes

| Image | Base | Content | Use |
|---|---|---|---|
| `universal-lite-debian12` | `dev-all-debian12` | + language servers, git config, gitleaks, osv-scanner, tool host | **default** |
| `universal-full-debian12` | `universal-lite-debian12` | + .NET SDK, JDK, zig, mingw-w64, semgrep | opt-in checkbox |
| `universal-lite-ubi9` | `dev-core-ubi9` + data/systems | same as lite on Red Hat UBI 9 | for RHEL/FIPS volunteers |

All versions pinned by digest and lock file, as the dev images are today; the build scripts record every package in
the image's SBOM.

## 5. Copies and sync

### 5.1 Copies

A **copy** is one materialized project version in one environment. Kinds: `universal`, `linux`, `windows`, `macos`.
A project can hold at most one copy of each kind per draft line (ADR-033 N5 extended with `universal`). The gateway
lists them at `GET /v1/projects/{id}/copies` (kind, node, image, draft version, state, last sync, disk use).

### 5.2 Draft lines

A **draft line** is a new gateway record: a manifest chain `D1, D2, ...` that starts at a main version and belongs to
one run (or to a person, for manual work). It uses the same records, digests and portable-name checks as the main
manifest, and its files are owned by the project. Drafts never change main. **Promote** commits a draft as the next
main version with the existing version check: if main moved, the gateway answers `409 version_conflict` and offers a
rebase (merge of the draft's changes onto the new main, stopping on same-path conflicts).

Why drafts and not direct commits to main: syncing several times per run would otherwise create many main versions
that no person approved, and every sync would need the editor role at commit time.

### 5.3 Sync rules

| Rule | Default | Options in `P2P-AI.md` |
|---|---|---|
| direction | universal to OS copies; OS fixes back to the draft, then to the others | `one-way` (OS copies never push) |
| when | after each stage | `after-stage`, `after-write` (debounced), `manual` |
| conflicts | `stop` and show both diffs | `prefer-universal`, `prefer-os`, `ask-model` (the model writes the merged file, which then needs approval) |
| include / exclude | everything but build outputs and caches (`.git/`, `node_modules/`, `target/`, `bin/`, `obj/`, `dist/`, `__pycache__/`) | glob lists |
| line endings | `keep` the bytes | `native` converts text files on Windows copies and back on push (risky, opt-in) |
| file modes | executable bit kept in the manifest (new optional field `mode`, 0644 or 0755 only) | none |
| big files | 50 MiB per file, 2 GiB per draft | lower only |

Portability checks run on every push: case collisions, Windows reserved names and characters, paths over 260
characters (warning for Windows targets), symbolic links refused, Unicode look-alikes (the existing
`portable_names.go`).

### 5.4 Same-machine fast path

Today a node already reuses files it holds with the same digest. The plan adds one node-level content-addressed
cache (read-only to runners, written only by the node after the digest check) shared by the node's copies. The
universal container, the Linux copy and, through `windows-bridge`, the Windows node then fill each other's changes
without the gateway sending the bytes again; the gateway still signs every manifest, so trust does not change.

### 5.5 Sync methods (choice S2, answered 2026-11-23: all three)

Three methods are supported; a project picks one with `sync.method` (the flow file) and the owner's settings can
forbid any of them. All three end the same way: only an approved promote changes main, through a draft.

| Method | `sync.method` | Default | Where it works | How it works | Isolation and controls |
|---|---|---|---|---|---|
| Gateway draft lines + same-machine cache | `drafts` | **yes** | any machines | sections 5.2-5.4 | signed manifests, digest per file, no shared writable folder |
| Shared volume on one machine | `shared-volume` | no (opt-in checkbox "Fast local sync") | all copies on one volunteer machine only; the gateway refuses it when a target is elsewhere | the universal copy is a named volume; the Linux copy mounts it **read-only** with its own writable overlay layer (overlayfs upper folder per copy); the Windows VM sees it as a read-only SMB share and writes to its own folder. A copy's changes are its overlay or folder, turned into a draft by the node like any delta | no copy can write into another's files; overlay changes go through the same sync-back checks (symlinks, hooks, flow files, size). Weaker than `drafts` because copies read each other's live files and share one kernel page cache: **SECURITY-WARNING** for untrusted projects; refused for projects at the `public` trust level |
| Git inside the containers | `git` | no (opt-in) | any machines | the universal copy holds a git repository; OS copies are clones. Moving commits uses **git bundles** carried as draft files through the gateway (no git network protocol, no remotes); the node verifies each bundle (`git bundle verify`) and applies it with fast-forward only, conflicts stop | git runs with the hardened config of section 9.4 everywhere (no hooks, fsmonitor, filters, remotes, credentials); bundles are size-capped and treated as untrusted; the draft still records the resulting manifest, so promote and audit work as for `drafts` |

The model sees the same `sync` tools (`status`, `diff_to`, `push`, `pull`) for every method; with `git` it also gets
`git.log` across copies. Switching method needs no new copies: the next sync uses it.

## 6. The project flow file `P2P-AI.md`

### 6.1 Format (choice S1, answered 2026-11-23: all four)

**Answered 2026-11-23: all four formats are supported.** Markdown with a YAML header (`P2P-AI.md`) is the default,
the one the desktop app and IDE flow editors write and the one the docs teach; the other three are accepted for
people and tools that prefer them. All four map to **one schema** (`schemas/p2p-ai-flow.schema.json`, planned), go
through the same checks and give the same effective flow.

| Form | File | Settings | Instructions for the model | Parser |
|---|---|---|---|---|
| **A. Markdown + YAML header (default)** | `P2P-AI.md` | header between `---` lines | the Markdown body | `go.yaml.in/yaml/v3` (already in the gateway) |
| B. Markdown + TOML header | `P2P-AI.md` | header between `+++` lines | the Markdown body | a pinned Go TOML library (new dependency, CVE-checked when added) |
| C. Pure YAML | `.p2p-ai/flow.yaml` | whole file | `instructions:` key (a file path, default `.p2p-ai/instructions.md`) | `go.yaml.in/yaml/v3` |
| D. JSON | `.p2p-ai/flow.json` | whole file | same `instructions:` key | Go standard library `encoding/json` with `DisallowUnknownFields` |

Rules shared by all four:

- **One source per project.** If more than one of `P2P-AI.md`, `.p2p-ai/flow.yaml` and `.p2p-ai/flow.json` exists,
  the run stops with `flow_ambiguous` and names the files (fail closed; no silent precedence a model could exploit).
- **Same limits**: at most 32 KiB of settings, depth 8, 256 keys, unknown keys are errors, duplicate keys are errors.
- **YAML** (A, C): strict subset, no anchors, aliases, tags, merge keys or multiple documents.
- **TOML** (B): no date-time types in the schema; arrays of tables only where the schema has lists (`[[stages]]`).
- **JSON** (D): no comments; numbers must be integers where the schema says so.
- The **instructions** (Markdown body or the `instructions` file) are plain-language notes for the model ("our Windows
  build uses MSVC, never edit `vendor/`"). They are added to the run's system line as project instructions and have
  no power over tools, approvals or targets.
- `POST /v1/projects/{id}/flow/validate` takes any of the four and can **convert** between them, so a project can
  switch format without retyping.

Why Markdown + YAML is the default: people already know the pattern (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, static
site front matter); one file carries both what the gateway enforces and what the model should know; diffs read well
in review; and the gateway already ships `go.yaml.in/yaml/v3`.

Named flows for different jobs can live in `.p2p-ai/flows/<name>.md` (or `<name>.yaml`, `<name>.json`, in any of the four forms; one file per name); a run picks one with
`"flow": "<name>"`. `AGENTS.md`, when present, is added to the instructions too (read-only interoperability with
other coding agents).

### 6.2 Example

```markdown
---
p2p_flow: 1                      # format version; the gateway refuses unknown versions
preset: universal-first          # start from a built-in flow (section 7), then change it below
targets:
  required: [linux, windows]     # must pass before promote is offered
  optional: [macos]              # used when a Mac volunteer copy is online; never blocks
images:
  universal: universal-lite-debian12
  linux: dev-systems-debian12
  windows: windows11-dev         # the VM's toolkit set
sync:
  when: after-stage
  conflicts: stop
  exclude: ["vendor/**", "*.log"]
stages:
  - id: edit
    on: universal
    tools: [filesystem, git, code, quality, build]
  - id: test
    on: [linux, windows]
    run:                         # fixed commands, argument lists, no shell
      linux:   ["make", "test"]
      windows: ["powershell", "-NoProfile", "-File", "scripts/test.ps1"]
    parallel: true
  - id: debug
    on: failing                  # only the OSes whose test stage failed
    edit: true                   # the model may fix directly in that OS copy
    max_rounds: 3
  - id: converge
    sync_back: true
    rerun: [test]
models:
  edit: qwen3-coder:30b
  debug: same
approvals:
  writes: ask                    # ask | auto-in-copy (auto only inside copies; promote always asks)
  exec: auto-in-sandbox
limits:
  max_steps: 80
  wall_minutes: 45
---

# Project notes for the model

- The Windows build uses PowerShell 5.1; do not use PowerShell 7 syntax.
- Never edit files under `vendor/`.
```

### 6.3 Header keys

| Key | Type | Default | Allowed | Effect and security note |
|---|---|---|---|---|
| `p2p_flow` | integer | required | `1` | format version; unknown version: run refused (fail closed) |
| `preset` | string | `universal-first` | names in section 7 | starting point; later keys change it |
| `targets.required` | list | `[linux]` | `linux`, `windows`, `macos` | OS copies that must pass; each must exist on a node the project's trust level allows |
| `targets.optional` | list | `[]` | same | used when online |
| `images.<kind>` | string | setup default | allow-listed image names | only images in the gateway's signed image list; unknown names refused (CWE-494) |
| `sync.when` | string | `after-stage` | `after-stage`, `after-write`, `manual` | |
| `sync.method` | string | `drafts` | `drafts`, `shared-volume`, `git` | section 5.5; `shared-volume` only when all targets are on one machine and the project is not `public` |
| `sync.conflicts` | string | `stop` | `stop`, `prefer-universal`, `prefer-os`, `ask-model` | `ask-model` writes need approval |
| `sync.include`, `sync.exclude` | lists of globs | see 5.3 | at most 64 entries, 256 characters each, linear-time glob matcher | no regular expressions (CWE-1333) |
| `sync.line_endings` | string | `keep` | `keep`, `native` | |
| `stages[]` | list | from preset | at most 16 | |
| `stages[].on` | string or list | | copy kinds, `failing`, `all` | |
| `stages[].tools` | list | all tools of that copy | toolkit names | can only remove tools |
| `stages[].run` | map OS to argument list | none | at most 32 arguments, 4 KiB | run without a shell (CWE-78, CWE-88) |
| `stages[].edit` | bool | `true` for edit stages, `false` for test | | |
| `stages[].max_rounds` | integer | 3 | 1-10 | |
| `models.<stage>` | string | run's model | served models | model names are checked, not trusted |
| `approvals.writes` | string | owner setting | `ask`, `auto-in-copy` | can only be stricter than the owner's setting |
| `approvals.exec` | string | owner setting | `ask`, `auto-in-sandbox` | same |
| `limits.max_steps`, `limits.wall_minutes` | integers | gateway limits | up to the gateway limits | |
| `persist_universal` | bool | `false` (setup default can be changed, S5) | | keep the universal copy between runs (disk quota applies) |
| `network` | string | `none` (setup default can be changed, S6) | `none`, `registries` | `registries` only when the owner allows it and the egress proxy is on; installs need lock files with hashes |
| `licence.required` | list | none | the 11 registry flags: `permissive`, `commercial-allowed`, `attribution`, `copyleft`, `share-alike`, `non-commercial`, `use-restrictions`, `rail`, `unknown`, `test-fixture`, `per-voice-dataset-license-varies` | A flag not in the registry is `flow_invalid`; the flow's set must be a subset of the owner's ceiling (`policy_narrow_only`) |
| `licence.accepted` | list | none | licence ids from the 17-id registry (e.g. `apache-2.0`, `mit`) or SPDX expressions whose ids all resolve | An id or expression that does not resolve against the registry is `flow_invalid`; the flow's set must be a subset of the owner's ceiling (`policy_narrow_only`) |
| `licence.unknown` | string | `ask` | `ask`, `stop`, `allow-this-request` | Policy for a model whose licence cannot be identified; the flow's value must not be more permissive than the owner's ceiling (`policy_narrow_only`) |
| `licence.deny_use` | list | none | `train`, `redistribute`, `copy-outputs` | Uses the accepted set must permit; the flow's set must be a superset of the owner's ceiling (`policy_narrow_only`) |
| `licence.on_unresolved` | string | `ask` | `ask`, `stop`, `allow-this-request` | Policy for a model whose descriptor is missing altogether; must not be more permissive than the owner's ceiling (`policy_narrow_only`) |

Effective settings are always **the strictest** of: gateway admin policy, project owner settings, the flow file, the
run request. Secrets are never accepted in the file; values that match the secret-scanner rules are refused.

### 6.4 Who can change it

The gateway reads `P2P-AI.md` **from the project's main version**, never from a copy or draft. A model write to
`P2P-AI.md` or `.p2p-ai/**` is always a separate approval labelled "changes the project flow", and it only takes
effect after promote, in the next run. So a prompt-injected model cannot widen its own tools mid-run.

### 6.5 Planned routes

| Route | Role | What |
|---|---|---|
| `GET /v1/projects/{id}/flow` | viewer | the parsed, effective flow and where each value came from |
| `POST /v1/projects/{id}/flow/validate` | viewer | checks a candidate file; errors with line numbers |
| `POST /v1/agents/runs` field `flow` | editor | preset name, flow name, or `"file"` (default when `P2P-AI.md` exists) |
| `GET /v1/projects/{id}/copies` | viewer | copies and their states |
| `GET /v1/projects/{id}/drafts`, `GET .../drafts/{d}` | viewer | draft lines and versions |
| `POST /v1/projects/{id}/drafts/{d}/promote` | owner or editor with approval | commit a draft as main |

Every route gets its page in `docs/api/` when built (`scripts/check_api_docs.py`).

## 7. Built-in flows (presets)

Answered 2026-11-23 (S3, all three): `universal-first`, `os-direct` and `universal-only` are all first-class choices
for the default. The setup ships `universal-first`; the desktop app's flow settings, the project's flow page and
the gateway owner setting `GATEWAY_FLOW_DEFAULT_PRESET` (planned) pick another default for projects without a flow
file.

| Preset | Stages | For |
|---|---|---|
| `universal-first` (**default**) | edit in universal, test on each target, debug failing OS copies, sync back, converge | most projects |
| `os-direct` | edit directly in each OS copy (one at a time), sync between them through the draft | OS-specific code (drivers, installers, shell scripts) |
| `universal-only` | edit and test in universal; OS copies only for a final check | libraries, docs, quick fixes |
| `matrix-test` | no edits; build and test on every target, report | checking a branch or a pull request |
| `review` | read-only tools everywhere, a written report | audits, onboarding |
| `port` | one draft line per target OS, each edited on its own, merged at the end with conflict stops | porting work, advanced |

## 8. New and changed containers

| Container | New? | Profile / default | Why |
|---|---|---|---|
| `universal` | new | `universal`, on | section 4 |
| `sandbox` (Linux) | changed: holds the `linux` copy's jobs, image picked per flow | `linux`, on | unchanged hardening |
| `windows` + `p2p-node-windows` | changed: copy kind `windows` with OS-named tools (ADR-033 N5) | `windows`, auto when KVM works | |
| `macos` (Mac volunteers) | new, later (ADR-033 N8/N10) | `macos`, off | real macOS copy |
| `pkg-cache` | new, optional | `registries`, off | read-through cache for npm, PyPI, crates.io and the Go proxy behind the egress allow-list, so installs are fast and every package is hash-checked once |
| `services` (per flow) | new, optional, later | off | throw-away Postgres or Redis for tests, on the run's own internal network |

The desktop app gets these checkboxes in `options.json` (with hover hints): "Universal sandbox (recommended)",
"Universal sandbox: full toolkit (larger download)", "Keep universal copies between runs", "Package registries for
sandboxes (through the egress allow-list)". The flow editor in the desktop app and the IDE writes `P2P-AI.md`
through a form with the schema, so most people never edit YAML.

## 9. How it is secure

### 9.1 Trust boundaries

- Caller and model output to gateway: everything a model proposes is untrusted (OWASP LLM01).
- Gateway to volunteer node: signed commands only (Ed25519, TTL, replay cache), as today.
- Node to universal container: Unix socket, envelope re-checked by the runner.
- Between copies: only through signed manifests with SHA-256 per file; no shared writable folder.
- Project content to model: repository files, the flow body and tool output are data, not instructions to the
  gateway.

### 9.2 Threats (STRIDE) and controls

| Threat | Control | Reference |
|---|---|---|
| Model edits `P2P-AI.md` to give itself more tools or auto-approvals | flow read from main only; edits need a labelled approval and take effect after promote; header can only narrow policy | CWE-15, CWE-269, NIST AC-6, AC-3 |
| Prompt injection in repository files or the flow body | body has no power over policy; tool output marked untrusted; approvals for writes and exec | OWASP LLM01, CWE-1427 |
| Malicious YAML (alias bombs, huge input, tags) | strict subset parser, size, depth and key limits, unknown keys refused | CWE-776, CWE-400, CWE-20 |
| A compromised OS build writes files that sync back and run in universal or on another OS | sync back is a diff with caps; `.git/`, `.p2p-ai/`, `P2P-AI.md`, hooks, symlinks refused or approval-only; executable-bit changes flagged; each copy is its own sandbox | CWE-494, CWE-59, NIST SI-7 |
| Tampered files between copies | signed manifests, digests checked on every file, drafts owned by the project | CWE-345, NIST SI-7, SC-8 |
| Container escape from universal | `network_mode: none`, all capabilities dropped, `no-new-privileges`, read-only root, non-root UID 10003, pids/memory/CPU limits, default seccomp, SELinux label kept, no engine socket | CIS Docker 5.x, NSA/CISA Kubernetes guide, NIST SC-39 |
| Git as an attack path (hooks, `core.fsmonitor`, filters, remotes) | system gitconfig sets `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `protocol.allow=never`, no credential helper; filter drivers not run | CWE-78, CWE-829 |
| Supply chain on package installs | `network: none` default; registries only through the egress allow-list and `pkg-cache`; lock files with hashes required | NIST SP 800-161, SLSA, CWE-494 |
| Too many copies, rounds or big files (denial of service) | per-project copy limit, `max_rounds`, step and wall limits, draft and file size caps, disk quota on the universal volume | CWE-400, CWE-770 |
| Project files reach a volunteer the owner does not trust | `targets` limited to nodes the project's trust level allows; workspace sync stays off by default | NIST AC-4, CWE-359 |
| Secrets in the flow file | refused by the validator; no secrets in containers; secret references come later through the gateway | CWE-798, CWE-312 |
| Lost evidence of who did what | every sync, promote, approval and flow change is an audit event with run, key and draft ids | NIST AU-2, AU-3, AU-12 |
| Path tricks across OSes | portable-name checks, no absolute paths, no `..`, Windows device names refused | CWE-22, CWE-706 |

### 9.3 Fail-closed rules

Unknown flow version, invalid header, missing required target, unreachable copy: the run stops with a clear error.
A missing `P2P-AI.md` means the `universal-first` preset with owner defaults, never "everything allowed".

### 9.4 Git inside universal

The `git` toolkit runs `git` with a fixed argument list, the system config shipped read-only in the image (the
settings in 9.2), `GIT_CONFIG_GLOBAL=/dev/null`, `HOME` in the copy's private folder, and
`safe.directory` set to the copy only. It never fetches or pushes; publishing to a forge stays the owner's own
`git_commit` mode.

This plan does not by itself make the setup compliant with any of these standards; that needs an assessment.

## 10. Decisions for the maintainer

| | Question | Recommended | Alternatives |
|---|---|---|---|
| S1 | Format of the user's flow file | `P2P-AI.md`: Markdown body + strict YAML header. **Answered 2026-11-23: all four** (Markdown + YAML default; Markdown + TOML, pure YAML and JSON also accepted; one source per project) | |
| S2 | How copies stay in sync | Gateway draft lines with a same-machine cache. **Answered 2026-11-23: all three** (`drafts` default; `shared-volume` and `git` opt-in, section 5.5) | |
| S3 | Default flow when no file exists | `universal-first`. **Answered 2026-11-23: all three** selectable as the default; ships with `universal-first` (section 7) | |
| S4 | Universal image | Debian 12 lite by default. **Answered 2026-11-23: all options** (lite default; full and UBI 9 selectable in setup and per flow via `images.universal`) | |
| S5 | Universal copies between runs | Thrown away unless kept. **Answered 2026-11-23: both supported**: setup checkbox "Keep universal copies between runs" (off by default) sets the default, `persist_universal` overrides per project within the disk quota | |
| S6 | Package installs in sandboxes | Off by default. **Answered 2026-11-23: all supported**: setup checkbox (off by default) can turn `registries` on for the machine; owners can forbid it; always through the egress allow-list and `pkg-cache`, hash-pinned | |

## 11. Phases

Each phase is its own PR, tested locally (cloud container and the Windows PC, no GitHub Actions runs) with
HistoryTest evidence. Releases stay paused.

| Phase | What | Repository | Depends on |
|---|---|---|---|
| U0 | This design, ADR-035, Nexus Engine docs | P2P-AI, nexus-engine | (this PR) |
| U1 | Copies per kind and draft lines on the gateway (with ADR-033 N5: OS-named tools, strict routing, `universal` prefix). **Built 2026-11-24:** draft lines (U1a, [project-drafts.md](project-drafts.md)), one node copy per kind for default and Windows (U1b, [node-workspace-sync.md](node-workspace-sync.md)); **Built 2026-11-30:** OS-named tools for direct calls (`linux.`, `windows.`, `gateway.`; strict routing, `os_prefix_required`; agent runs and MCP follow with the flow engine); Windows sandbox backends for Windows copies (`vm`, `appcontainer`, Codex modes; with the Codex Windows sandbox helper) | P2P-AI | S2 |
| U2 | `universal-lite-debian12` image, persistent runner mode, compose service, options, isolation probe. **Built 2026-11-30 (U2a):** copy kind `universal` on the gateway (placement, `universal.` tools, copy kinds policy) and `P2P_SANDBOX_COPY_KIND` in p2psandbox. **Built 2026-11-30 (U2b):** image `universal-lite-debian12`, overlay `compose.universal.yml`, `setup.sh --universal`; full and UBI 9 images, persistent copies (S5) and an isolation probe next | P2P-AI | S4, S5 |
| U3 | Universal tool host: `filesystem`, `git`, `code`, `quality`, `build`, `sync` toolkits | P2P-AI | U1, U2 |
| U4 | Sync push/pull/promote, conflict rules, portability checks, same-machine cache (`drafts`). **Built 2026-11-24 (U4a):** node copies of a draft and collections into the draft ([node-workspace-sync.md](node-workspace-sync.md)); portability checks and the cache still to do | P2P-AI | U1 |
| U4b | `shared-volume` (read-only mounts + per-copy overlay, SMB share for the VM) and `git` (bundles through drafts) sync methods | P2P-AI | U4 |
| U5 | Flow parsers for all four forms (S1), JSON Schema, convert route, presets, flow engine (stage-scoped tools), flow routes and docs. **Built 2026-11-24:** parsers, presets, policy, convert, flow routes and owner settings ([files/flow-file.md](../files/flow-file.md)); JSON Schema and the flow engine still to do | P2P-AI | S1, S3, U3, U4 |
| U6 | Desktop app flow editor and checkboxes; IDE and VS Code views (copies, sync state, per-OS diffs) | P2P-AI, P2P-AI-IDE | U5 |
| U7 | `universal-full` and UBI 9 images, `security` and `cross` toolkits, `pkg-cache` | P2P-AI | S6 |
| U8 | macOS copies (ADR-033 N10) join flows | P2P-AI | N8 |
| U9 | Nexus: stage-grouped ToolCards, Airlock for build logs, P2P-AI profile accepts `universal.` names | nexus-engine, P2P-AI | ADR-033 N1, N4 |

## 12. How to use it (planned)

1. In the desktop app, keep "Universal sandbox (recommended)" ticked and press Set up (or `setup.sh --universal on`).
2. In a project, open **Flow** and pick a preset, or write `P2P-AI.md` at the project root (section 6.2).
3. Check it: `POST /v1/projects/{id}/flow/validate`, or the editor's live check.
4. Start a run: `POST /v1/agents/runs` with `{"project_id": "...", "model": "...", "flow": "file", "messages": [...]}`.
5. Watch the copies and drafts in the app or IDE; approve writes, then approve promote.

## 13. Dependencies

| Name | Version | Purpose | CVE status |
|---|---|---|---|
| `go.yaml.in/yaml/v3` | v3.0.6 (already in `P2P-AI-Gateways/Go/go.mod`) | YAML header and pure YAML parsing (node walk that refuses aliases and tags) | checked 2026-11-23 with OSV, see the HistoryTest run |
| Go TOML library (candidates `github.com/pelletier/go-toml/v2`, `github.com/BurntSushi/toml`) | picked and pinned in phase U5 | TOML header (form B) | checked when added (CLAUDE.md section 2) |
| `encoding/json` | Go standard library | JSON form (D) | follows the Go toolchain's security releases |
| pyright 1.1.414, typescript 5.9.3, typescript-language-server 5.3.0, gopls v0.24.0, gitleaks v8.30.1, osv-scanner v2.7.1 | pinned 2026-11-30 (U2b; `deploy/universal-tools/`, Dockerfile) | universal-lite image | OSV.dev 2026-11-30: none; govulncheck: none reachable |
| semgrep, zig, mingw-w64, .NET SDK, JDK | to be pinned in phase U7 (universal-full) | universal toolkits | checked when pinned (Section 2 of CLAUDE.md) |

No dependency is added by this design PR.

## 14. Limitations and known risks

- **macOS cross builds** need Apple's SDK, which may not be redistributed; macOS builds happen only on a real macOS
  copy (Mac volunteers), never in universal.
- **Windows copies need KVM** (the Windows VM); Docker Desktop on Windows has none, so most Windows volunteers get
  `windows-skipped: kvm-missing` until a Hyper-V or real-Windows runner exists. A flow that requires `windows` then
  waits for a capable volunteer.
- **Disk**: universal + Linux + Windows copies triple a project's disk use on a volunteer; quotas and throw-away
  copies (S5) limit it.
- **Tool lists grow** with every copy kind (four times the tools); stage-scoped tools and Nexus ToolCards (U9) keep
  the prompt small. Small models still pick wrong tools more often; the strict OS prefix answers with a corrective
  error.
- **Line-ending conversion** (`native`) can corrupt files that look like text; keep `keep` unless needed.
- A flow file is project content; people who can promote can change it. Promote rights must stay with trusted
  editors.

## 15. Troubleshooting (planned errors)

| Error | Meaning | Fix |
|---|---|---|
| `flow_invalid` (line, key) | header failed the schema or the YAML subset | fix the line named; use the editor's check |
| `flow_ambiguous` | more than one flow file in the project (`P2P-AI.md`, `.p2p-ai/flow.yaml`, `.p2p-ai/flow.json`) | keep one; the validate route can convert between formats |
| `flow_version_unsupported` | `p2p_flow` is newer than the gateway | update the gateway or use version 1 |
| `target_unavailable: windows` | no copy of that kind can run (no KVM, trust level, offline) | make it optional, or add a capable volunteer |
| `sync_conflict` | the same path changed in two copies since the base draft | pick a side in the app, or let the model merge with approval |
| `os_prefix_required` | an unprefixed tool call with several copies | the model retries with `linux.` or `windows.` |
| `policy_narrow_only` | the file asked for more than the owner allows | remove the key or ask the owner |

## 16. Test evidence

Design only. Docs checks: [first run](../../HistoryTest/runs/2026-11-23_215032Z_docs_bab6845/RUN.md) and [after the answers](../../HistoryTest/runs/2026-11-23_215930Z_docs_145e22f/RUN.md), both pass.
