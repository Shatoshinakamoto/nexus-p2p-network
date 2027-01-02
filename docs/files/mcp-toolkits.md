# MCP toolkit registry (`deploy/toolkits/*.json`)

One manifest per MCP toolkit. The registry is the single list of which toolkits exist, what each can do, and how
risky each tool is. It implements slice T1 of [ADR-019](../DECISIONS.md).

## What it is, who reads it

| Item | Value |
|---|---|
| Location | `deploy/toolkits/<name>.json`, one file per toolkit; the file name must equal `name` |
| Format | JSON, one object, `registry_version: 1`; unknown keys are refused by the test |
| Read by | the gateway's test `TestToolkitRegistryMatchesTable` (`internal/gateway/tool_registry_test.go`); people and the image presets that decide which toolkits an image bundles |
| Not read at run time | the gateway builds `GET /v1/toolkits` from its compiled tool table, never from these files, so editing a manifest cannot widen what a model may call |

The test fails when a manifest and the table disagree: a tool missing on either side, a different access class, a
different kind or version, a tool listed as `available` that the table does not have, or the `fs-workspace` manifest
digest differing from the one pinned in the node's `toolkits.go`. A change to a toolkit therefore needs the manifest,
the table and (for host kinds) the node toolkit changed together, in one reviewed pull request.

## Keys

| Key | Type | Required | Allowed values | Meaning |
|---|---|---|---|---|
| `registry_version` | integer | yes | `1` | Format version of this file |
| `name` | string | yes | `[a-z0-9][a-z0-9._-]{0,31}` | Toolkit name; the same name is used in `mcp_toolkits` of a node's capability record and in `requirements.mcp_toolkit` |
| `version` | string | yes | `N[.N[.N[.N]]]` | Toolkit version; for `available` toolkits it must equal the compiled version |
| `kind` | string | yes | `host`, `sandbox`, `gateway`, `net`, `compose` | Where the tools run: `host` is the node's MCP host process, `sandbox` is a signed `run_job` on the node's sandbox runner, `gateway` runs inside the gateway process, `net` is a signed command for a node's web runner, which reaches the public internet only through the node's egress proxy, `compose` (2026-11-12) is a signed `compose_up_test` for a node's compose broker, which starts the stack on the volunteer's own Docker with no network ([features/compose-broker.md](../features/compose-broker.md)) |
| `status` | string | yes | `available`, `planned` | `available` toolkits must exist in the gateway's table; `planned` ones are design records only |
| `description` | string | yes | one sentence | What the toolkit is for |
| `tools` | list | yes | objects `{name, access}` | Every tool; `access` is `read`, `write`, `exec` or `net` (`net` exactly for the tools of a `net` toolkit) |
| `images` | list | yes | image names | Node images that bundle the toolkit (empty for `gateway` kind) |
| `os` | list | no | `linux`, `windows`, `darwin`, `freebsd`, `debian`, `ubuntu`, `rhel`, `alpine` (at most 8) | OS environments the toolkit is meant for; absent means any ([features/toolkit-orchestration.md](../features/toolkit-orchestration.md)) |
| `docs` | string | yes | repo path, optional `#anchor` | The page that describes the toolkit |
| `owner` | string | yes | thread or person | Who maintains the entry |
| `added` | string | yes | `YYYY-MM-DD` | Date added |
| `requested_by` | string | yes | name | Who asked for it |
| `server` | object | `host` kind, `available` only | `{name, entry, runtime, manifest_sha256}` | The node-side MCP server: name, entry file, runtime, and the SHA-256 of its manifest, which must equal the digest pinned in the node's `toolkits.go` |

## Access classes

| Class | Meaning | Gate |
|---|---|---|
| `read` | Reads project data, no side effects | any project member; usable in runs and the remote MCP endpoint |
| `write` | Changes project files | editor or owner; every call in an agent run needs an approval |
| `exec` | Runs code chosen by the caller on a node (`run_command`, `run_tests`, `compose_up_test`) | available (slice T2, sandbox kind; compose kind 2026-11-12): off unless `GATEWAY_EXEC` (and for the compose kind `GATEWAY_COMPOSE_TESTS`), editor role, signed `run_job` for a sandbox runner or signed `compose_up_test` for a compose broker; approval `required`. Agent runs may call them with a per-call approval (not `git`'s fixed read tools); MCP sessions may not (`modelToolKinds` is host and gateway only). Only sandbox and compose toolkits may hold exec tools, and a compose toolkit holds nothing else (registry test). Autopilot's Auto-approve never approves a compose test |
| `net` | Reads the public internet through a node's web runner (`web_fetch`, `web_browse`); changes nothing in the project | off unless `GATEWAY_NET_TOOLS` (`admin` or `all`) covers the key; any project member; routed only to an approved node at the caller's trust level with a confined web runner (`web_browse`: one whose record reports a browser). Approval `new_host`: in agent runs the first request to a host that is not in `GATEWAY_NET_ALLOWED_HOSTS` waits for the run's owner, later requests to that host in the same run do not. `web_browse` has `new_host_or_input`: also every call that types text or chooses an option waits. Not in MCP sessions and not in chat completions (no approval path); Autopilot's Auto-approve never approves an internet tool call |

## Entries

| Toolkit | Kind | Status | Why it is there | Requested by | Added |
|---|---|---|---|---|---|
| `fs-workspace` | host | available | Workspace file tools for models: list, read, search, extract text, write with approval. Version 1.3.0 (2026-11-11) adds the snapshot tools `workspace_snapshot`, `workspace_restore`, `workspace_snapshot_drop` (write) and `workspace_snapshots` (read), requested by Pheonix and the Autopilot thread ([../features/workspace-snapshots.md](../features/workspace-snapshots.md)). Version 1.4.0 (2026-11-12) adds `workspace_diff` (read): what changed since a snapshot, as unified diffs, requested by the Autopilot thread | Pheonix (files and MCP slice) | 2026-11-09 |
| `context-pool` | gateway | available (0.6.0: `context_search`, `context_outline`, `context_chunk`, `context_summary`, `context_symbols`, `context_imports`, `context_tasks`, `context_deps`) | Search and outline over a project's whole content across many context windows (ADR-020, [features/context-pool.md](../features/context-pool.md)) | Pheonix | 2026-11-09 |
| `exec-sandbox` | sandbox | available | `run_command` and `run_tests` in the dev images (platform roadmap, slice T2); built 2026-11-09, access class `exec`. Version 0.2.0 (2026-11-11) adds `run_python`, a scratch interpreter that takes the program as one string (easier for small models than an argv list), same class and approval, requested by Pheonix and the Autopilot thread. Version 0.3.0 (2026-11-12) adds `test_matrix`, the tests on every Linux environment of the network, one result each ([test-matrix.md](../features/test-matrix.md)), same class and approval, from the all-in-one volunteer request (Pheonix). Version 0.4.0 (2026-11-23) adds `rerun_failures`, only the tests `run_tests` reported as failed, verbosely, same class and approval (ADR-019 T4, roadmap rank 5) | Pheonix | 2026-11-09 |
| `dc-upstream` | sandbox | available, opt-in (0.1.0, 2026-11-14) | `dc_read_file`, `dc_list_directory`, `dc_get_file_info`, `dc_search` read: the real Desktop Commander server (0.3.1) through the fixed client of the `desktop-commander-debian12` runner image, which pins the server's tool list; sent only to runners whose probe lists `desktop-commander` ([features/desktop-commander-upstream.md](../features/desktop-commander-upstream.md)) | Pheonix (decision card, upstream opt-in) | 2026-11-14 |
| `git` | sandbox | available | `git_status`, `git_diff`, `git_log` read tools in the dev images (slice T2); built 2026-11-09. Version 0.2.0 (2026-11-11) adds `git_show`, `git_blame`, `git_grep` (fixed-text). They run under the exec policy but only one fixed read-only program, so the class is `read` | Pheonix | 2026-11-09 |
| `task-board` | gateway | available | `task_list` read; `task_add`, `task_update` write (editor role, approval per call in runs); built 2026-11-10 | Pheonix | 2026-11-10 |
| `project-memory` | gateway | available (0.1.0, 2026-12-25) | `memory_list` read; `memory_put`, `memory_delete` write (bounded per-project knowledge-graph notes in the context pool; editor role, approval per call in runs; [features/project-memory.md](../features/project-memory.md)) | Universal roadmap | 2026-12-25 |
| `edit` | gateway | available | `replace_in_file` write (exact search and replace on the node copy, pinned to the read SHA-256; editor role, approval per call in runs; available where the node offers read_file and write_file); built 2026-11-10 for Autopilot with small models; version 0.2.0 (2026-11-11) refuses Go and JSON edits that break the syntax (`edit_breaks_syntax`) and answers with numbered `context` lines; version 0.3.0 (2026-11-11) adds `apply_patch` write (a unified diff over several files, checked whole before any write, `dry_run` without approval; also needs delete_path) and the lint gate ([features/edit-toolkit.md](../features/edit-toolkit.md)); version 0.3.1 (2026-11-11) also refuses edits that give a Python file an indentation or stray-backslash problem it did not have (the write guard for `write_file` in agent runs is gateway behaviour, not a tool of this toolkit) | Pheonix | 2026-11-10 |
| `compose-lab` | gateway | available (0.1.0, 2026-11-11) | `compose_check` read: checks a Docker compose file against an allow-list and returns findings and a safe version ([features/compose-lab.md](../features/compose-lab.md), [compose-allowlist.md](compose-allowlist.md)); starts nothing; running the safe file is the `compose-test` toolkit | Pheonix | 2026-11-11 |
| `compose-test` | compose | available (0.1.0, 2026-11-12; off unless `GATEWAY_COMPOSE_TESTS`) | `compose_up_test` exec: the project's compose file, made safe exactly as `compose_check` does, is signed and run on a volunteer node's own Docker behind its compose broker (`p2pcompose`: no network for the broker or the stack, fixed hardening, everything removed afterwards); one check decides pass or fail; states, exit codes and log tails come back as untrusted data. Approval `required` per call in runs, never auto-approved, not in MCP. Only nodes whose broker reports network `none` and a usable engine get a test ([features/compose-broker.md](../features/compose-broker.md)) | Pheonix (tested compose stacks on the volunteer's own Docker behind a broker, isolated from the LAN) | 2026-11-12 |
| `code-nav` | gateway | available (0.1.0, 2026-11-12) | `find_definition` read: the file, line and kind of each definition of a name, from the node copy's current files (one `search_text` call, then fixed line patterns per file type); no index needed. For small models that edit the wrong file ([features/code-nav.md](../features/code-nav.md)) | Autopilot thread; Pheonix | 2026-11-12 |
| `sec-scan` | gateway | available (0.1.0, 2026-12-25) | `sec_scan` read: offline secret-pattern (values omitted), static-analysis risk, and dependency-manifest pinning/transport checks across workspace files using only `list_files` and `read_file` ([features/sec-scan.md](../features/sec-scan.md)) | tool-capability-plan item 11 | 2026-12-25 |
| `offline-docs` | sandbox | available (0.1.0, 2026-11-12) | `lookup_docs` read: signature and help text of a Python name (pydoc; standard library, builtins, packages of the image; never project modules) or a Go package or symbol (`go doc`, offline). Fixed program, class `read` ([features/offline-docs.md](../features/offline-docs.md)) | Autopilot thread; Pheonix | 2026-11-12 |
| `web-search` | net | available (0.1.0, 2026-11-17) | `web_search`: the operator's search provider (`GATEWAY_NET_SEARCH_URL`), fetched like `web_fetch` through a node's web runner; class `net`, approval `new_host` ([features/web-search.md](../features/web-search.md)) | Housekeeping thread; Pheonix | 2026-11-17 |
| `docs-lookup` | net | available (0.1.0, 2026-11-17) | `docs_lookup`: the operator's documentation service (`GATEWAY_NET_DOCS_URL`, e.g. Context7), fetched like `web_fetch`; class `net`, approval `new_host` ([features/web-search.md](../features/web-search.md)) | Housekeeping thread; Pheonix | 2026-11-17 |
| `shell-session` | sandbox | available, experimental (0.1.0, 2026-11-12; off unless `GATEWAY_SHELL_SESSIONS`) | `process_start` and `process_write` exec (approval per call in runs); `process_read`, `process_stop`, `process_list`, `session_close` read class. Long-running processes (a web server and its client, a REPL, a watch build) in one sandbox session per project and run, inside the node's sandbox runner (no network, no host files, nothing left behind); Go node with runner 0.4.0 only ([features/shell-session-tools.md](../features/shell-session-tools.md), [features/sandbox-sessions.md](../features/sandbox-sessions.md)) | Pheonix | 2026-11-12 |
| `commit` | gateway | available (0.2.0, 2026-11-23; 0.1.0 the same day; off unless workspace sync is on) | `git_commit` write: brings the workspace copy's changes back as the project's next version and keeps it as a named checkpoint with the commit message; mode `patch` also returns a `git format-patch` style patch for `git am` (ADR-019 T4, roadmap rank 5) ([features/git-commit-tool.md](../features/git-commit-tool.md)). Editor role, approval per call in runs | Pheonix (chose checkpoint, patch and local commit, 2026-11-23) | 2026-11-23 |
| `quality` | sandbox | available (0.2.0, 2026-11-23; 0.1.1 2026-11-11; 0.1.0 was refused by real sandbox runners, see [features/quality-toolkit.md](../features/quality-toolkit.md) section 6) | `diagnostics`: code checks without running the code, with the checkers already in the dev images; findings as file, line, column, severity, message. 0.2.0 adds `format_check`: the lines gofmt, rustfmt, clang-format (project style only) or a whitespace check would change, without changing files (ADR-019 T4, roadmap rank 5) ([features/quality-toolkit.md](../features/quality-toolkit.md)). Fixed programs, class `read` | Pheonix; Autopilot thread | 2026-11-11 |
| `orchestration` | gateway | available (0.1.0: `environments`; 0.2.0: `suggest_tools`; 0.3.0, 2026-11-11: `plan_step`, `time_now`) | Tells a model which OS environments, toolkits and languages the network offers ([features/toolkit-orchestration.md](../features/toolkit-orchestration.md)) | Pheonix | 2026-11-10 |
| `web` | net | available (0.2.0, 2026-11-12; 0.1.0 2026-11-11) | `web_fetch` net: one public web page as plain text, fetched by a volunteer node's web runner behind its egress proxy, never by the gateway ([features/web-fetch.md](../features/web-fetch.md)). `web_browse` net (0.2.0): one public page in the runner's headless browser (Playwright MCP and Chromium, browser image), up to 8 allow-listed steps, an accessibility snapshot back ([features/web-browse.md](../features/web-browse.md)). Requested so that models on volunteer nodes can read documentation, public internet only, kept apart from the volunteer's LAN; `web_browse` for the Playwright container of the all-in-one stack (Pheonix, 2026-11-12). `web_search` and `docs_lookup` are planned | Pheonix | 2026-11-11 |
| `os-linux` | sandbox | available (0.2.0, 2026-11-12; 0.1.0 2026-11-10) | Read-only OS inspection (`os_info`, `packages_list`, `disk_usage`, `processes`, `toolchains`) in the Linux sandbox images (Debian 12, Ubuntu 26.04, UBI 9); fixed scripts, no approval. No services/journal tools: the images have no init system. Version 0.2.0 gives each tool a Windows build, one fixed Windows PowerShell script sent instead of `sh -c` when the project's copy is on the Windows VM's runner; same names, so `dev-multi-os` works on both systems; `packages_list`'s filter travels in the job environment, never in the script ([features/volunteer-windows-vm.md](../features/volunteer-windows-vm.md), part 3d). The manifest's `os` lists `linux` and `windows` | Pheonix (OS-specific toolkits with each OS environment, 2026-11-10; the Windows environment, 2026-11-12) | 2026-11-10 |
| `os-windows` | sandbox | available (0.1.0, 2026-11-12; planned since 2026-11-10) | Windows-only read-only tools for the Windows VM's runner: `services_status` (services with status and start type, optional literal filter) and `event_log_tail` (the newest 1-50 events of the System or Application log). One fixed PowerShell script each, arguments in the job environment; only on a project copy on a Windows runner (refused, hidden and skipped by bundles elsewhere, reason `windows_only`). The OS inspection tools themselves run in Windows as part of `os-linux` 0.2.0 ([features/volunteer-windows-vm.md](../features/volunteer-windows-vm.md)) | Pheonix (OS-specific toolkits with each OS environment, 2026-11-10) | 2026-11-10 |

## The route `GET /v1/toolkits/stats`

Admin keys only: counters per tool since the gateway started, and the last 100 calls (no arguments, results or ids). Shape and
fields: [features/toolkit-orchestration.md](../features/toolkit-orchestration.md).

## The route `GET /v1/toolkits`

Any valid API key can list the toolkits the gateway offers to models: `name`, `version`, `kind`, `runner`, and for each
tool its `access` class, whether it needs an `approval`, whether it can be used in `agent_runs`, whether MCP sessions can use it (`mcp_sessions`: host and gateway tools when the MCP endpoint is on; sandbox tools only with `GATEWAY_MCP_EXEC`, in `?access=exec` sessions), a description and its
JSON-Schema `parameters`. The list is sorted so output is stable. It comes from the compiled tool table, so it shows
what the gateway enforces. `enabled` is false when workspace tools are switched off. The route reveals no node
identities, paths or project data.

A node advertises the toolkits its image bundles in the capability record (`mcp_toolkits`,
[peer-capabilities](../features/peer-capabilities.md)); a request can require one with `requirements.mcp_toolkit`.
Self-reported entries are routing hints only (the sandbox probe can confirm them later); they never widen what a
model may call.

A toolkit can be switched off per gateway: its tools are then absent from `GET /v1/toolkits`, from the project's tool list, from
agent runs and MCP sessions, and are refused if called (`context-pool` needs `GATEWAY_CONTEXT_POOL`, `web` needs `GATEWAY_NET_TOOLS`).

## Adding, changing, removing an entry

1. Write or edit the manifest; keep `status: planned` until the code exists.
2. Add the tools to the compiled table (a `host` toolkit in `node_workspace_tools.go`, a `gateway` toolkit through
   `registerGatewayToolkit` in a new file) with the same access classes.
3. Run `go test ./internal/gateway/ -run TestToolkit` in `P2P-AI-Gateways/Go`; set `status: available` only when the
   test passes.
4. Removing a tool is a breaking change for runs that list it: bump `version` and note it in the CHANGELOG.
5. Approval: a maintainer of the owning slice plus one reviewer for any `write` or `exec` tool (NIST CM-3, SA-10).

## Risks of getting it wrong

- Marking a `write` or `exec` tool as `read` would let it into read sessions of the remote MCP endpoint and into runs
  without an approval. The test compares the manifest with the table, and `registerGatewayToolkit` refuses write
  tools in the `gateway` kind, but the table's own class is what the gateway enforces: review both together.
- Marking a `net` tool as `read` would hide from a reader that it sends an address chosen by a model to the internet. The
  test refuses a `net` access class outside a `net` toolkit and the other way round; the gateway enforces the table's own
  `Net` flag (the operator's switch, the approval of new hosts, no MCP sessions).
- A manifest that claims a tool the table does not have is only documentation; it grants nothing (the test fails).
- Never put secrets, host names or tokens in a manifest.
