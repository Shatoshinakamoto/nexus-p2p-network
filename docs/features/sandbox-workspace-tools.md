# Sandbox workspace tools (`exec-sandbox` and `git`)

Platform roadmap phase 5 ([platform-roadmap.md](../platform-roadmap.md), section 7): coding agents can run commands,
tests and read-only git on a project's node copy, in the sandbox runner of the node that holds the copy. Go gateway,
Go node and `p2psandbox` 0.3.0+. Off unless the operator turns on workspace sync, workspace tools and `GATEWAY_EXEC`.

Code: `P2P-AI-Gateways/Go/internal/gateway/node_workspace_sandbox.go` (tools, signing, result),
`P2P-AI-Nodes/Go/internal/node/sandbox_workspace.go` (snapshot), `P2P-AI-Nodes/Go/internal/sandbox/spec.go`
(`SupplyWorkspace`). Wire format: NODE-SPEC section 3.2 (`run_job.workspace`).

## 1. Overview

The `fs-workspace` tools ([node-workspace-tools.md](node-workspace-tools.md)) let an agent read and write the files of
a project copied to a node. They run in the node's Node.js MCP host, which may not start programs. An agent also needs
to run the project's tests, try a command, and see what it changed. These tools do that:

| Toolkit | Tool | Arguments | Runs |
|---|---|---|---|
| `exec-sandbox` | `run_command` | `argv` (list of 1-64 strings, required), `cwd`? | `argv` as given, through `execve` (no shell) |
| `exec-sandbox` | `run_tests` | `framework` (required), `cwd`? | `pytest`: `python3 -m pytest -q -p no:cacheprovider`; `unittest`: `python3 -m unittest discover -q`; `go`: `go test ./...`; `npm`: `npm test --silent`; `cargo`: `cargo test --offline --quiet`; `make`: `make test` |
| `exec-sandbox` | `rerun_failures` (0.4.0) | `framework` (`pytest`, `unittest`, `go` or `cargo`, required), `tests` (1-50 names from `run_tests`' `tests.failures`, required), `cwd`? | only those tests, verbosely: `pytest`: `python3 -m pytest -q -p no:cacheprovider --tb=long -rA -- NAMES`; `unittest`: `python3 -m unittest -v NAMES`; `go`: `go test -count=1 -v -run=^(?:A\|B)$ ./...`; `cargo`: `cargo test --offline --quiet -- --exact --nocapture NAMES` (section "rerun_failures") |
| `dc-upstream` | `dc_read_file`, `dc_list_directory`, `dc_get_file_info`, `dc_search` (0.1.0, opt-in) | `path`, see the feature page | the real Desktop Commander server, read only, only on runners of the `desktop-commander-debian12` image ([desktop-commander-upstream.md](desktop-commander-upstream.md)) |
| `exec-sandbox` | `test_matrix` (0.3.0) | `framework` (required), `cwd`? | `run_tests`' step on the copy, then the same step on one runner of every other Linux distribution the network offers, with the project's version as inputs by reference; one result per environment ([test-matrix.md](test-matrix.md)) |
| `exec-sandbox` | `run_python` (0.2.0) | `code` (the program, 1-4000 bytes, required), `cwd`? | `python3 -B -X utf8 -c CODE`: the program is one argument, never a shell string; it can import the project's modules and must print what the caller wants to see |
| `git` | `git_status` | `cwd`? | `git status --porcelain=v1 --branch --untracked-files=all` |
| `git` | `git_diff` | `cwd`?, `path`?, `staged`?, `stat`? | `git diff --no-ext-diff --no-textconv --no-color [--cached] [--stat] [-- :(literal)<path>]` |
| `git` | `git_log` | `cwd`?, `max_count`? (1-200, default 20) | `git log --no-color --no-decorate --max-count=N --format=%H%x09%an%x09%aI%x09%s` |
| `git` | `git_show` (0.2.0) | `cwd`?, `rev`? (7-64 hex digits, `HEAD` or `HEAD~N`; default `HEAD`), `path`?, `stat`? | `git show --no-ext-diff --no-textconv --no-color --no-decorate --format=... [--stat] --end-of-options REV -- [:(literal)PATH]` |
| `git` | `git_blame` (0.2.0) | `cwd`?, `path`, `start_line`? (default 1), `end_line`? (at most 400 lines per call) | `git blame --no-textconv --date=short -L START,END -- PATH` |
| `git` | `git_grep` (0.2.0) | `cwd`?, `pattern` (one line, 1-256 bytes, fixed text), `path`?, `ignore_case`? | `git grep --no-color --line-number -I --fixed-strings --no-textconv --no-recurse-submodules --max-count=50 [--ignore-case] -e PATTERN -- [:(literal)PATH]` |

Every git command starts with `git --no-pager -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.fileMode=false
-c color.ui=false -c core.pager=cat` and runs with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
`GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`. The git tools need a `.git` folder in the copy (a project uploaded with
its repository). `cwd` and `path` are workspace paths; `path` must lie inside `cwd`.

A step runs on a **snapshot** of the copy, never in the copy itself: whatever it writes (build output, caches, a commit)
is discarded with the sandbox. To change the copy, use the `fs-workspace` write tools, then bring the changes back with
`POST …/workspace/sync/delta`.

## 2. How it works

```mermaid
sequenceDiagram
    participant C as Client (editor key)
    participant G as Go gateway
    participant N as Go node (holds the copy)
    participant R as p2psandbox (no network)
    C->>G: POST /v1/projects/{id}/workspace/tools/run_tests {arguments: {framework: "pytest"}, timeout_ms?}
    G->>G: tool table: kind sandbox, access exec, editor role, GATEWAY_EXEC for this key,<br/>argument names and types, run and per-key slots
    G->>G: ready copy, no copy/delta/other call of the project, node online, approved,<br/>runner and node list workspace_v1, mode serves the origin, runner idle
    G-->>N: signed run_job {steps: [one fixed step], env, wall_s, workspace: {workspace_id, max_files, max_bytes}}
    N->>N: workspace lock, list regular files of the copy, re-open and re-hash each, bounds, names
    N->>R: POST /v1/sandbox/run {envelope (unchanged), workspace_files: [{path, data}]}
    R->>R: verify signature, TTL, replay, check snapshot vs signed bounds and paths,<br/>write into a fresh workspace, run the step, discard the workspace
    R-->>N: {evidence: {steps, workspace: {files, bytes, manifest_sha256}}}
    N->>G: command_result
    G->>G: parseRunResult (job id, allow-listed fields), snapshot record names this copy
    G-->>C: 200 {object: workspace.tool_result, is_error, untrusted: true, verification: self_reported, structured}
```

1. **Gateway, before anything is sent.** The tool must be in the gateway's own table. `access: exec` needs the
   **editor** role, and `GATEWAY_EXEC` must allow the key (`all`, or `admin` with an admin key). Unknown argument names
   are refused; each argument is type-checked; the step's argv is fixed by the tool (only `run_command` takes one, as a
   list). The call takes a run slot and a per-key slot (`GATEWAY_RUN_MAX_CONCURRENT`, `GATEWAY_MAX_CONCURRENT_PER_KEY`),
   the project's tool slot and one of the 32 gateway-wide tool slots, like the `fs-workspace` tools.
2. **Peer.** Only the node that holds the project's ready copy, while it is online on the same session, approved, has a
   runner with `network: "none"` and lists `workspace_v1` on both sides (`sandbox.features`, `sandbox.node_features`)
   with snapshot limits of at least 1, serves the origin (`mode`), and has no run in progress (runs, probes and other
   projects' calls share the runner).
3. **Signed job.** One step with the call's deadline (`timeout_ms`, 1-300 s, default 30 s, rounded up to seconds and
   lowered to the runner's step and wall limits), `wall_s` = the step + 10 s, and `workspace` naming the copy with the
   runner's snapshot limits. The job id is `tool-` and 16 hex.
4. **Node.** Checks the field, takes the copy's workspace lock (so no sync, delta or tool call changes it while it is
   read), lists every regular file (a link or special file stops the call), checks the signed bounds and the runner's
   name rule, re-opens and re-hashes each file, releases the lock and sends the files with the envelope.
5. **Runner.** Verifies the envelope, refuses a missing snapshot or one sent for a job that did not sign a workspace,
   checks count, bytes, paths and collisions, writes the files (0600, folders 0700) into a fresh workspace, runs the
   step with the usual isolation ([sandbox-runner.md](sandbox-runner.md)), and reports the snapshot's manifest digest
   (the workspace-sync formula) in `evidence.workspace`.
6. **Answer.** Rebuilt from allow-listed fields:

```json
{"object": "workspace.tool_result", "project_id": "5f58…", "tool": "run_tests", "toolkit": "exec-sandbox",
 "peer_id": "9603…", "peer": "compose-node-9603", "base_version": 1, "is_error": false, "untrusted": true,
 "verification": "self_reported",
 "structured": {"job_id": "tool-3f2a9c1e5b7d4a60", "status": "succeeded", "runner_version": "0.3.0",
   "exit_code": 0, "timed_out": false, "duration_ms": 812, "stdout": "1 passed in 0.02s\n", "stderr": "",
   "stdout_bytes": 18, "stderr_bytes": 0, "truncated": false,
   "workspace": {"workspace_id": "prj-5f58…", "files": 12, "bytes": 40213,
     "manifest_sha256": "…", "matches_copy_version": false}}}
```

`is_error` is true when the step did not succeed (non-zero exit, timeout, start error such as `not_found` for a program
that is not installed). `matches_copy_version` is false when write tools changed the copy since it was made from
`base_version`.

Errors (fixed codes, never node text), on top of the table in [node-workspace-tools.md](node-workspace-tools.md):

| Status | Code | When |
|---|---|---|
| 400 | `invalid_request` | Unknown argument, a string instead of an `argv` list, a bad argv entry, an unknown `framework`, a `path` outside `cwd`, a path the runner refuses (non-ASCII), a bad `max_count`, `staged` or `stat` |
| 403 | `forbidden`, `exec_not_allowed`, `origin_denied` | Not an editor; `GATEWAY_EXEC` does not cover the key; the node's `mode` does not serve this key's origin |
| 409 | `tool_unavailable`, `tools_unsupported` | The copy's node has no runner that takes snapshots, or is no longer approved |
| 409 | `aborted`, `not_found`, `failed_precondition` | The copy was busy or changed while read (`Retry-After`); the copy is gone; the copy holds a link, special file or a name the runner refuses |
| 422 | `resource_exhausted` | The copy has more files or bytes than the runner's snapshot limits |
| 503 | `no_eligible_node` | The copy's node is below the caller's trust level (the key's `min_trust`, raised by `X-P2P-Trust`), for example after an admin lowered it; no job is sent. Copy the project again with a key at the level ([gateway-trust-levels.md](gateway-trust-levels.md)) |
| 429, 503 | `concurrency_limit`, `overloaded`, `busy` | Per-key or gateway run slots full; the copy's runner is busy (`Retry-After`) |
| 502 | `node_error` | The answer does not validate (another job id, another copy, extra steps, a bad manifest) or carries an unknown code |
| 504 | `timeout` | No answer within `wall_s` + 60 s; the job is cancelled on the peer |

When the client leaves or the wait ends, the gateway withdraws the job from the node's queue or sends `cancel_run`.

**Registry.** The toolkits are in the registry ([files/mcp-toolkits.md](../files/mcp-toolkits.md), `GET /v1/toolkits`) as `exec-sandbox` 0.1.0 (class `exec`, approval `required`) and `git` 0.1.0 (class `read`: the gateway runs one fixed, read-only git command line and never caller-chosen code, `ExecFixed` in the tool table). The workspace tool list's own `access` field stays `exec` for all five, because the exec policy (`GATEWAY_EXEC`, editor role) applies to each. Agent runs can use these tools since 2026-11-10 under `GATEWAY_EXEC`, the editor role and a per-call approval for tools that run caller-chosen code ([agent-runs.md](agent-runs.md#sandbox-tools-in-runs-t4-policy)); `run_tests` adds `structured.tests` with parsed counts and failures. Since 2026-11-17 MCP sessions opened with `?access=exec` can use them too (`GATEWAY_MCP_EXEC`), with the same per-call approval for tools that run caller-chosen code ([remote-mcp-endpoint.md](remote-mcp-endpoint.md#exec-sessions-sandbox-tools-with-approvals)); read and write MCP sessions still offer host and gateway tools only.

## 3. How it is secure

Threat model (STRIDE, short): an editor's key or the model it drives sends hostile arguments (tampering, elevation);
a viewer tries to run code (elevation); a planted `.git/config` or hook tries to run a program on the node
(elevation); a compromised node fakes results or tries to make the runner run unsigned work (spoofing, tampering);
a copy is made huge to exhaust the runner (denial of service); a job tries to reach other projects or the network
(information disclosure).

| Control | How | Standard |
|---|---|---|
| Deny by default | Three switches: `GATEWAY_WORKSPACE_SYNC`, `GATEWAY_WORKSPACE_TOOLS`, `GATEWAY_EXEC` (all off by default); the node needs `sandbox_socket`; the runner can turn snapshots off (`P2P_SANDBOX_MAX_WORKSPACE_FILES=0`) | NIST CM-7, AC-3 |
| Least privilege | Editors only (running code is more than reading); `GATEWAY_EXEC=admin` limits it to admin keys; the node's `mode` and origin rules still apply | NIST AC-6, CWE-862, CWE-863 |
| Trust levels | Every call checks the copy's node against the caller's level, as host tools do: the step's argv and the copy's files never reach a node below it, even one lowered after the copy | NIST AC-4 |
| No shell | Fixed argv per tool; `run_command` takes a list for `execve` and refuses a string; `run_python` passes its program as the one argument after `-c`; unknown arguments refused | CWE-78, CWE-88, ASVS V5.3.8 |
| Git side doors shut | `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv`, `--no-pager`, no system or global config, no prompts; literal pathspec after `--` | CWE-78, CWE-829, CWE-88 |
| Path confinement | `cwd` and `path` are workspace paths, checked by the gateway, the node and the runner; `path` inside `cwd` | CWE-22 |
| Isolation | Steps run in the runner: no network, non-root UID 10002, no capabilities, read-only root, cgroup and rlimit bounds; only the files of this one copy enter the job (never the node's workspace root) | NIST SC-7, SC-39, CWE-250, CWE-918 |
| Signed bounds | The gateway signs the copy id and the snapshot limits; the runner refuses a snapshot over them, one sent without a signed workspace, or a signed workspace without one | CWE-345, CWE-400 |
| No races | The node reads the copy under its workspace lock, re-opens each file as the same file and re-hashes it | CWE-362, CWE-367 |
| No links | Links and special files in the copy stop the call; the runner writes with `O_NOFOLLOW` | CWE-59 |
| Bounded | Run, per-key, project and gateway tool slots; one job per runner; deadline 1-300 s; snapshot count and bytes; request body bound in the runner | CWE-400, CWE-770, NIST SC-5 |
| Untrusted output | Evidence rebuilt from allow-listed fields, job id and copy checked, labelled `untrusted` and `self_reported` | CWE-345, OWASP LLM01 |
| Errors and logs | Fixed codes; logs carry key, project, tool, outcome and time, never arguments, output or file names | CWE-209, CWE-532, NIST AU-3 |

Tests: `node_workspace_sandbox_test.go` (end to end with a fake node, hostile arguments, deny by default, peer answers,
cancel; real `git` with a planted `fsmonitor`, pager and external diff, none of which may run), node
`sandbox_workspace_test.go`, runner `TestWorkspaceSnapshot` and `TestServerWorkspaceSnapshot`. 16 of 17 seeded faults in
the security checks are caught; the one missed is an equivalent mutant (the range check refuses the same input).
Docker (cloud Linux container, Docker 29.9.2, 2026-11-08): `deploy/compose.yml --profile sandbox --profile test` with
the Go node, the base runner image and the switches above: smoke **43/43** (the 35 sandbox checks plus 8 workspace
tool checks), `compose-hardening-check.py --running` 28/28.

## 4. How to use it

### Configuration

| Side | Setting | Value |
|---|---|---|
| Go gateway | `GATEWAY_WORKSPACE_SYNC`, `GATEWAY_WORKSPACE_TOOLS` | `true` ([node-workspace-sync.md](node-workspace-sync.md), [node-workspace-tools.md](node-workspace-tools.md)) |
| Go gateway | `GATEWAY_EXEC` | `all` (any key with the editor role) or `admin` (admin keys only); `off` turns these tools off |
| Go node | `sandbox_socket` (`P2P_NODE_SANDBOX_SOCKET`) | the runner's socket ([sandbox-runner.md](sandbox-runner.md)) |
| Go node on Windows, no container | `sandbox_addr` (`127.0.0.1:<port>`, `node.json` only) | a Windows runner on the same computer, for example `p2psandbox.exe` with `P2P_SANDBOX_BACKEND=codex-elevated` ([codex-windows-sandbox.md](codex-windows-sandbox.md)) |
| Runner | `P2P_SANDBOX_MAX_WORKSPACE_FILES`, `P2P_SANDBOX_MAX_WORKSPACE_BYTES` | defaults 4096 and 32 MiB; `0` turns snapshots off ([p2psandbox.md](../commands/p2psandbox.md)) |

The runner image decides which programs exist: the base image has Python 3.13; the `dev-core` images add git, gcc,
make, pytest and Node.js ([dev-images.md](dev-images.md)).

### Calls

```bash
# Copy the project to its node first (editor), then list the tools.
curl -s -X POST -H "Authorization: Bearer $KEY" "$GW/v1/projects/$PID/workspace/sync"
curl -s -H "Authorization: Bearer $KEY" "$GW/v1/projects/$PID/workspace/tools"

# Run the tests (2 minutes at most).
curl -s -X POST -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"arguments": {"framework": "pytest", "cwd": "service"}, "timeout_ms": 120000}' \
  "$GW/v1/projects/$PID/workspace/tools/run_tests"

# Any program, as a list (no shell).
curl -s -X POST -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"arguments": {"argv": ["python3", "-c", "import sys; print(sys.version)"]}}' \
  "$GW/v1/projects/$PID/workspace/tools/run_command"

# What changed in one file, and the last five commits.
curl -s -X POST -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"arguments": {"path": "service/app.py"}}' "$GW/v1/projects/$PID/workspace/tools/git_diff"
curl -s -X POST -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"arguments": {"max_count": 5}}' "$GW/v1/projects/$PID/workspace/tools/git_log"
```

`$KEY` is a user key from a secrets manager or environment variable, never written into scripts.

### Integration stack

`deploy/compose.yml` with the `sandbox` profile and `GATEWAY_WORKSPACE_SYNC=true GATEWAY_WORKSPACE_TOOLS=true
SMOKE_WORKSPACE_TOOLS=1` (next to the sandbox variables in
[configuration/deploy-compose.md](../configuration/deploy-compose.md#example-test-the-sandbox-runner)): the smoke
copies a two-file project to the Go node and checks that `run_command` sees the copy, that a step's writes do not reach
the copy, that the step has no network, that `run_tests` runs the project's `unittest` tests, that a shell string is a
400 and that a viewer gets a 403.

## 5. Dependencies

No new third-party code: Go standard library on all three sides. The programs the tools start (Python, git, Go, npm,
cargo, make) come from the runner image, pinned by digest ([dev-images.md](dev-images.md); CVE status and scan commands
there). `git` 2.43.0 was used for the real-git test in the cloud container (2026-11-08); a live CVE lookup for the
image's git package is part of the release scan (`trivy image`), not of this change.

## 6. Limitations and known risks

- **Snapshot content is self-reported.** The node holds the copy, so the runner cannot check its files against a signed
  hash; a compromised node can run a job on content of its choosing. This gives it nothing it does not already have
  (it holds the copy and its own result), and the runner is less privileged than the node. Accepted risk, recorded in
  SECURITY-LOG; the manifest digest in the answer shows what ran.
- **Repository configuration still runs inside the sandbox.** Git `filter.*.clean` drivers from `.gitattributes` and
  `.git/config` can still run on `git status` / `git diff`, and `run_tests` runs the project's own code. Both run in
  the sandbox only (no network, no secrets), which is why the tools need an editor.
- **Executable bits are not kept.** Files are written 0600, so `./gradlew`-style scripts need an interpreter
  (`["sh", "gradlew"]`); git ignores mode changes (`core.fileMode=false`).
- **Names.** The runner accepts ASCII names only (letters, digits, space and `._+@=,#%~()[]{}-`); a copy with other
  names cannot be snapshotted (409 `failed_precondition`).
- **Size.** 4096 files and 32 MiB by default; a repository with many loose objects can hit the file limit (run
  `git gc` before uploading, or raise the runner limits and the `/work` tmpfs).
- **One runner, one job.** Calls on different projects held by the same node queue behind each other (503 `busy`).
- **No writes back.** A commit made by `run_command ["git", "commit", …]` is discarded; there is no write tool for git
  yet.
- **Not in agent runs yet.** Each tool carries a description and an argument schema for models (the agent runs'
  tool definitions, [agent-runs.md](agent-runs.md)), but agent runs offer only the read-only host tools until
  approvals (slice E2) land, so a model cannot start code on its own. The schema is a hint: the gateway checks every
  argument itself (`TestSandboxToolSchemas` keeps the schema and the allowed arguments the same).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `403 exec_not_allowed` | `GATEWAY_EXEC` is `off`, or `admin` and the key is not an admin key |
| `403 forbidden` | The key is a viewer of the project; running code needs an editor |
| `409 tool_unavailable` | The copy's node has no runner, or the runner or node is older than 0.3.0 (no `workspace_v1`), or snapshots are off in the runner |
| `409 no_copy` / `copy_stale` | Copy the project to a node first (`POST …/workspace/sync`), again after the node restarted |
| `409 failed_precondition` | The copy holds a link, a special file or a non-ASCII name; remove or rename it with the `fs-workspace` tools |
| `422 resource_exhausted` | The copy is larger than the runner's snapshot limits |
| `503 busy` | The runner is running another job (a run, a probe, another project's call); retry after `Retry-After` |
| `is_error: true`, `start_error: "not_found"` | The program is not installed in the runner image; use a `dev-core` image |
| `git_status` says `not a git repository` | The project has no `.git` folder; upload the repository with it |

## git 0.2.0: `git_show`, `git_blame`, `git_grep` (2026-11-11)

Three more read-only views (`git_read_tools.go`), added after comparing with the public MCP "Git" reference server
([tool-capability-plan.md](tool-capability-plan.md)); written on our own fixed-argument runner. Same class as the other
git tools: `read`, no approval, exec policy and role still apply.

| Tool | Use | Notes |
|---|---|---|
| `git_show` | One commit: message and diff, or `stat: true` for a summary per file | Take the hash from `git_log`. Only a hexadecimal hash, `HEAD` or `HEAD~N` is a revision; branch names, ranges and `rev:path` are refused |
| `git_blame` | Which commit and author last changed each line of a file | At most 400 lines per call; a longer file needs several calls with `start_line` |
| `git_grep` | Fixed-text search in the files git tracks, with file and line number | Not a regular expression. Ignored files (build output) are not searched. No match is exit code 1 with empty output, which is not a fault |

How they are secure, on top of the fixed prefix and environment of the toolkit:

| Threat | Control |
|---|---|
| An argument read as an option (CWE-88) | revisions are allow-listed by pattern and passed after `--end-of-options`; the pattern after `-e`; paths after `--` |
| Reading outside the project (CWE-22) | paths are clean workspace paths inside `cwd`; `git_show` and `git_grep` pass them as `:(literal)` pathspecs |
| A program named by the repository runs (CWE-829) | `--no-textconv` on all three (blame runs textconv filters by default), `--no-ext-diff`, hooks, pager and fsmonitor off; a test plants all of them in a real repository and checks none ran |
| A pattern that never finishes (CWE-1333) | fixed text only, no regular expressions |
| Huge output (CWE-400) | 50 matches per file, 400 blamed lines, plus the sandbox runner's output caps |

Example: `curl ... -d '{"arguments": {"pattern": "def add", "path": "src"}}' "$GW/v1/projects/$PID/workspace/tools/git_grep"`.
Dependencies: none new (git is the pinned package of the sandbox images). Troubleshooting: `rev must be a commit hash`
means a branch or tag name was given; use `git_log` first.

## exec-sandbox 0.4.0: `rerun_failures` (2026-11-23, ADR-019 T4)

`run_tests` answers `structured.tests.failures[].name`. A model that is fixing one failure wants that test again,
quickly and with its whole traceback, not the whole suite. `rerun_failures` (`rerun_failures_tool.go`) takes the names
back and runs only those, verbosely; the answer has the same `structured.tests` as `run_tests`.

It is **stateless**: the gateway keeps no "last failures" list. The caller sends the names, and they are checked like
any other argument, so a stale or forged list can only pick tests of the project's own suite, which `run_tests` could
run anyway. `npm` and `make` have no portable way to pick single tests: use `run_tests` for them.

| Framework | Accepted name | Turned into |
|---|---|---|
| `pytest` | a node id: relative `path.py`, `::Class::test`, optional `[parameters]` (printable, no `]`) | the same, after `--` |
| `unittest` | `pkg.mod.Class.test`, or unittest's own `test (pkg.mod.Class)` / `test (pkg.mod.Class.test)` | the dotted id |
| `go` | `TestX`, `ExampleX`, `FuzzX`; a subtest `TestX/case` reruns its parent `TestX` | one `-run=^(?:TestX\|TestY)$` argument, names quoted with `regexp.QuoteMeta` |
| `cargo` | `module::path::test` | the names after `-- --exact` |

How it is secure:

| Threat | Control | Reference |
|---|---|---|
| Running project code | exec class with a per-call approval, exactly like `run_tests` (not `ExecFixed`) | NIST AC-3, OWASP LLM06 |
| A name read as an option or widening the selection | per-framework allow-list patterns; no name may start with `-`; pytest names after `--`, cargo names after `--exact`; go names quoted into one anchored pattern | CWE-88, CWE-20 |
| A path out of the project | pytest paths are relative, without `..`, `/` or `\` at the start | CWE-22 |
| Echoing hostile text | a refused name is named by its position (`tests[3]`), never by its text | CWE-117 |
| Huge lists | 1-50 names of at most 300 bytes, deduplicated; the runner's time and output limits apply | CWE-400, CWE-770 |

Example: `curl ... -d '{"arguments": {"framework": "pytest", "tests": ["tests/test_calc.py::test_add"]}}'
"$GW/v1/projects/$PID/workspace/tools/rerun_failures"`. Small models see the same example. Troubleshooting:
`tests[N] is not a pytest test name` means the name is not in the shape `run_tests` reports (copy it from
`tests.failures`); `cannot select single tests for npm` means use `run_tests`.

Tests: `rerun_failures_tool_test.go` (hostile names for every framework, exact go pattern, the names `run_tests`
parses are accepted, the real `python3` and `pytest` run only the named tests). Evidence:
[2026-11-23_033343Z_gateway_06b9c7f](../../HistoryTest/runs/2026-11-23_033343Z_gateway_06b9c7f/RUN.md) (pass) after
[2026-11-23_032941Z_gateway_856530f](../../HistoryTest/runs/2026-11-23_032941Z_gateway_856530f/RUN.md) (fail, one bundle
count test), and the steps in the node module's real runner code,
[2026-11-23_033522Z_toolkits_06b9c7f](../../HistoryTest/runs/2026-11-23_033522Z_toolkits_06b9c7f/RUN.md) (pass). Not yet
run on a real stack.
