# `p2plab` — native offline-security-lab engine

`p2plab` is the built-in engine of the offline security lab (ADR-063,
[features/offline-security-lab.md](../features/offline-security-lab.md)). It runs as the single step of a `lab`
job inside a sandbox container that has **no network** but its own loopback. It reads a copy of the person's **own**
target code from the workspace, runs local security scanners against it, optionally asks a local model to triage
the findings through the node's chat-only broker, and writes a SARIF + Markdown report.

A person never calls `p2plab` directly in normal use — the lab runner (`p2psandbox` in lab mode) sets its argv and
environment and runs it with no network. It is documented here so a reviewer can audit it and reproduce a scan.

## Synopsis

```
p2plab [scan | plan | catalog]
p2plab replica --har FILE [--addr 127.0.0.1:0] [--origin HOST[:PORT]]... [--summary] [--max-wall-s N] [--max-mb N]
```

Required privileges: **non-root**. The lab runner runs it as UID 10002 inside a container with `network_mode: none`,
`cap_drop: ALL`, no-new-privileges and a read-only root. It must not be run as root.

## Subcommands

| Subcommand | Default | What it does |
|---|---|---|
| `scan` | yes (used when no argument is given) | Profiles the target (languages, package manifests, infrastructure files, built binaries), decides every catalogue tool with a reason, runs the built-in RE2 rules and every selected external tool, redacts secrets and machine paths, writes the report, then (if a broker socket is set) a model-triage summary. The gateway's lab jobs always run this. |
| `plan` | no | Profiles the target and prints the tool plan as JSON (`languages`, `ecosystems`, `iac`, `binaries`, and one `items[]` entry per catalogue tool with `run` and `reason`). Runs no tool and writes no file. For people and the IDE. |
| `catalog` | no | Prints the embedded tool catalogue (JSON, [files/pentest-tools-catalog.md](../files/pentest-tools-catalog.md)). |
| `replica` | no | (B5, 2026-12-12) Serves a recorded capture (HAR file) of the person's own web app on loopback, from memory, so dynamic lab tools have a target without running the app; `--summary` prints the covered endpoints and exits. Flags below; [features/recorded-capture-replica.md](../features/recorded-capture-replica.md). |

Any other argument exits 1 (`unknown mode`). `scan`, `plan` and `catalog` take no flags; everything else is configured
by the environment the lab runner sets. The catalogue is validated before any mode runs; an invalid catalogue exits 1 (fail closed).

### `p2plab replica` flags

| Flag | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--har` | path | (required) | a regular file | The HAR 1.2 file (browser "Save all as HAR with content"). | Must not be a link (CWE-59); size-capped before parsing. Request headers and cookies in it are never read into memory. |
| `--addr` | host:port | `127.0.0.1:0` | loopback IP literal or `localhost`; port 0 = any free port | Where to listen. | Anything that is not loopback is refused before the file is read (exit 2, CWE-1327). |
| `--origin` | host or host:port, repeatable | the host of the first HTML page, else the most frequent host | at most 8; no scheme, path or user info | Which recorded site(s) to replay. Every other site in the capture (CDNs, analytics, sign-in providers) is dropped. | The lab never impersonates third-party sites (CWE-346). |
| `--summary` | flag | off | | Print `{origins, entries, endpoints[], dropped, cookies_redacted}` as JSON and exit; no server. | Endpoints list method, path, statuses, content type and query parameter **names**, never values or bodies (CWE-200). |
| `--max-wall-s` | int | 3600 | 1-86400 | Stop serving after this many seconds (also stops on SIGINT/SIGTERM). | Bounded lifetime (CWE-400). |
| `--max-mb` | int | 64 | 1-256 | Refuse a larger HAR file. | CWE-400. |

When serving, the first stdout line is JSON: `{"listening":"http://127.0.0.1:PORT","origins":[...],"entries":N}`.
Exit codes: `0` served until the wall clock or a signal (or printed the summary); `1` the HAR could not be used
(not a regular file, too large, not a HAR, no usable entry for the origin) or the address could not be bound;
`2` bad flags (missing `--har`, non-loopback `--addr`, out-of-range numbers, a bad `--origin`, extra arguments).
Messages on stderr are fixed text and never quote the capture (CWE-209).

## Environment (set by the lab runner, never by the job)

| Variable | Type / allowed values | Default | Description | Security |
|---|---|---|---|---|
| `P2P_LAB_ENGINE` | `native` \| `artex` | `native` | Which engine to run. `artex` is handled by a separate arm's-length image, not by this binary. | Fixed word, not attacker-controlled |
| `P2P_LAB_INFER_SOCKET` | absolute path, ≤ 100 bytes | empty | The node's chat-only model-broker Unix socket. Empty = no model-triage step. | The runner reaches the model only here; chat text only (CWE-918). Never passed to external tools |
| `P2P_LAB_OUT` | absolute path | `/work/out` | Folder the report is written to (`findings.json`, `findings.sarif`, `report.md`). When `TMPDIR` is inside the target (as in lab jobs), the tools' scratch folder `.p2plab-scratch-*` is made here and removed before the scan ends. | Written as data, never rendered |
| `P2P_LAB_TARGET` | workspace subfolder (clean relative path) | workspace root | The subfolder holding the target code. | Read as data; the target is never executed |
| `P2P_LAB_MAX_FINDINGS` | integer 1–10000 | 2000 | Cap on findings kept (all tools together). | Bounds memory/output (CWE-400, CWE-770) |
| `P2P_LAB_MAX_COST` | `low` \| `medium` \| `high` | `high` | Most expensive catalogue cost class allowed in this run; dearer tools are skipped with a reason. | Bounds run time (CWE-400) |
| `P2P_LAB_SEMGREP_RULES` | absolute, clean path | `/opt/p2p-lab/semgrep-rules` | Folder of semgrep rules ([files/lab-semgrep-rules.md](../files/lab-semgrep-rules.md)). Missing = semgrep skipped with a reason. | Relative or unclean paths are ignored (CWE-22); semgrep never uses the Registry |
| `P2P_LAB_APPROVED_TOOLS` | comma list of catalogue ids (at most 16 read) | empty | The tools the owner approved for this lab (`approve_tools` in `POST /v1/labs`). Only `per-run` tools need it. Added 2026-12-12. | The runner sets it from the gateway-signed job and overrides any value a job sets; it signs the same list into the attestation (NIST AC-6, AU-10). Malformed ids are ignored |
| `P2P_LAB_REQUIRE_APPROVAL` | comma list of catalogue ids (at most 16 read) | empty | Tools that are `none` in the catalogue but need a per-run approval in this lab, because the gateway operator set `GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL` (e.g. `rea`). Added 2026-12-12. | Only adds gates: a `per-run` tool stays `per-run`. The runner sets it from the gateway-signed job, overrides any job value and signs it into the attestation (NIST AC-6, AU-10). Malformed ids are ignored |
| `P2P_LAB_TRIVY_CACHE` | absolute, clean path containing `db/trivy.db` | `/opt/p2p-lab/trivy-cache` | trivy's offline database. Missing = trivy skipped with a reason. | Same path rules; trivy runs with `--skip-db-update --offline-scan` |
| `TMPDIR` | path | system default | Base for the tools' scratch folder when it is outside the target. | Each tool gets a private 0700 folder inside it, removed after the tool ends |

## How tools are chosen and run

The tool list is the embedded catalogue, not whatever happens to be on `PATH`. For each entry the selector applies, in
order: status (`planned` entries are listed, never run) → phase (dynamic tools need a running target on loopback:
since 2026-12-12 the recorded-capture replica of a `.har` input, which `scan` starts on `127.0.0.1:<free port>` for
the length of the scan; binary tools need built binaries) → match against the target profile → executable on `PATH`
→ helper commands (`requires`, e.g. gosec needs `go`) → offline data sets → cost budget → approval (`per-run` tools
run only when `P2P_LAB_APPROVED_TOOLS` names them; tools in `P2P_LAB_REQUIRE_APPROVAL` are treated as `per-run` too). The first gate that fails is the reason shown in the plan. `plan`
starts no replica; it reports what would run against it.

Each selected tool then runs:

- with the fixed `argv` from the catalogue (no shell; placeholders become exactly one argument each, CWE-78/88),
  the target as its working directory, a 10-minute timeout and a 16 MiB output cap;
- with a **fresh environment**: only `PATH` is inherited; `HOME`, `TMPDIR`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME` point
  into a private 0700 folder deleted afterwards; `LANG=C.UTF-8`, `NO_COLOR=1`; plus the entry's fixed env profile
  (`go-offline`: `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, Go caches in the private folder, `GOFLAGS`
  unset so `go.mod` is never rewritten; `node-offline`: `NO_UPDATE_NOTIFIER=1`, `CI=1`,
  `npm_config_update_notifier=false`, `npm_config_offline=true`). Driver variables such as the broker socket are not
  passed (CWE-526);
- and its result is checked: empty or unreadable output, output over the cap, a timeout, or the tool's own report of
  an incomplete run (gosec "Golang errors", bandit `errors`, SARIF `executionSuccessful: false` or error
  notifications) becomes a **tool error** in the report. A broken tool is never read as "no findings". Tool errors
  carry counts only, never the tool's error text (it can quote code or paths; CWE-209).

| Tool (catalogue id) | Runs when | Command (after placeholders) |
|---|---|---|
| `p2plab-rules` | always | built in: RE2 line rules (eval/exec, shell=True, yaml.load, pickle, innerHTML, string-built SQL, weak hashes, InsecureSkipVerify, AWS keys, private keys, generic secrets), and since 2026-12-26 the 63 rules of the [audit catalogue](../files/audit-playbooks-catalog.md) for contracts, drivers, firmware, mobile, hardware and infrastructure files |
| `gitleaks` | any target | `gitleaks detect --no-git --no-banner --redact --source <target> --report-format sarif --report-path <private>/report.out` |
| `semgrep` | Python, JavaScript, TypeScript or Go files, and the rule pack present | `semgrep --quiet --metrics off --disable-version-check --sarif --timeout 0 --config <rules> <target>` |
| `bandit` | Python files | `bandit -r -f json -q <target>` |
| `gosec` | Go files and `go` on PATH | `gosec -fmt=json <target>/...` (no `-quiet`: with it gosec prints nothing when nothing is found, which hides load errors) |
| `flawfinder` | C or C++ files | `flawfinder --sarif --quiet --dataonly <target>` |
| `shellcheck` | shell scripts | `shellcheck -f json1 <each shell file>` |
| `trivy-fs` | package manifests and an offline DB | `trivy fs --quiet --skip-db-update --skip-java-db-update --offline-scan --cache-dir <db> --scanners vuln --format json <target>` |
| `checksec` | built ELF binaries (≤ 50) | `checksec --output=json --file=<binary>` per binary |
| `p2plab-web` | `.har` recordings among the inputs | built in: passive header, cookie, CORS, error-page and URL checks over the recorded responses ([features/recorded-capture-replica.md](../features/recorded-capture-replica.md) section 2.1) |
| `hadolint` | Dockerfiles or Containerfiles | `hadolint -f json --no-fail --no-color <each Dockerfile>` |
| `rea` | built ELF binaries and `node` on PATH | `rea audit-release-exposure <target> --json` (REA's read-only release audit; env `node-offline`) |
| `whatweb` | a `.har` input (the replica is running) **and** the owner's approval | `whatweb --color=never --no-errors --aggression=1 --follow-redirect=never --max-threads=1 --log-json=<private>/report.out http://127.0.0.1:<port>/` |

Third-party tool manuals: [semgrep CLI](https://semgrep.dev/docs/cli-reference),
[bandit](https://bandit.readthedocs.io/en/latest/start.html), [gosec](https://github.com/securego/gosec#usage),
[gitleaks](https://github.com/gitleaks/gitleaks#usage), [flawfinder](https://dwheeler.com/flawfinder/),
[shellcheck](https://github.com/koalaman/shellcheck/blob/master/shellcheck.1.md),
[checksec](https://github.com/slimm609/checksec), [trivy fs](https://trivy.dev/latest/docs/references/configuration/cli/trivy_filesystem/),
[hadolint](https://github.com/hadolint/hadolint#cli), [WhatWeb](https://github.com/urbanadventurer/WhatWeb/wiki/Usage),
[REA](https://github.com/morluto/rea).
Flags to avoid adding: semgrep `--config auto` or `--config p/...` (needs the Registry), gitleaks without
`--redact` (secret values in the report), gosec `-quiet` (hides failures), trivy without `--skip-db-update`
(tries to download), WhatWeb `--aggression` above 1 or `--follow-redirect` other than `never` (sends more and
active requests), any REA command other than `audit-release-exposure` (its other commands start capture, agents or
instrumentation).

## Output

- `findings.json` — the whole report: `engine`, `target`, `network` (`none`, `present` or `unknown`, from the interfaces the
  engine saw), `files_scanned`, `skipped_files` (up to 200 files and folders, a folder with `/` at the end, with the reason) and `skipped_count`, `tools`
  (ids of the catalogue tools that ran; `[]` when only the built-in rules ran, which are not listed), `findings[]`
  (`rule_id`, `severity`, `cwe`, `message`, `file` relative to the target, `line`, `evidence`, `source` = catalogue
  id, `secret` when it is about a credential), `tool_plan` (the plan above), `tool_errors`, `model_note`.
  Since 2026-12-26 `tool_plan` also has `project_types` (kinds found, with review questions) and `elsewhere` (checks that
  fit but do not run in the lab).
- `findings.sarif` — SARIF 2.1.0 for CI / code-scanning tools (no evidence text); files and folders that were not scanned are tool
  execution notifications.
- `report.md` — a human report with a "Tool plan" table (every tool, ran or not, and why), tool errors, a "Not scanned"
  list, what is known about the network during the run, and the findings. All text is escaped (CWE-79) because the target (and any model answer) is untrusted.

**Coverage (since 2026-12-26):** the built-in rules read lines up to 2 MiB; a file with a longer line, a file that is too large
or cannot be read, and files past the limit are listed as not scanned instead of being passed over. Folders named
`.git`, `node_modules`, `vendor`, `venv`, `.venv`, `target`, `dist`, `build` or `__pycache__` are not read by the built-in rules. Each
one is a single entry in the list, whatever it holds. To check such a folder, name it as the target. The last line on stdout
says `over N files (M not scanned)`; M counts a folder once. Links and files that are not source are not counted.

**Redaction (all three files, `internal/lab/redact.go`):** a credential finding (a secrets tool, or CWE-798 /
CWE-259 / CWE-321) keeps its location only: evidence removed, quoted values in its message replaced by
`'(redacted)'`. Token-shaped values (GitHub, AWS, Slack, Google, OpenAI-style keys, JWTs, PEM private keys) are
replaced in every finding, and the target's absolute path and the scratch path are cut (CWE-532, CWE-200). Before
2026-12-12, `findings.json` kept the matching line of the built-in secret rules and bandit's quoted password.

Exit codes: `0` the mode completed (scan: the report was written, even if some tools had errors — they are in the
report); `1` an unknown mode, an invalid catalogue, a target that does not exist or is a link (no report is written; `plan`
checks it too), an unwritable output folder or another runtime failure (message
on stderr, no secrets or source in it, CWE-532).

## Examples

```bash
# How the lab runner invokes it (no network, as UID 10002):
P2P_LAB_OUT=/work/out P2P_LAB_TARGET=. p2plab scan

# See which tools would run on a checkout, and why, without running any:
p2plab plan | jq -r '.items[] | "\(.run)\t\(.id)\t\(.reason)"'

# Print the catalogue's runnable tools:
p2plab catalog | jq -r '.tools[] | select(.status=="runnable") | .id'

# With model triage through the node's broker:
P2P_LAB_INFER_SOCKET=/run/p2p-lab-infer/infer.sock P2P_LAB_OUT=/work/out p2plab scan

# Reproduce a lab scan locally with no network (Linux), using the repo's rule pack and only cheap tools:
P2P_LAB_OUT=$PWD/lab-out P2P_LAB_SEMGREP_RULES=$PWD/deploy/lab/semgrep-rules P2P_LAB_MAX_COST=low \
  unshare -rn p2plab scan && cat lab-out/report.md

# A lab over a HAR recording of my own app, with WhatWeb approved (the replica starts on loopback by itself):
P2P_LAB_OUT=$PWD/lab-out P2P_LAB_APPROVED_TOOLS=whatweb p2plab scan   # in a folder holding app.har

# What does a recorded capture of my app cover? (no server)
p2plab replica --har ./my-app.har --summary | jq -r '.endpoints[] | "\(.method) \(.path) \(.statuses)"'

# Serve it on a fixed loopback port for 10 minutes, only the app's own host:
p2plab replica --har ./my-app.har --origin app.example:8443 --addr 127.0.0.1:18080 --max-wall-s 600
```

## Dependencies

Go standard library only (the external tools are separate programs; their pins are in
[files/lab-toolbox-requirements.md](../files/lab-toolbox-requirements.md)). See [features/offline-security-lab.md](../features/offline-security-lab.md) for the
engine's place in the lab and its threat model.
