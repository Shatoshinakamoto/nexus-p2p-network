# Offline security lab: sandbox-only pentests of your own code

Status: **built, EXPERIMENTAL** (ADR-063, accepted 2026-12-08). Off by default. This page documents what is
implemented; the design, the decisions L1–L7 and the full threat model are in
[offline-security-lab-design.md](offline-security-lab-design.md).

The offline security lab runs offensive-security testing (static scanners today; an autonomous engine such as
ARTEX later, opt-in and arm's-length) against a copy of **your own** source code or application, inside a runner
that has **no network at all**. It is deliberately **not** a network pentest tool: there is no field anywhere to
aim it at an external host, the runner proves it is offline with egress canaries before and after every job, and it
signs an attestation the gateway verifies. The network can never be turned into a platform that attacks anyone else.

## 1. Overview

A "lab" is a new sandbox job kind. The gateway's `POST /v1/labs` takes a target that is **your own code** — a file
you upload or a project version the gateway already holds — and dispatches one signed `lab` job to a lab runner. The
runner, a container with `network_mode: none`, copies the target into a throw-away workspace, runs the lab engine
(the built-in native scanner and, if present, `gosec`, and later ARTEX), writes a report, and returns it with a
signed attestation that records the isolation profile and the egress-canary results. Nothing the lab does can reach
the host, the LAN, other nodes or the internet.

**Problem it solves:** people want to security-test their own code with the same autonomous agents that do network
pentests, without the risk that the tool (or a volunteer network) becomes an attack platform. The lab gives them the
offensive-testing value with a hard, verified no-network envelope.

## 2. How it works

```mermaid
flowchart LR
  C[Client / app] -->|POST /v1/labs: file_id or project+path| G[Go gateway]
  G -->|signed lab run_job, one p2plab step| N[Lab node]
  N -->|Unix socket, signed envelope| R[Lab runner  network_mode: none]
  subgraph R[Lab runner - no network, loopback only]
    P[p2plab driver] --> S[built-in rules + catalogue tools]
    P -. chat only .-> B
  end
  N -->|serves chat-only model broker| B[(local model via node Ollama)]
  R -->|report + signed attestation| N --> G --> C
```

1. **Intake (gateway, `internal/gateway/labs.go`).** `POST /v1/labs` is refused with 404 unless
   `GATEWAY_OFFLINE_LAB=on` **and** `GATEWAY_EXEC` is on. The request body is read with a strict allow-list
   (`engine`, `inputs`, `wall_s`, `authorization`, `max_findings`); **any other field is rejected**
   (`lab_field_not_allowed`), so there is no `url`, `host` or `ip` to smuggle in (CWE-918, CWE-20). `inputs` is a
   `file_id` upload **xor** a `project_id` + `path` the gateway already holds — your own code only (CWE-284).
2. **Dispatch (gateway, `internal/gateway/runs.go`).** The gateway builds a `run_job` with a single `p2plab` step
   and a `lab` object, signs it (Ed25519) and sends it only to a node whose capability record advertises a lab
   runner whose engine allow-list covers the requested engine.
3. **Run (runner, `cmd/p2psandbox`, `internal/sandbox/lab*.go`).** With `P2P_SANDBOX_OFFLINE_LAB=on` the runner
   accepts **only** `lab` jobs (one fixed `p2plab` step; no interactive sessions, no workspace). Before and after
   the job it runs egress canaries (section 4). It verifies the gateway's signature on the job itself (CWE-345).
4. **Scan (driver, `cmd/p2plab`, `internal/lab`).** `p2plab` profiles the target, picks tools from the lab tool
   catalogue with a reason for each (section 2.1), runs the built-in rules (always) and the selected tools, redacts
   secrets and machine paths, writes `findings.json`, `findings.sarif` (SARIF 2.1.0) and `report.md` (with the tool
   plan), and — if a model broker socket is present — asks a local model to triage the findings (rule ids, counts
   and the tool plan only, never your source).
5. **Attest and return.** The runner signs an attestation (job id, input digests, isolation profile, canary
   results) and returns it with the report. The gateway verifies the attestation against the lab public key it
   pinned from the node's capability record and rejects the result if egress was possible
   (`lab_egress_detected`, no evidence returned).

### 2.1 Tool selection (the lab tool catalogue)

Added 2026-12-12 (Pheonix's request for a catalogue that lists every tool with its use cases, language-specific or
universal reach, so the lab can pick tools strategically).

```mermaid
flowchart LR
  T[target files] --> PR[profile: languages, manifests, IaC, ELF binaries]
  C[(embedded catalogue: 29 tools)] --> SEL[selector: one reason per tool]
  PR --> SEL
  SEL -->|run| RUN[tool runner: fixed argv, fresh env, private HOME, caps]
  SEL -->|skip + reason| PLAN[tool plan in the report]
  RUN --> CHK{readable output? tool says complete?}
  CHK -->|yes| RED[redact secrets + paths] --> REP[report]
  CHK -->|no| ERR[tool error in the report]
```

- **Catalogue** (`internal/lab/catalog/pentest-tools.catalog.json`, embedded; every field in
  [files/pentest-tools-catalog.md](../files/pentest-tools-catalog.md)): kind (SAST, SCA, secrets, IaC, binary, DAST,
  network, crypto, ...), phase (static, binary, dynamic), what it applies to (GitHub Linguist languages, OSV
  ecosystems, IaC types, IANA protocols, built binaries), what it detects (CWE and OWASP Top 10 2021 ids), cost,
  licence, approval and, for runnable tools, the fixed argv and output parser. 12 tools are runnable today (since B5
  part 2: the built-in passive web checks, Hadolint, REA's release audit and, with approval, WhatWeb), 18 are listed
  as planned (they show "would apply" in the plan but never run).
- **Profiler** (`profile.go`): counts files per language, finds package manifests and IaC files, finds ELF
  binaries (also inside `target/`, `dist/`, `build/`) and, since B5 part 2, HAR recordings (`.har`, at most 4,
  each within the replica's size cap); symlinks are never followed; everything is capped.
- **Selector** (`select.go`): gates in order — status, phase possible now, match, executable present, helper commands
  present (`requires`), offline data present, cost budget (`P2P_LAB_MAX_COST`), approval. Deny by default: a
  `per-run` tool (every dynamic, destructive and password-audit tool) runs only when the owner approved it for this
  lab (section 2.2).
- **HAR recordings** (B5 part 2, [recorded-capture-replica.md](recorded-capture-replica.md)): the built-in
  `p2plab-web` checks read the recorded responses (headers, cookie flags, CORS, verbose errors, credentials in URLs,
  mixed content, files that should not be public), and the first recording is served by the replica on
  `127.0.0.1:<free port>` for the scan, as the `{url}` target of approved dynamic tools (today WhatWeb).
- **Runner** (`external.go`): fresh minimal environment per tool, private 0700 HOME/TMPDIR removed afterwards, fixed
  offline flags, and a health check of every result. Empty or unreadable output, a timeout, or the tool's own report
  of an incomplete run is a **tool error** in the report, never "no findings".
- **Report:** a "Tool plan" table lists every catalogue tool, whether it ran and why; "No findings" is always printed
  next to it with "this is not proof of safety".
- **Images:** the default `lab-debian12` image runs the built-in rules and gitleaks/shellcheck/flawfinder only if
  present (gosec is in it, but needs `go`, so it is skipped with that reason). The **toolbox image**
  (`deploy/Dockerfile.sandbox.lab-toolbox-debian13`, set `P2P_LAB_DOCKERFILE` and `P2P_LAB_IMAGE`) carries semgrep
  with the project's own rule pack, bandit, gosec with Go 1.27.5, gitleaks, flawfinder, shellcheck and checksec, all
  hash- or snapshot-pinned ([files/lab-toolbox-requirements.md](../files/lab-toolbox-requirements.md)).

- **Any kind of project (2026-12-26):** the lab also applies the rules of the shared audit catalogue and its report lists what
  a reviewer still has to answer and which checks need the owner's computer ([any-project-audit.md](any-project-audit.md)).

### 2.2 Per-run tool approvals (B5 part 2, 2026-12-12)

```mermaid
sequenceDiagram
  participant O as Owner (API key)
  participant G as Gateway
  participant R as Lab runner (no network)
  participant L as p2plab
  O->>G: POST /v1/labs {inputs, approve_tools:["whatweb"]}
  G->>G: each id allowed by GATEWAY_OFFLINE_LAB_APPROVABLE? (else 403)
  G->>R: signed run_job {lab:{engine, approve_tools}}
  R->>R: validate list (≤16 plain ids), set P2P_LAB_APPROVED_TOOLS itself
  R->>L: p2plab scan
  L->>L: per-run tool selected only if approved, plan says so
  R->>G: result + attestation (signed approved_tools)
  G->>G: attested list == requested list? (else 422)
  G->>O: report + approved_tools + attestation
```

- The approval is a list of catalogue ids for **this lab only**. An approval does not lift any other gate: the tool
  must still match the target, be installed, fit the cost budget, and (for a dynamic tool) have a loopback target.
- The operator decides which tools callers may approve at all: `GATEWAY_OFFLINE_LAB_APPROVABLE` (empty by default,
  so nothing gated can run; `all`, or a comma list such as `whatweb`).
- The runner overrides any `P2P_LAB_APPROVED_TOOLS` a job tries to set, and the attestation's `approved_tools` is
  signed with the runner's lab key, so neither the node nor the job can widen the list unseen.
- Planned tools never run, approved or not.
- The operator can also make tools that normally run without approval need one per run:
  `GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL` (empty by default; for example `rea`). The list travels in the signed job as
  `lab.require_approval`, the runner sets `P2P_LAB_REQUIRE_APPROVAL` itself and signs it into the attestation's
  `require_approval`, and the gateway refuses a report whose list differs from its setting (422). It only adds gates:
  a catalogue `per-run` tool stays `per-run` whatever the setting says. List the same tools in
  `GATEWAY_OFFLINE_LAB_APPROVABLE`, or no caller can approve them and they never run. Owner decision 2026-12-12:
  REA's read-only release audit runs without approval by default (like `checksec`), with this setting as the option.

Two problems this found in the first lab version (fixed 2026-12-12, [SECURITY-LOG](../SECURITY-LOG.md)):
`semgrep --config auto` needs the Semgrep Registry (no network in the lab, so it could never work), and gosec without
`go` printed an empty result, so a Go project looked clean. A third: `findings.json` kept secret values (the
built-in secret rules' matching line, bandit's quoted password); all three report files are now redacted.

## 3. How it is secure (threat model and controls)

| Threat | Control | Standard |
|---|---|---|
| Aim the lab at an external host (turn it into a network-attack platform) | Intake allow-list has no URL/host/IP field; targets are a local upload or a held project version only | CWE-918, CWE-20, NIST SC-7 |
| Job code reaches the network | Runner is `network_mode: none`, `cap_drop: ALL`, no-new-privileges, read-only root; refuses to start with any interface but loopback | NIST SC-7, AC-4; CIS Docker 5.x |
| Isolation claimed but not real | Egress canaries run pre- **and** post-flight (TCP connect, DNS, raw/packet/vsock sockets, `CLONE_NEWNET`, default route) plus a positive loopback control; any egress possibility fails the job | NIST SI-6, AU-10 |
| Attestation forged / runner impersonated | Ed25519 attestation over job id, input digests, profile and canary results; gateway pins the lab public key from the signed capability record | CWE-345, NIST SC-12/SC-13 |
| Node reads the runner's signing key | Runner runs as UID 10002, the lab key is an **ephemeral in-process key** by default (never on disk or a shared volume); a file key must be 0600 owned by the runner | CWE-250, CWE-522 |
| Tampered / malicious job envelope | Runner verifies the gateway's signature on every job itself | CWE-345 |
| Model broker used as a network side-channel | Broker accepts chat messages only (allow-list: `messages`, `max_tokens`; roles `system`/`user`/`assistant`; no tools, URLs or file refs), rate-limited, one at a time; the runner has no route to Ollama | OWASP LLM01/LLM05, CWE-770 |
| Secrets / source leaked in the report or to the model | All three report files are redacted (`redact.go`, since 2026-12-12: credential findings keep their location only, token-shaped values and machine paths are removed everywhere) and markup is escaped (CWE-79); model triage sends rule ids, counts and the tool plan only, never source | CWE-532, CWE-200, CWE-79 |
| A tool fails and the report reads "no findings" | Every tool result is checked (empty, unreadable, over the cap, timed out, or the tool's own "incomplete" signal) and reported as a tool error; tools missing a helper (`requires`) or offline data are skipped with a reason in the tool plan | NIST SI-11, AU-3 |
| A missing target, an unread file or a run with a network reads as "no findings, offline" | Since 2026-12-26 a missing or linked target ends the run with exit code 1 and no report, files that were not scanned are listed with the reason, and the report's sentence about the network follows the interfaces the engine saw (`none`, `present`, `unknown`) | CWE-636, CWE-754, NIST AU-10 |
| A catalogue entry asks for the network, a shell, or autonomy it should not have | Strict catalogue validation at every start (no `needs_network`, dynamic = loopback only, `per-run` approval forced for dynamic/destructive/password-audit tools, `{url}` for dynamic tools only, built-ins only from the engine's own list, bare executable names, allow-listed placeholders and env profiles) | NIST AC-6, CM-7, SC-7; CWE-78, CWE-88; OWASP LLM06 |
| A gated tool runs without the owner's say-so, or the approval is widened in transit | Deny by default at three points: the operator allow-list (`GATEWAY_OFFLINE_LAB_APPROVABLE`), the runner's own validation (it sets `P2P_LAB_APPROVED_TOOLS`, never the job), and the selector; the approved list is signed into the attestation and the gateway refuses a report whose list differs; the gateway logs who approved what; the operator can add gates for tools that run unapproved by default (`GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL`, signed and attested the same way, never able to remove a gate) | NIST AC-6, AU-2, AU-10; OWASP LLM06 |
| A dynamic tool reaches beyond the lab | Its only target is `{url}`, which exists only while the replica serves on `127.0.0.1` (Listen refuses other addresses); the lab has no network; WhatWeb runs at aggression 1, one thread, no redirects | NIST SC-7; CWE-918 |
| A HAR recording leaks the owner's session into the report | The hardened replica loader never decodes request headers or cookies and redacts `Set-Cookie` values; the passive checks report names, paths and flags only, never values or body text; third-party origins are dropped | CWE-522, CWE-532, CWE-200 |
| A tool reads the driver's secrets or another tool's state | Each tool gets a fresh environment (PATH only inherited) and a private 0700 HOME/TMPDIR removed afterwards | CWE-526, NIST AC-6 |
| Supply chain of the toolbox tools | pip `--require-hashes --no-deps --only-binary`, Go tools from a go.sum-pinned module with `-mod=readonly` and GOSUMDB, Debian packages from a dated signed snapshot, digest-pinned base images (Hadolint from its upstream image by index digest), REA by `npm ci --ignore-scripts --omit=optional` from a reviewed lock; pip-audit, govulncheck and npm audit results recorded | CWE-494, CWE-829, SLSA, NIST SP 800-161 |
| Resource exhaustion | Per-lab wall-clock cap, per-key per-day cap, memory/CPU/pids/disk limits | CWE-400, CWE-770, CIS Docker 5.10/5.11/5.28 |
| ARTEX (AGPL-3.0) license contamination | The public ARTEX (`BaaRai/ARTEX`, continuation of `Autumn-27/ARTEX`) is **AGPL-3.0** (verified 2026-12-09). It is never vendored or linked; it runs as an arm's-length, digest-pinned separate image behind an opt-in engine flag, with source/licence/notices shipped and modifications published — see design [§8.3.1](offline-security-lab-design.md#831-artex-license-compliance-agpl-30). The shared verify code is the small public `labattest` package | AGPL-3.0, license hygiene, SLSA |

Standards applied overall: NIST SSDF (PS, PW, RV), NIST SP 800-53 (AC-4, AC-6, AU-10, CM-7, SC-7, SC-12, SI-6),
OWASP ASVS V1/V5/V13, OWASP API Security (unrestricted resource consumption, SSRF), CWE Top 25
(20, 78, 200, 250, 345, 400, 770, 918). Formal compliance still requires assessment.

## 4. Network isolation: enforcement and verification

**Enforcement.** The lab runner starts only when the backend is a container with no network, Landlock confinement
is on, and the only network interface is loopback. `P2P_SANDBOX_OFFLINE_LAB=on` also fails closed if any of those
is missing.

**Verification — egress canaries** (`internal/sandbox/lab_linux.go`, `RunCanaries`). Each runs with a 1.5 s
timeout; the lab fails if the wrong result appears:

| Canary | Must happen | Guards against |
|---|---|---|
| `tcp` | connect to each canary port (11434, 8080, 8000, 7400, 3000 by default) **fails** | a reachable model/dev service on host loopback |
| `dns` | a DNS lookup **fails** | a resolver / exfiltration channel |
| `default_route` | there is **no** default route | any route off the loopback net |
| `socket` | creating `AF_PACKET` and `AF_VSOCK` sockets is **refused** | raw/host-channel sockets |
| `unshare` | `CLONE_NEWNET` is **refused** (tried on a locked throw-away thread) | building a new network namespace |
| `loopback_control` | a loopback listener/connect **succeeds** | proves the canaries can detect connectivity (a true positive control, so "all failed" is meaningful) |

On a non-Linux runner `RunCanaries` returns not-OK, so labs there fail closed (`lab_other.go`). In practice labs
run only as Linux container runners, because the Windows/native backends block loopback entirely (the lab's target
server and its tester could not meet). See the design doc, section 4.

## 5. How to use it

### 5.1 Volunteer stack (own gateway)

```bash
cd deploy/volunteer
# add --offline-lab to your usual setup; it needs your own gateway and turns GATEWAY_EXEC on
./setup.sh --node-name my-node --models 'llama3.2:1b' --offline-lab
```

This adds `compose.lab.yml` (profile `offline-lab`): a second node (`p2p-node-lab`) and the lab runner
(`lab-sandbox`), and writes `GATEWAY_OFFLINE_LAB=on`. In the desktop app, tick **Offline security lab
(experimental)** in Setup (the same option). Then, as an admin key on that gateway:

```bash
# scan a project version the gateway already holds
curl --cacert tls/ca.pem https://localhost:8090/v1/labs \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  --data '{"engine":"native","inputs":{"project_id":"myproj","path":"."}}'

# or scan an uploaded archive of your own code (file_id from POST /v1/files)
curl --cacert tls/ca.pem https://localhost:8090/v1/labs \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  --data '{"engine":"native","inputs":{"file_id":"file_abc"},"max_findings":500}'
```

The response carries the run id; the finished run returns the report (`findings.json`, `findings.sarif`,
`report.md`) and `lab_attestation`.

### 5.2 Running the driver directly (offline, for development)

`p2plab scan` reads the target from the workspace (`P2P_LAB_TARGET`, default the workspace root) and writes the
report to `P2P_LAB_OUT` (default `/work/out`). It makes no network calls. See [commands/p2plab.md](../commands/p2plab.md).

## 6. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library (`crypto/ed25519`, `regexp` RE2) | Go 1.27.4 | attestation, broker, scanner rules (no catastrophic backtracking) | n/a (stdlib) |
| gosec | v2.31.0 | Go source security scanner in the lab images (built from source, GOSUMDB-verified; the toolbox builds it from `deploy/lab/gotools` with go.sum pins). Not older: earlier versions read a very large package only in part | 2026-12-22: OSV.dev no advisories; govulncheck on the toolbox build (Go 1.27.5): none |
| Toolbox tools: semgrep 1.189.0, bandit 1.9.4, gitleaks v8.30.1, Go 1.27.5, flawfinder / shellcheck / checksec (Debian 13) | pinned | the catalogue's runnable static tools, in `Dockerfile.sandbox.lab-toolbox-debian13` | 2026-12-12: pip-audit (two semgrep dependencies have advisories, accepted risk: [files/lab-toolbox-requirements.md](../files/lab-toolbox-requirements.md)), govulncheck on gosec and gitleaks: none |
| whatweb | Debian 13 package (0.5.5 in the snapshot) | WhatWeb fingerprinting of the loopback replica | 2026-12-12: OSV.dev (Debian and Debian:13) none; Debian security tracker lists no open issue for trixie 0.5.5-1. It is a client; its only target is the lab's own replica |
| Hadolint | v2.16.1 (`docker.io/hadolint/hadolint:v2.16.1@sha256:e34c5043…`) | Dockerfile lint | 2026-12-12: OSV.dev (Hackage `hadolint`) none; it reads files only |
| REA (`rea-agents`) | 7.1.0, 132 packages installed (optional packages omitted) | release exposure audit of built outputs | 2026-12-12: `npm audit --omit=dev --omit=optional` 0 findings; OSV.dev `rea-agents@7.1.0` none. 7.0.0 was rejected: it bundles cross-spawn 7.0.x (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f, critical, Windows-only); 7.1.0's optional Frida tree carries minimatch GHSA-g3hv-75wg-m249 and GHSA-c859-jr93-m5j4 (moderate) and is not installed ([files/lab-rea-lockfile.md](../files/lab-rea-lockfile.md)) |
| Node.js | 22.23.5 (`node:22-trixie-slim@sha256:f0960f8d…`) | runs REA | the same pinned image the repo's other Node Dockerfiles use |
| trivy | optional, in no image yet | dependency CVEs from an offline database | its database changes daily and must be pinned before it ships |

No new third-party Go modules are added to the gateway or node; the gateway/runner share the small public
`labattest` package (in the nodes repo) so ARTEX code is never imported.

## 7. Limitations and known risks

- **Experimental**, off by default. Labs run only on Linux container runners (the native/Windows backends block
  loopback, so a target server and its tester cannot meet there).
- The lab model broker needs the lab node to reach Ollama; with `--node-role tools` (no Ollama) there is no model
  triage step. Labs still run and report.
- The built-in scanner is a pattern scanner (RE2), not a full SAST engine. The toolbox image adds semgrep (with the
  project's own 14 rules, not the Semgrep Registry), bandit, gosec, gitleaks, flawfinder, shellcheck and checksec.
  Since B5 part 2 it also runs Hadolint, REA's release audit and the passive web checks of HAR recordings, and,
  with a per-run approval, WhatWeb against the replica. Other dynamic tools (nmap, ZAP, sqlmap, ...) stay planned:
  a replica answers only what was recorded, so they need the real app running in the lab (ARTEX's target-app
  runner). ARTEX (autonomous) is a separate follow-up (design section 8), opt-in and arm's-length.
- Only the first HAR recording (by name) is replayed for dynamic tools; the passive checks read all of them (at
  most 4).
- gosec type-checks with Go 1.27.5 and no network: a project whose dependencies are not vendored, or whose `go.mod`
  needs a newer Go, gets a tool error ("could not fully load N packages") with partial results. Since gosec v2.31.0 the same
  goes for a Go package that `go build` refuses, for example one with a C file beside it that does not use cgo.
- Redaction removes well-known token formats and credential findings' values; an unusual secret format inside an
  ordinary (non-credential) finding's message could still appear. The reports go to the owner only.

- The built-in scanner is a pattern scanner (RE2), not a full SAST engine; `gosec` covers Go; `semgrep`/`bandit`
  cover more when layered in. ARTEX (autonomous, the public AGPL-3.0 `BaaRai/ARTEX`, now forked to
  `Shatoshinakamoto/ARTEX`) is being built as an opt-in, arm's-length engine with three capabilities as a setting —
  `dynamic` (default: ARTEX + your app on loopback), `static` (source review), and native-only (no ARTEX) — see design
  [§8.3.2](offline-security-lab-design.md#832-artex-run-modes-all-three-as-settings-dynamic-is-the-default). **What is
  built so far (code, cloud-unit-tested):** the run-mode settings/attestation plumbing, the loopback broker→OpenAI
  bridge, the ARTEX API client/finding-converter/driver and env hardening (`internal/labartex`), the `p2plab-artex`
  image entry ([command page](../commands/p2plab-artex.md)), and the ARTEX lab image Dockerfile
  (`deploy/Dockerfile.sandbox.lab-artex-debian12`, fork pinned by commit, AGPL source/licence shipped). The PC image
  smoke found ARTEX refuses to start unless it can isolate its own agents as root, so (increment 3, Pheonix's choice)
  it now runs as **mode A** by default — container-root under a user namespace with only setuid-drop capabilities,
  `no-new-privileges` kept on, no network, PostgreSQL dropped to a non-root user — with **mode B**
  (`P2P_LAB_ARTEX_ALLOW_UNISOLATED=1`, ARTEX's isolation off) a **developer local-test only** switch, never a job
  field or a public-network feature. The bridge also now carries ARTEX's tool calls (best-effort prompted
  tool-calling; the broker stays chat-only), and `static`/`dynamic` modes tell agents to read the source via the
  shell tool. The image and compose profile pass the Dockerfile-pin and compose-hardening checks. A first PC run
  (increment 4) found and fixed the remaining mode-A blocker: ARTEX's isolation self-test needs the database to be
  unreachable by an unprivileged agent, so the PostgreSQL socket/data dirs are now forced to `0700` and the DB uses
  **scram-sha-256 password auth** (not trust) with a UTF-8 locale. Reports are now **fail-closed**: an errored,
  failed or timed-out run is written but marked `incomplete` (warning banner in `report.md`, SARIF
  `executionSuccessful=false`) and exits non-zero, so a failed scan can never read as clean. **PC-verified
  (increments 4–5):** under mode A ARTEX passes its isolation self-test on the password DB, starts, authenticates,
  and its agents drive a task through the JSON tool-calling bridge — `qwen2.5-coder:7b` read a sample app via the
  shell tool and recorded a real high-severity SQL-injection, and partial findings export to `findings.json` + SARIF
  + `report.md` at the time limit. ARTEX is therefore runnable as a lab engine, and still off by default. **Full
  container path (in progress):** the first full gateway→node→lab-runner container run found that path did not yet
  work end-to-end (the earlier milestone drove ARTEX directly, not through the sealed runner) — the runner refused
  container-root, the node could not reach the job socket, the driver wrote outside its Landlock workspace, the
  gateway collected no report, and Podman rejected some tmpfs options. All five are fixed (gateway `collect` +
  `P2P_LAB_OUT`, a userns-gated container-root allowance, runner group `0:10001`, workspace-relative driver paths,
  trimmed tmpfs options) and are being re-verified on the PC. **Still not verified by a full PC run:** that the whole
  container path now passes with live canaries, and a task that ends by itself before the time limit.
  Its AGPL-3.0 compliance and the no-network/no-Docker-socket (degraded `ARTEX_SANDBOX=off`) hardening are in design
  [§8.3 / §8.3.1 / §8.3.3](offline-security-lab-design.md#83-artex-engine-l1-allowed-build-in-progress).
- ARTEX `dynamic` mode **runs your app** inside the sealed container (the native engine never runs your code); it is
  contained by the no-egress seal and the pre/post canaries, an accepted trade recorded in the security log. The lab
  broker is **chat-only**, so an engine that relies on native tool-calling may degrade over it.
- **Model quality drives ARTEX's results.** The bridge carries tool calls as prompted JSON over the chat-only broker,
  so a small local model can stall — in PC increment 5 `qwen2.5-coder:7b` repeated a `wait` call ARTEX rejects
  instead of reporting, and did not reproduce the SQL-injection a scripted driver did. For useful ARTEX findings,
  point the lab broker at a stronger tool-calling model (`P2P_LAB_ARTEX_INFER_MODEL`); a weak model does not make a
  target "clean" — a run that reports nothing is still the empty report, not a clean assessment.
- **Report verdict vs. exit code.** A run that hits the lab budget **with** findings is written, marked `incomplete`,
  and exits `0` so the partial report is kept, not discarded; a budget hit with **no** findings, an ARTEX failure, or
  an unreadable findings list exits non-zero. Always read the `incomplete` flag / banner, not just the exit code:
  `incomplete` means the target was not fully assessed regardless of the exit status.
- Remote-gateway labs are a follow-up; `--offline-lab` requires your own gateway today.
- Writing code to these standards does not make the system "compliant"; formal compliance requires assessment.

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `POST /v1/labs` returns 404 | `GATEWAY_OFFLINE_LAB` off or `GATEWAY_EXEC` off | set up with `--offline-lab` (it sets both), or set the env and restart the gateway |
| `lab_field_not_allowed` | the request body has a field outside the allow-list (e.g. a URL) | send only `engine`, `inputs`, `wall_s`, `authorization`, `max_findings`, `approve_tools`; targets are `file_id` or `project_id`+`path` |
| 403 `lab_tool_not_approvable` | `approve_tools` names a tool the operator did not allow | add it to `GATEWAY_OFFLINE_LAB_APPROVABLE` (or leave it out of the request) |
| rea (or another tool) skipped with "this gateway's operator requires a per-run approval for it" | `GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL` lists it | send `"approve_tools": ["rea"]` (and make sure `GATEWAY_OFFLINE_LAB_APPROVABLE` allows it), or remove it from the setting |
| 422 "the attested required approvals differ from this gateway's" | the runner did not pass on the operator's `require_approval` list (an older runner image refuses the key outright) | do not trust that report; rebuild the lab runner image from this release |
| whatweb: "needs a per-run approval from the owner" in the tool plan | no `approve_tools` in the request | send `"approve_tools": ["whatweb"]` with a `.har` input |
| whatweb: "dynamic phase: needs the app running on loopback" | no `.har` recording among the inputs, or the replica could not start (see `tool_errors`) | upload a HAR saved "with content" from your own app |
| 422 `lab_attestation_invalid` after approving tools | the runner's signed approval list differs from the request (tampering, or a runner fault) | do not trust that report; rebuild the lab runner image from this release |
| lab job refused as an invalid lab spec when `approve_tools` is sent | the lab runner image is older than B5 part 2 and does not know `approve_tools` (it refuses unknown keys) | rebuild the lab runner image |
| run fails `lab_egress_detected` | an egress canary found possible connectivity | the runner is not actually offline — confirm `network_mode: none`, `cap_drop: ALL`; do not add networks to `lab-sandbox` |
| runner refuses to start | not a no-network container, not PID 1, running as root, or Landlock off | run it exactly as `compose.lab.yml` does (see [configuration/volunteer-compose.md](../configuration/volunteer-compose.md)) |
| no model-triage section in the report | no broker socket, or the lab node has no Ollama | set `P2P_LAB_INFER_MODEL` and give the lab node a reachable Ollama, or ignore (triage is optional) |
| a tool you expected is "not installed in this lab image" in the tool plan | the default image has only the built-in rules and gosec | build the toolbox image (`P2P_LAB_DOCKERFILE=deploy/Dockerfile.sandbox.lab-toolbox-debian13`, `P2P_LAB_IMAGE=p2p-ai/sandbox:lab-toolbox-debian13`) |
| gosec: "needs the go command" | the image has gosec but no Go toolchain | use the toolbox image |
| tool error "Go could not fully load N package(s)" | dependencies not vendored, `go.mod` needs a newer Go than 1.27.5, or `go build` refuses the package (for example a C file beside Go files without cgo) | run `go mod vendor` in the project before uploading it, make it build, or accept partial results |
| tool error "produced no readable output" | the tool crashed, or needed something the lab does not have | run `p2plab plan` and the tool by hand in the same image with `unshare -rn`; report it |
| semgrep skipped: "offline data set semgrep-rules is not present" | no rule pack at `/opt/p2p-lab/semgrep-rules` or `P2P_LAB_SEMGREP_RULES` | use the toolbox image, or mount a rule folder and set the variable to its absolute path |

## 9. Test evidence

Runs that verified this feature (2026-12-09, commit `730613a`):

- [runs/2026-12-09_015551Z_offline-lab_730613a](../../HistoryTest/runs/2026-12-09_015551Z_offline-lab_730613a) —
  e2e (`scripts/offline_lab_e2e.py`): native engine flags eval/md5/InsecureSkipVerify, SARIF 2.1.0 valid, secret
  redacted, and `p2psandbox` lab mode fails closed in a networked environment. **pass**.
- [runs/2026-12-09_015604Z_node-go_730613a](../../HistoryTest/runs/2026-12-09_015604Z_node-go_730613a) — nodes
  unit tests `internal/sandbox` + `internal/node` + `internal/lab` (runner lab mode, canaries, attestation,
  broker, scanner/report/triage). **pass**.
- [runs/2026-12-09_015704Z_gateway_730613a](../../HistoryTest/runs/2026-12-09_015704Z_gateway_730613a) — gateway
  unit tests `internal/gateway` (labs.go intake + attestation verify + settings, config-schema match). **pass**.

Runs for the tool catalogue and toolbox (B1, 2026-12-12, commit `25eb672`):

- [runs/2026-12-12_134812Z_lab-catalog_25eb672](../../HistoryTest/runs/2026-12-12_134812Z_lab-catalog_25eb672) —
  `go test ./internal/lab/` with the toolbox tools on PATH: catalogue validation and hostile entries, explained
  selector, minimal tool environment, output health checks, scratch dir, report redaction, real semgrep, bandit,
  gosec, gitleaks, flawfinder and shellcheck runs. **pass** (21/21).
- [runs/2026-12-12_134830Z_offline-lab_25eb672](../../HistoryTest/runs/2026-12-12_134830Z_offline-lab_25eb672) —
  e2e under `unshare -rn` (only `lo`) with all six tools required: 0 tool errors, no secret or target path in any
  report file, tool plan explained. **pass**.
- [runs/2026-12-12_134233Z_offline-lab-main_b74b3d0](../../HistoryTest/runs/2026-12-12_134233Z_offline-lab-main_b74b3d0)
  — the same e2e on main before this change: **fail**, as expected (findings.json leaked the planted secret).
- [runs/2026-12-12_134850Z_lab-toolbox-scan_25eb672](../../HistoryTest/runs/2026-12-12_134850Z_lab-toolbox-scan_25eb672)
  — pip-audit on the Python lock and govulncheck on gosec and gitleaks: Go tools clean; 6 Python advisories that
  are accepted risk (docs/SECURITY-LOG.md). Recorded verdict **fail** by exit code; read as partial (see its note).
  The earlier scan [runs/2026-12-12_134251Z_lab-toolbox-scan_ca484ba](../../HistoryTest/runs/2026-12-12_134251Z_lab-toolbox-scan_ca484ba)
  found GO-2025-4020 in gitleaks, fixed by the rardecode bump.

Runs for per-run approvals, HAR recordings, WhatWeb, REA and Hadolint (B5 part 2, 2026-12-12):

- [runs/2026-12-12_192358Z_lab-b5_4dcc5c6](../../HistoryTest/runs/2026-12-12_192358Z_lab-b5_4dcc5c6) and, after a REA
  reader fix, [runs/2026-12-12_192734Z_lab-b5_b0ab465](../../HistoryTest/runs/2026-12-12_192734Z_lab-b5_b0ab465) —
  `go test` for `internal/lab`, `internal/labreplica`, `internal/sandbox`, `labattest` with the real WhatWeb 0.5.5,
  Hadolint v2.16.1 and REA 7.1.0 on PATH: passive checks with no recorded value in any finding, approval gates, an
  end-to-end `p2plab scan` of a HAR target with an approved tool fetching the replica, runner approval parsing and
  signing. **pass** (92 passed, 5 platform skips).
- [runs/2026-12-12_192420Z_gateway_4dcc5c6](../../HistoryTest/runs/2026-12-12_192420Z_gateway_4dcc5c6) — the gateway
  package: `approve_tools` intake, `GATEWAY_OFFLINE_LAB_APPROVABLE`, attested-approval check. **pass** (1600).
- [runs/2026-12-12_192807Z_lab-toolbox-scan_b0ab465](../../HistoryTest/runs/2026-12-12_192807Z_lab-toolbox-scan_b0ab465)
  — Dockerfile pins, the REA lock installed as the image does it with `npm audit` (0), the npm licence review, and
  builds for linux, windows and darwin. **pass**.
- Operator-required approvals (`GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL`, 2026-12-12):
  [runs/2026-12-12_195103Z_lab-require-approval_881746c](../../HistoryTest/runs/2026-12-12_195103Z_lab-require-approval_881746c)
  — `internal/lab`, `internal/sandbox`, `labattest`, `internal/labreplica`: rea runs unapproved by default, is skipped
  with the reason when required, runs once approved, and a catalogue per-run gate is never lifted; the runner's
  `require_approval` validation, env override and signed attestation. **pass** (96 passed, 5 skipped: the real-tool
  checks, as WhatWeb, Hadolint and REA were not on PATH for this run).
  [runs/2026-12-12_195116Z_gateway_881746c](../../HistoryTest/runs/2026-12-12_195116Z_gateway_881746c) — the gateway
  package: setting read and start-up validation, signed spec, attestation mismatch refused (422). **pass** (1642).
- [runs/2026-12-12_193339Z_merge-check_90f7683](../../HistoryTest/runs/2026-12-12_193339Z_merge-check_90f7683) —
  after merging main: the gateway package and the nodes lab packages. **pass** (1731).
- [runs/2026-12-12_193753Z_trial-merge-720_90f7683](../../HistoryTest/runs/2026-12-12_193753Z_trial-merge-720_90f7683)
  — a local trial merge with the ARTEX engine PR 720 (both edit `runLab` and `report.go`; both sides kept): lab,
  sandbox, labartex, labreplica and labattest. **pass** (125).

The toolbox image itself (`deploy/Dockerfile.sandbox.lab-toolbox-debian13`) has not been built yet: Docker Hub
rate-limited the cloud container, so the image build and an in-image e2e are PC steps.

The full gateway→node→lab-runner container path (with a real no-network container and live egress canaries) is a
PC/cloud container run, tracked as a follow-up.

gosec v2.31.0 (2026-12-26, commit `6f8a97863`):

- [runs/2026-12-26_125016Z_ci-replay_6f8a978](../../HistoryTest/runs/2026-12-26_125016Z_ci-replay_6f8a978/RUN.md) — among the
  steps of the CI workflow: the lab's 38 tests and the offline end-to-end script with the six real tools in the versions of
  the lab images, `govulncheck` on the two Go tools. **pass**.

ARTEX engine increment 1 (2026-12-12, commit `51d839f`):

- [runs/2026-12-12_122111Z_labartex_51d839f](../../HistoryTest/runs/2026-12-12_122111Z_labartex_51d839f) — unit
  tests `internal/labartex` (broker→OpenAI bridge: translation, token/content clamps, role coercion, streaming
  rejected, auth gate, loopback-only bind) + `internal/sandbox` (artex-mode advert and job-env injection). **pass**.
- [runs/2026-12-12_122133Z_node-go_51d839f](../../HistoryTest/runs/2026-12-12_122133Z_node-go_51d839f) — nodes
  `go build ./...` for GOOS linux/windows/darwin. **pass**.

ARTEX engine increment 2 (2026-12-12, commit `0b0d196`):

- [runs/2026-12-12_124859Z_labartex_0b0d196](../../HistoryTest/runs/2026-12-12_124859Z_labartex_0b0d196) — unit
  tests `internal/labartex` (ARTEX API client, finding converter, orchestration driver, env hardening, setup-token
  parser) + `internal/lab` + `internal/sandbox`, with `go vet`, cross-OS `go build` (linux/windows/darwin) and
  `check-dockerfile-pins.py` (clean) logs attached. **pass**.

The full gateway→node→lab-runner container path (with a real no-network container and live egress canaries), and the
ARTEX image build and bring-up smoke on the PC (2026-12-12, commits `c69b129` and `1bd8883`):

- [runs/2026-12-12_181317Z_labartex_c69b129](../../HistoryTest/runs/2026-12-12_181317Z_labartex_c69b129) and
  [runs/2026-12-12_182522Z_labartex_1bd8883](../../HistoryTest/runs/2026-12-12_182522Z_labartex_1bd8883) — image
  builds before and after the fixes. **pass**.
- [runs/2026-12-12_182326Z_labartex_c69b129](../../HistoryTest/runs/2026-12-12_182326Z_labartex_c69b129) — smoke
  before the fixes: `initdb` not found. **fail**.
- [runs/2026-12-12_182637Z_labartex_1bd8883](../../HistoryTest/runs/2026-12-12_182637Z_labartex_1bd8883) — smoke
  after the fixes: PostgreSQL and the bridge start; ARTEX's isolation self-test stops it. **fail**, no report.
- [runs/2026-12-12_182515Z_labartex_1bd8883](../../HistoryTest/runs/2026-12-12_182515Z_labartex_1bd8883) — unit
  tests on Windows: `internal/labartex` passes; `internal/lab` `TestRunWritesReport` fails in temp-folder cleanup
  (package not changed here). **fail**.

ARTEX **server orchestration + live end-to-end** (ARTEX coming up in degraded mode, answering the
driver, a real target app under `dynamic`, findings exporting), are PC / heavy-image-build runs tracked as
follow-ups. ARTEX end-to-end is **not** verified yet and ARTEX is not claimed runnable.
