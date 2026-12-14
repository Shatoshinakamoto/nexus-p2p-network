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
    P[p2plab driver] --> S[native scanner + gosec]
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
4. **Scan (driver, `cmd/p2plab`, `internal/lab`).** `p2plab` copies the target into `/work`, runs the built-in
   native scanner (always) and any external scanner on `PATH` (`gosec`; optionally `semgrep`, `bandit`, `trivy`),
   writes `findings.json`, `findings.sarif` (SARIF 2.1.0) and `report.md`, and — if a model broker socket is
   present — asks a local model to triage the findings (rule ids and counts only, never your source).
5. **Attest and return.** The runner signs an attestation (job id, input digests, isolation profile, canary
   results) and returns it with the report. The gateway verifies the attestation against the lab public key it
   pinned from the node's capability record and rejects the result if egress was possible
   (`lab_egress_detected`, no evidence returned).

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
| Secrets / source leaked in the report or to the model | Report redacts secret-like strings (CWE-532) and escapes markup (CWE-79); model triage sends rule ids and counts only, never source | CWE-532, CWE-200, CWE-79 |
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
| gosec | v2.30.0 | Go source security scanner in the lab image (built from source, GOSUMDB-verified) | OSV.dev live check 2026-12-09: no advisories for v2.30.0 |
| semgrep / bandit / trivy | optional, not baked in | extra scanners the engine uses if present on `PATH` | user-supplied; engine degrades gracefully when absent |

No new third-party Go modules are added to the gateway or node; the gateway/runner share the small public
`labattest` package (in the nodes repo) so ARTEX code is never imported.

## 7. Limitations and known risks

- **Experimental**, off by default. Labs run only on Linux container runners (the native/Windows backends block
  loopback, so a target server and its tester cannot meet there).
- The lab model broker needs the lab node to reach Ollama; with `--node-role tools` (no Ollama) there is no model
  triage step. Labs still run and report.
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
| `lab_field_not_allowed` | the request body has a field outside the allow-list (e.g. a URL) | send only `engine`, `inputs`, `wall_s`, `authorization`, `max_findings`; targets are `file_id` or `project_id`+`path` |
| run fails `lab_egress_detected` | an egress canary found possible connectivity | the runner is not actually offline — confirm `network_mode: none`, `cap_drop: ALL`; do not add networks to `lab-sandbox` |
| runner refuses to start | not a no-network container, not PID 1, running as root, or Landlock off | run it exactly as `compose.lab.yml` does (see [configuration/volunteer-compose.md](../configuration/volunteer-compose.md)) |
| no model-triage section in the report | no broker socket, or the lab node has no Ollama | set `P2P_LAB_INFER_MODEL` and give the lab node a reachable Ollama, or ignore (triage is optional) |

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
