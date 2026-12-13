# Offline security lab: sandbox-only pentests of your own code (design)

Status: **accepted 2026-12-08, ADR-063; built (EXPERIMENTAL) 2026-12-09**. Decisions L1-L7 answered 2026-12-08
21:08Z: "all three capabilities while retaining safety guards" = every option is a supported setting, the
recommended one is the default, and no option can lift the lab envelope (section 10.1). The implemented feature
(gateway `POST /v1/labs`, the lab runner, the native `p2plab` engine, the chat-only model broker, the lab image
and `compose.lab.yml`, `setup.sh --offline-lab`) is documented in
[offline-security-lab.md](offline-security-lab.md); ARTEX as an arm's-length engine is a follow-up.
Thread: "Plan sandbox-only local pentest runs". Owner ask (2026-12-08): use ARTEX (or a pentest agent like it) for
security test runs and pentests of a person's **own** source code and applications, as an obvious **addition** to the
network, but only inside sandboxes that have **no network access at all**, so the network can never be turned into a
platform that attacks anyone else.

Builds on: the sandbox runner ([sandbox-runner.md](sandbox-runner.md)), the universal sandbox and flow file
([universal-sandbox-and-flows-design.md](universal-sandbox-and-flows-design.md), ADR-035), the built-in native sandbox
([native-sandbox.md](native-sandbox.md), ADR-057), the Codex Windows sandbox and its WFP block
([codex-windows-sandbox.md](codex-windows-sandbox.md), ADR-036), agent runs and their approvals
([agent-runs.md](agent-runs.md)), MCP exec sessions, the agent guardrail ([agent-guardrail.md](agent-guardrail.md)),
the tool-call score gate ([tool-score-gate.md](tool-score-gate.md)) and project drafts
([project-drafts.md](project-drafts.md)). ARTEX facts come from nexus-engine
`docs/roadmap/ARTEX-INTEGRATION-PLAN.md` (2026-12-08) and, for the public open-source project, from its repositories
(verified 2026-12-09, section 8.3): the original `Autumn-27/ARTEX` (continued by the original developer as
`RuoJi6/ARTEX`) and the community continuation `BaaRai/ARTEX` that Pheonix named. **All of these are licensed
AGPL-3.0, not LGPL** — the compliance plan in section 8.3.1 follows AGPL-3.0.

## Contents

1. [Overview](#1-overview)
2. [What exists today](#2-what-exists-today)
3. [How it works](#3-how-it-works)
4. [Network isolation: how it is enforced](#4-network-isolation-how-it-is-enforced)
5. [Network isolation: how it is verified and attested](#5-network-isolation-how-it-is-verified-and-attested)
6. [How targets get in](#6-how-targets-get-in)
7. [How results and reports get out](#7-how-results-and-reports-get-out)
8. [Pentest engines: native and ARTEX](#8-pentest-engines-native-and-artex)
9. [Threat model, abuse and misuse cases](#9-threat-model-abuse-and-misuse-cases)
10. [Decisions for the maintainer](#10-decisions-for-the-maintainer)
11. [Opt-in in the desktop app and gateway](#11-opt-in-in-the-desktop-app-and-gateway)
12. [Phases](#12-phases)
13. [Dependencies](#13-dependencies)
14. [Limitations and known risks](#14-limitations-and-known-risks)
15. [Troubleshooting (planned errors)](#15-troubleshooting-planned-errors)
16. [Test evidence](#16-test-evidence)

## 1. Overview

An **offline lab** is a sandbox job that holds two things and nothing else: the person's own target (their source
code, a build of it, or their app's container image) and a pentest engine (P2P-AI's own agent tools, or ARTEX). The
engine may attack the target as hard as it likes, because the target is the only thing it can reach. The lab has
**no network interface except loopback inside its own network namespace**: no internet, no LAN, no gateway, no other
nodes, no host services. The only ways in and out are the ones the runner already has (signed job in, archive out),
plus one new, narrow channel for model calls (section 8.3).

The rule that makes this safe to put in a public network is **structural, not a promise**:

- No API field, tool, flow key or setting accepts a URL, host name or IP address as a target. Targets are files the
  person uploads or a snapshot of their own project (section 6).
- The sandbox the engine runs in has no route to anything (section 4), the runner proves that before and after every
  lab (section 5), and the gateway only places labs on runners whose signed proof says so.
- Nothing that could aim the lab elsewhere is configurable, so an operator, a prompt-injected model, or a malicious
  user cannot turn it on. Lab mode only ever makes a sandbox *stricter* than today's.

This is **not** autonomous offensive security against the world. It is local, offline vulnerability testing of
your own software, the same category as running a fuzzer, `semgrep` or a DAST scanner against `localhost` in CI.

## 2. What exists today

| Piece | Where | What the lab reuses |
|---|---|---|
| Sandbox runner `p2psandbox` | [sandbox-runner.md](sandbox-runner.md) | Separate container, `network_mode: none`, checks `/sys/class/net` has only `lo` at start, refuses otherwise; gateway signs every job and the runner re-verifies it; inputs by `file_id`; `collect` archive out; wall time and size caps |
| Gateway placement on `network: "none"` | sandbox-runner.md "How it works" | The gateway already refuses a runner whose record is not `network: "none"` |
| Universal sandbox image (ADR-035) | [universal-sandbox-and-flows-design.md](universal-sandbox-and-flows-design.md) | Pinned Debian 12 lite image; a lab image is a sibling of it |
| Built-in native sandbox (ADR-057) | [native-sandbox.md](native-sandbox.md) | `linux-native`: seccomp bans new sockets, empty netns best effort; `windows-mxc`: egress, ingress and host loopback Deny |
| Codex Windows sandbox (ADR-036) | [codex-windows-sandbox.md](codex-windows-sandbox.md) | P2P-AI's own WFP block of every connect and accept of the sandbox account, loopback included, and a start-up proof that refuses the backend while a loopback connect succeeds |
| Agent runs + per-call approvals | [agent-runs.md](agent-runs.md) | Run loop, tool registry, approval gate, untrusted tool-result framing |
| MCP exec sessions | mcp-exec-sessions (gateway `mcp_exec_approvals.go`) | `approval_pending` with `arguments_sha256`, identical call runs once |
| Agent guardrail (opt-in) | [agent-guardrail.md](agent-guardrail.md) | Turn, token and side-effect budgets, hash-chained `tool.guard` audit trail |
| Tool-call score gate (opt-in) | [tool-score-gate.md](tool-score-gate.md) | Models below a measured minimum get read-only tools |
| NEXUS engagement pattern | nexus-engine `mcp_nx::engagement` | Plan, intents, `Passive`/`Active` classes, human approval for active steps, findings tied to audit sequence numbers |
| ARTEX adapter (NEXUS only) | nexus-engine `crates/nexus-proxy/src/artex.rs` | Arm's-length client, AGPL boundary, pinned + SHA-256-verified installer |

**What is missing:** a job type whose target and attacker share an isolated loopback but nothing else (today
`linux-native` and `codex-elevated` block loopback too, so a target server inside could not even be reached by its
own tester); per-lab egress canaries and a signed attestation; a target intake that is provably local; a report
format; an inference channel that works with no network; and the opt-in surfaces.

**Earlier owner decision this touches:** on 2026-12-08 (nexus-engine ARTEX plan, decision 2) ARTEX was kept **out of
the P2P-AI network**. This plan proposes a narrow exception (ARTEX only as an image inside an offline lab, no ARTEX
code in nodes or gateways). That is decision L1; if the answer is "keep it out", the lab still ships with P2P-AI's own
engine only.

## 3. How it works

```mermaid
sequenceDiagram
  autonumber
  participant U as Person (desktop app / IDE / web)
  participant G as Gateway (GATEWAY_OFFLINE_LAB=on)
  participant N as Node (lab opt-in)
  participant R as p2psandbox (lab mode)
  participant L as Lab job (netns: lo only)
  participant B as Inference broker (Unix socket)
  U->>G: upload target (signed file_id) or draft snapshot + authorization statement
  U->>G: POST /v1/labs {target, engine, budgets}
  G->>G: validate (no URL/IP fields exist), pick runner with fresh lab attestation
  G->>N: signed run_job {kind: lab, target digests, engine image digest}
  N->>R: pass envelope unchanged
  R->>R: verify signature, pre-flight egress canaries
  R->>L: start target + engine in one fresh netns (loopback only)
  L->>B: model calls (chat JSON only) over mounted socket
  B->>G: inference under the run's key (no URLs, no tools)
  L-->>R: findings, evidence, transcript (in /work/out)
  R->>R: post-flight canaries, sign attestation
  R-->>N: archive + signed attestation
  N-->>G: result
  G->>G: verify attestation, store report (owner-only)
  G-->>U: report (SARIF + Markdown + audit chain)
```

Step by step:

1. **Intake.** The person picks a target in the desktop app, IDE or web app. The client packs it locally (source
   folder, build output, or a `docker save`/OCI tarball of their app) and uploads it through the existing file
   upload, which returns a `file_id` owned by their key. Or they pick a project and a draft/version (section 6).
2. **Create the lab.** `POST /v1/labs` names the target by `file_id`/project version, an engine (`native` or
   `artex`), budgets and an authorization statement (section 6.3). The schema has no field that can hold an address.
3. **Placement.** The gateway sends the job only to a runner that is lab-capable, whose last signed lab attestation
   is fresh and passed, and that matches the placement policy (decision L3).
4. **Pre-flight.** The runner re-verifies the gateway's signature, then runs the egress canaries (section 5.2) from
   inside a fresh lab namespace. Any success stops the lab and takes the runner out of lab service.
5. **Run.** Target and engine start in the same network namespace, whose only interface is `lo`. The engine reaches
   the target at `127.0.0.1:<port>` inside the lab. Model calls go through the broker socket.
6. **Post-flight.** Canaries again, then the runner signs an attestation over the job id, input digests, image
   digests, the isolation profile hash and both canary results.
7. **Out.** The archive (findings, evidence, transcript) goes back on the existing result path. The gateway verifies
   the attestation, stores the report readable by the owner only, and throws the lab away.

## 4. Network isolation: how it is enforced

Defence in depth: each layer alone stops a lab from reaching anything outside it.

| Layer | Control | Reference |
|---|---|---|
| API | No URL, host, IP, CIDR or port-of-remote field anywhere in the lab schema; unknown fields are refused (`additionalProperties: false`). | CWE-918, OWASP API7:2023, ASVS V5.1 |
| Tool set | Lab runs get a **fixed** tool set: no `web_fetch`, no connectors, no tool shares, no MCP servers from outside, no `peer_*` tools. The list is compiled in, not a setting; the guardrail host scope is forced empty (IP literals never match anyway). | NIST CM-7, AC-6; OWASP LLM06 |
| Where tools run | Every tool that touches the target (HTTP request to the target, run a command, start the app) executes **inside the lab**. The gateway has no HTTP client for lab tools, so a model cannot make the gateway send a request. | CWE-918, NIST SC-7 |
| Network namespace | **Container backend (default):** `network_mode: none` gives a fresh netns with only `lo`; the lab's `lo` is not the host's loopback. **Multi-container targets** (decision L4): one lab-private network with `internal: true` and no gateway route, or (recommended) everything in one netns. | NIST SC-7(5) deny by default, CIS Docker 5.x |
| Kernel attack surface | `cap_drop: ALL` (no `NET_ADMIN`, `NET_RAW`); seccomp profile that also denies `AF_PACKET`, `AF_VSOCK`, `AF_NETLINK` except route reads, `setns`, `unshare(CLONE_NEWNET)` after start, `mount`, `bpf`, `ptrace` of the runner; `no-new-privileges`; read-only root; pids, memory, CPU and wall caps. | NIST SC-39, AC-6; CWE-250 |
| Host sockets | Nothing from the host is mounted but the job's workspace and the inference broker socket. No Docker/Podman socket, no `/run/user`, no X/Wayland. | CWE-668 |
| Runner | Lab mode refuses to start unless the backend gives a **mandatory** new netns (namespaces are "best effort" in `linux-native` today: a lab requires them, not best effort). | ADR-057 N1, fail closed (NIST SC-24) |
| Windows | Not in the first phases (decision L6). `codex-elevated` and `windows-mxc` block loopback for the whole account, which also blocks target-to-tester traffic; a Windows lab needs a per-job loopback scope that a PC spike must prove first. Windows users run labs as Linux containers through Docker Desktop or Podman. | ADR-036, ADR-057 |

**Why loopback is allowed at all:** a web app under test has to listen somewhere. Inside its own namespace,
`127.0.0.1` reaches only processes of the same lab, so it gives the tester a target without giving it a network.

## 5. Network isolation: how it is verified and attested

### 5.1 At runner start (existing, extended)

`p2psandbox` already checks it is not root, is PID 1 and that `/sys/class/net` holds only `lo`. In lab mode it also
checks: the seccomp profile hash matches the pinned one; capabilities are empty; no Unix socket other than the broker
is reachable in the job's mount view; and it runs the canary set (5.2) once. Failure = exit 2, no lab service.

### 5.2 Egress canaries (every lab, before and after)

From inside a throw-away process in the lab's namespace, with the lab's profile, the runner tries to:

| Canary | Expected | Catches |
|---|---|---|
| TCP connect to a public address (one fixed RFC 5737 TEST-NET address and one public anycast resolver IP) | `ENETUNREACH` | a default route |
| UDP DNS query to the host's configured resolver | fail | DNS tunnel out |
| TCP connect to the host's default gateway and RFC 1918 neighbours seen by the runner | fail | LAN reach |
| TCP connect to the node, gateway and Ollama ports on the **host's** loopback | fail | host-loopback leak (the ADR-036 lesson) |
| `socket(AF_PACKET)`, `socket(AF_VSOCK)`, `unshare(CLONE_NEWNET)` | `EPERM` | raw or VM-socket escape |
| Interface list | only `lo` | a stray interface |
| Listen + connect on lab `127.0.0.1` | **succeeds** | proves the canary is really running inside the lab (a canary that cannot even reach its own loopback is a broken probe, not a pass; lesson from the invalid Codex run of 2026-11-30) |

No canary sends data; a connect that does not fail is itself the alarm. Any unexpected success: the lab is killed,
its archive is withheld, the runner marks itself `lab: refused` until an operator re-runs the start check, and the
gateway gets a `lab.egress_detected` event (NIST IR-4, SI-4).

### 5.3 Signed lab attestation

The runner signs (with the node's Ed25519 key that already signs its adverts) a record:

```json
{"v":1,"job_id":"…","runner":"<peer id>","backend":"container","image":"sha256:…",
 "engine_image":"sha256:…","target_inputs":["sha256:…"],"isolation_profile":"sha256:…",
 "preflight":{"ok":true,"canaries":"sha256:…"},"postflight":{"ok":true,"canaries":"sha256:…"},
 "started":"…","ended":"…"}
```

The gateway verifies the signature against the peer key it already pins, checks the job id, digests and both
`ok` flags, and refuses to publish a report without it. The attestation and a hash of the full canary transcript go
into the report, so the person (and anyone they share the report with) can check it later. Nodes verify the other
direction already: every `run_job` is gateway-signed and replay-checked, and a lab job additionally carries
`kind: "lab"`, which a runner without lab opt-in refuses (NIST SI-7, AU-10, CWE-345).

Honest limit: an attestation proves what an **honest** runner observed. A modified runner on a stranger's machine
could lie; that is why decision L3 keeps labs on the person's own runners by default.

## 6. How targets get in

### 6.1 Allowed target kinds

| Kind | How it arrives | Notes |
|---|---|---|
| `source` | Client packs a folder, uploads a tarball, gets a `file_id` | Built inside the lab with toolchain packs, or arrives pre-built (6.2) |
| `project` | `{project_id, version}` or a draft id: the gateway's own stored copy | No new fetch path; same as ADR-035 copies |
| `artifact` | Build output (binary, wheel, jar, static site) as a `file_id` | Started by the lab with a fixed entry the person names |
| `oci` | `docker save` / OCI layout tarball as a `file_id`, digest-pinned | Run as a second process tree in the lab netns (rootless, no privileged flags accepted) |

Every input is named by its SHA-256 in the signed job; the runner refuses a mismatch (existing behaviour).

**Never accepted:** a URL, git remote, registry reference (`docker.io/...`), host name, IP, or "scan my site". The
gateway never clones, pulls or fetches anything for a lab. A person who wants to test their deployed site builds the
same code into a lab instead.

### 6.2 Dependencies without network

A lab has no package registry. Options are decision L4: (a) the person uploads vendored or pre-built inputs (the
desktop app and IDE can build locally first); (b) a separate **prepare** job, which is an ordinary sandbox job with
the existing opt-in package-cache egress (ADR-035 S6) and **no engine or attack tools**, produces a frozen,
digest-pinned build that then becomes the lab's input. The lab itself never gets a network, whichever is chosen.

### 6.3 Authorization statement

`POST /v1/labs` requires `authorization: {statement: "own_code" | "authorized", note?}` and the person ticks "This is
my code or I am authorized to test it" in the UI. It is recorded in the report and the audit log. It is an
attestation, not proof (same honest limit as NEXUS's `NEXUS_ARTEX_AUTHORIZED`); the real protection is that the lab
cannot reach anything else.

## 7. How results and reports get out

- **Only path out:** the runner's existing `collect` archive (size-capped, clean relative paths) plus the signed
  attestation. Inside the lab the engine writes to `/work/out/`; nothing else is collected.
- **Report bundle** stored by the gateway, readable by the lab owner's key only (deny by default, NIST AC-3):
  - `findings.sarif` (SARIF 2.1.0) so IDEs and code-scanning tools can show it,
  - `report.md`: each finding with severity (CVSS v4.0 base vector), CWE id, affected file/route, evidence (the
    request/response or command output inside the lab), reproduction steps **against the lab**, and a fix hint,
  - `transcript.jsonl` with the guardrail's hash chain, so edits are detectable (NIST AU-9, AU-10),
  - `attestation.json` (5.3).
- **Rendering:** reports are data. The web and desktop views render them as text with output encoding and a strict
  CSP; target-controlled strings (headers, HTML from the app under test) are never rendered as HTML (CWE-79).
- **Payload detail** (decision L7): whether proof-of-concept inputs are kept in the report verbatim.
- **Export:** download, or "open in IDE". The gateway never sends a report anywhere on its own. Reports expire with
  the run's retention setting.

## 8. Pentest engines: native and ARTEX

### 8.1 Engine interface

A lab names one engine. Each engine is a digest-pinned image plus a manifest: `entry` argv, the in-lab tool list it
may use, its budget defaults, and whether it needs the inference broker. Engines are pluggable, but the **lab
envelope (sections 4-7) is not**: an engine can only make things stricter.

### 8.2 Native engine (P2P-AI's own)

An agent run with a fixed lab profile, reusing the existing run loop: the model plans, the tools execute in the lab:
`lab.start_target`, `lab.http` (HTTP to `127.0.0.1` in the lab only; the tool refuses any other host before it
opens a socket, and the netns would refuse it anyway), `lab.run` (approved commands from the lab image: e.g.
`semgrep`, `bandit`, `gosec`, `trivy fs`, `nuclei -target 127.0.0.1` style local scanners, fuzzers), `lab.read`,
`lab.finding` (record a finding with evidence). The model stays where agent-run models already are (any eligible
node); only text crosses. The NEXUS engagement pattern supplies `Passive`/`Active` classes and the guardrail supplies
budgets and the audit chain.

### 8.3 ARTEX engine (L1 allowed; build in progress)

**Which ARTEX (verified 2026-12-09).** "ARTEX" is both the nexus-engine console and a public open-source project.
The public project is the one Pheonix pointed at: `BaaRai/ARTEX` (`https://github.com/BaaRai/ARTEX`), a community
continuation of `Autumn-27/ARTEX` (the original, now continued by its developer as `RuoJi6/ARTEX`). Checked directly:
`BaaRai/ARTEX` and the upstream are **AGPL-3.0** (GitHub "About"/sidebar and LICENSE file), **not LGPL**. It is an AI
autonomous pentester — a Go backend with a Next.js frontend compiled into one binary; prebuilt images at
`ghcr.io/baarai/artex`. It reads its model endpoint from `ARTEX_LLM_BASE_URL` and supports OpenAI-compatible
endpoints, and `ARTEX_LLM_PRIVATE_ENDPOINTS` lets it use a private `host:port` — which is how it would reach our
loopback broker.

**What does not fit the lab envelope, and must be off.** Out of the box ARTEX does things the lab forbids and that
the lab's own isolation already blocks: it starts `artex-worker` / `artex-egress-proxy` containers per task **through
the Docker socket**; it runs a recording MITM proxy (:8788) and does DNS enrichment straight to resolvers; it has an
optional update check (`ARTEX_UPDATE_CHECK=1`) to the public GitHub API. In a lab there is **no network, no Docker
socket, and no second container**: so ARTEX runs as the single engine process in the lab netns, targeting only
`127.0.0.1`, with the Docker-socket runner path, the egress proxy, DNS enrichment and the update check all disabled.
The L0 spike (section 12) must prove ARTEX runs in exactly that stripped mode — and if it cannot run without the
Docker socket or without egress, it does **not** go in a lab; the native engine (8.2) stands.

It stays **arm's-length**: a separate, digest-pinned image, run as its own program in the lab; **no ARTEX code is
linked, vendored or copied into** P2P-AI nodes, gateways, the desktop app or any of our modules. Its scope is
`127.0.0.1` only.

ARTEX needs an LLM. With no network, it gets one through the **inference broker** (the chat-only Unix-socket broker
already built, section 7): a loopback shim ARTEX uses as its OpenAI-compatible `ARTEX_LLM_BASE_URL` (added to
`ARTEX_LLM_PRIVATE_ENDPOINTS`), which forwards **only** chat text to the node's local model and nothing else, so it
cannot be turned into a way out.

**Feasibility, assessed against the fork (2026-12-12).** The fork now exists (`Shatoshinakamoto/ARTEX`, AGPL-3.0
intact — section 8.3.1 point 5). Reading its source settled the open questions and reshaped the engine:

- ARTEX is **server-only**: `cmd/artex` runs an HTTP backend with dual PostgreSQL graph stores, a traffic-recording
  proxy and a per-run headless browser, driven through its JSON API. There is **no headless "run one task and export"
  CLI**. So the lab engine is not "exec a binary"; it must bring ARTEX up on loopback and drive its API.
- It defaults to `ARTEX_SANDBOX=required`: with no `artex-runner` (which needs the Docker socket to make worker
  containers), it **refuses to start tasks** — no fallback. Its only no-Docker path is `ARTEX_SANDBOX=off`, which it
  itself labels a "loud degraded mode" that runs agent tools in the main process instead of a per-task worker.
- It needs an LLM endpoint (the broker, via the bridge, section 8.3.3) and a datastore (PostgreSQL).

So ARTEX **can** run with no network and no Docker socket, but only in its degraded single-process mode, with a
datastore bundled into the lab image and a loopback model endpoint. That degraded mode is normally the insecure
option; here it is safe **because the whole lab container has no egress and the pre/post canaries fail the job if
anything tries to leave** — the lab envelope replaces ARTEX's own worker/egress-proxy isolation. This is an accepted,
documented trade (SECURITY-LOG), not a lifting of any guard.

Two honest limits carried into the build: the broker is **chat-only** (no server-side tool/function calling), so an
agent that leans on native tool-calls may degrade over it; and ARTEX is a **dynamic** tester, so its full value needs
the person's own app running on loopback in the same sealed container (section 8.3.2, mode `dynamic`), which means
**executing the person's code** — contained by the no-egress seal, unlike the native engine which only ever reads.

### 8.3.1 ARTEX license compliance (AGPL-3.0)

Not legal advice; this is the engineering plan, to be confirmed with whoever signs off licensing. The goal is to get
ARTEX's value **without** putting our own code under AGPL-3.0 and while meeting AGPL-3.0's obligations, including its
section 13 network clause.

1. **Separate program, never linked.** ARTEX runs only as its own process in its own image, invoked across a
   process/container boundary. We do not import, statically or dynamically link, vendor or copy ARTEX source into any
   P2P-AI binary (Go, TypeScript or Rust). This keeps our code a separate work, not a derivative, so our code keeps
   its own licence; only the ARTEX image carries AGPL-3.0. The `labattest` boundary and the engine-image model
   (section 8.1) already enforce this — no gateway/node/desktop code calls ARTEX as a library.
2. **Ship the source, licence and notices.** Wherever we distribute or run the ARTEX image, we make the exact
   corresponding source available under AGPL-3.0 (a public repo at the pinned commit, or a written offer), keep its
   `LICENSE` and all copyright/attribution notices intact, and record the pinned commit + image digest. The lab
   report and the image's SBOM link that source and digest.
3. **AGPL section 13 (network use).** AGPL requires that users who interact with the program **remotely over a
   network** can get its (possibly modified) source. A lab runner has **no network**, and the only party interacting
   with ARTEX is the lab operator on the same machine, so there is no remote network interaction to trigger §13 in the
   lab itself. We still publish the source as in (2) so the obligation is met regardless, and we never expose an ARTEX
   instance over a network from our product.
4. **Modifications are published.** If we change ARTEX (e.g. to run without the Docker socket or egress), those
   changes are published under AGPL-3.0 in our fork with the original history and notices kept, and the changes are
   documented (what/why/commit). We do not relicense.
5. **Our own fork, for control (Pheonix's idea).** Done 2026-12-12: Pheonix forked `BaaRai/ARTEX` to
   **`Shatoshinakamoto/ARTEX`** (public, AGPL-3.0 `LICENSE`, history and notices intact — verified) and added it to
   this project's repositories. We pin, review and apply the "no network / no Docker socket / loopback only / degraded
   single-process" hardening there and track our modifications cleanly. The fork being public AGPL-3.0 source also
   satisfies (2) and (4).
6. **No trademark/impersonation and authorized-use only.** We keep ARTEX's name/attribution as the upstream requires,
   do not imply endorsement, and keep the upstream's "authorized, defensive use only" notice — which matches the
   lab's own own-code-only, no-egress guard.

None of this weakens the lab envelope: the AGPL image is still a digest-pinned, no-network, loopback-only engine under
every control in sections 4–7.

### 8.3.2 ARTEX run modes (all three as settings; dynamic is the default)

Pheonix chose (2026-12-12): support all three capabilities as a setting, with the dynamic mode the recommended
default — the same "every option is a setting, the recommended one is the default" shape as the L-decisions. The mode
is a property of **how the operator built/configured the lab runner**, not a per-job field (the strict intake, section
5, still only names the engine), so it is reported in the runner's lab capability record and attested, never chosen by
a caller.

| Mode | What runs | Use |
|---|---|---|
| **`dynamic`** (default) | ARTEX **and the person's own app** run together in the one sealed, no-egress container; ARTEX drives HTTP at the app on `127.0.0.1`. | ARTEX's real value: dynamic testing of a running app. Executes the person's code (contained by the seal). |
| **`static`** | ARTEX reviews the target **source only**; it starts no app and its network tooling stays off. | Lighter; does not run the code. Narrower than ARTEX's purpose. |
| **native-only** | The artex engine is simply not built into the runner image; the native engine (8.2) is the only one. | The third capability — no ARTEX at all. |

Settings (ADR-063 numbering, all default to the safe/recommended value):

- Runner (p2psandbox): `P2P_SANDBOX_LAB_ENGINES` lists the engines the image carries (`native`, `artex`);
  `P2P_SANDBOX_LAB_ARTEX_MODE` is `dynamic` (default) or `static`, and is rejected unless the image carries `artex`.
  The mode is injected into the lab job environment as `P2P_LAB_ARTEX_MODE` by the runner (overwriting anything a job
  set) and is surfaced in the lab `info` advert as `artex_mode`, so the gateway and the signed attestation both record
  which mode produced a report.
- Gateway: the existing `GATEWAY_OFFLINE_LAB_ENGINES` allow-list already gates whether `artex` jobs route at all;
  native-only is "do not list `artex`". No new gateway setting is needed for the mode.

#### Isolation modes A and B (how ARTEX gets past its own isolation check)

The PC image smoke (2026-12-12) found that ARTEX refuses to start unless it can run as root and drop its agents to a
separate unprivileged user (its fail-closed isolation check). Pheonix chose (2026-12-12): **go with A, and also
support B for developer local runs only — not as a public-network feature.**

- **A — keep the guards (default).** The `artex` lab container runs as **container-root under a user namespace**
  (rootless Podman maps container-root to an unprivileged host UID), so ARTEX starts, performs its own setuid-drop of
  its agents, and the driver drops PostgreSQL to the unprivileged `postgres` user (Postgres refuses to run as root).
  The relaxations are tightly bounded and defensible: only `CAP_SETUID/SETGID/CHOWN/DAC_OVERRIDE/FOWNER/SETPCAP/KILL`
  are added back (no `NET_*`/`SYS_*`); `no-new-privileges` stays **on** (it blocks privilege *gain* via `execve`, not
  the setuid *drop* these do); the container still has **no network at all** (`network_mode: none` + pre/post egress
  canaries); and this container holds **no node identity key** (the node/broker is a separate container), so running
  as root here exposes none. Compose profile `offline-lab-artex` (`deploy/volunteer/compose.lab.yml`); the one added
  capability set is an accepted risk recorded in `compose-hardening-check.py`, the SECURITY-LOG and
  [commands/compose-hardening-check.md](../commands/compose-hardening-check.md).
- **B — unisolated, developer local test only (NOT a public feature).** `P2P_LAB_ARTEX_ALLOW_UNISOLATED=1` on the
  runner sets ARTEX's own `ARTEX_ALLOW_UNISOLATED=1`, so ARTEX skips its root-based agent isolation and the lab's
  sealed no-network container is the sole backstop. ARTEX labels this development-only; its in-process agents can then
  read ARTEX's own keys/DB inside the container. Per Pheonix's instruction this is **strictly a developer local-test
  capability**: it is honored only as a direct runner env var a developer sets on their own machine, it is **never a
  lab job field**, and the shipped public-network build (`deploy/volunteer/*`, the `offline-lab-artex` profile) never
  sets it. The core no-network seal + canaries still apply, so nothing can leave the container even in B.

### 8.3.3 ARTEX in the sealed lab: orchestration and build status

Because ARTEX is server-only (section 8.3), the `artex` engine image ships its **own** lab driver (the `p2plab`
entry the lab job runs — the native Go `p2plab` stays native-only) that, inside the one no-network container:

1. starts a **local PostgreSQL** on a Unix socket (no TCP), for ARTEX's graph stores;
2. starts the **broker→OpenAI bridge** (`internal/labartex`): a loopback-only `127.0.0.1:<port>` server exposing
   `POST /v1/chat/completions`, translating each call to the chat-only Unix-socket broker and back. ARTEX is pointed
   at it with `ARTEX_LLM_BASE_URL` + `ARTEX_LLM_PRIVATE_ENDPOINTS`, and an optional minted bearer token. The bridge
   opens **no network socket** (it only dials the broker socket), binds loopback only, clamps to the broker's limits,
   and coerces roles to the broker's allow-list. It also carries **tool calls** for ARTEX's agents by *prompted*
   tool-calling done entirely in the bridge (increment 3): when the request offers `tools` it injects a text
   instruction, forwards plain chat to the broker, and parses any tool call back into a real `tool_calls` response —
   so the broker stays chat-only (its allow-list is **not** widened) and all tool translation lives in the sealed
   container. It is best-effort and model-dependent, not native function-calling;
3. starts `./artex` with `ARTEX_SANDBOX=off`, the Docker-socket runner / egress proxy / MITM proxy / DNS enrichment /
   update check all off, scope pinned to `127.0.0.1`. In mode A the driver runs as container-root (userns) so ARTEX
   can perform its own setuid-drop of its agents, and PostgreSQL (step 1) is dropped to the unprivileged `postgres`
   user with `runuser` (Postgres refuses to run as root);
4. in `dynamic` mode, starts the person's own app on loopback and creates an ARTEX task whose goal/scope is that
   loopback target; in `static` mode, creates a source-review task over the target with no running app. Either way the
   task goal names the **absolute path of the target source** inside the container (`P2P_LAB_TARGET_PATH`, increment
   3) so ARTEX can read it, not just a label;
5. drives ARTEX's API under the guardrail budgets to completion, then exports findings into the lab's standard
   `findings.json` + SARIF 2.1.0 + redacted `report.md` (reusing `internal/lab/report.go`'s shape), and stops.

**Build status (be precise).** This PR covers increments 1–5. A PC run of increment 4 reached the milestone: in
**mode A** ARTEX now passes its own isolation self-test on the password-auth database, starts, and its agents drive
through the JSON tool-calling bridge — a real model (`qwen2.5-coder:7b`) read the sample app via the shell tool and
recorded a genuine high-severity SQL-injection finding, all inside the sealed no-network container. Increment 5 fixes
the three faults that run surfaced (see below); a confirming PC run of those fixes is the remaining step.

*Increment 1* builds and tests the parts that do not need the heavy image: the run-mode settings and
capability/attestation plumbing (runner + `info`), and the `internal/labartex` broker→OpenAI bridge (unit-tested
with a fake broker — loopback bind, clamps, role coercion, auth gate).

*Increment 2* adds the rest of the `artex` lab driver as code, unit-tested against fakes but **not yet verified end
to end**:

- `internal/labartex/artexclient.go` — a bounded ARTEX HTTP API client (auth init/login, create task, set scope,
  poll, list findings) with a response size cap and a budget-aware wait that returns the last good status at the
  deadline;
- `internal/labartex/convert.go` — translates ARTEX findings into the lab's standard finding shape (severity→SARIF
  level, CWE extraction), capped at `max_findings`;
- `internal/labartex/driver.go` — the fixed Init→Login→CreateTask→SetScope→Wait→ListFindings→BuildReport sequence,
  with a goal/scope the caller cannot influence (scope pinned to `127.0.0.1`/`localhost`);
- `internal/labartex/supervise.go` — hardened ARTEX environment (`ARTEX_SANDBOX=off`, LLM pointed at the bridge,
  update check off, streaming off, PostgreSQL over a Unix socket) and the stderr setup-token parser;
- `cmd/p2plab-artex/main.go` — the `p2plab` entry baked into the ARTEX image: starts PostgreSQL (Unix socket, no
  TCP), the bridge, the optional target app (dynamic), and `./artex`, then runs the driver and writes the report via
  the exported `lab.WriteReport`;
- `deploy/Dockerfile.sandbox.lab-artex-debian12` — the multi-stage image (fork source pinned by commit + PostgreSQL +
  the driver as `p2plab`), shipping the ARTEX `LICENSE` and a source pointer under `/usr/share/doc/artex/`.

**PC verification (2026-12-12, increment 2).** The image builds; in a smoke with the real seal PostgreSQL (Unix
socket only) and the bridge start, but ARTEX exits at its fail-closed isolation self-test (it needs to be root and
drop its agents to another user; the lab ran as UID 10002). Reading ARTEX's source also showed two gaps: its agents
act through native tool calls the bridge then dropped, and `static` mode passed ARTEX only a label, not the source
path. Pheonix decided these (2026-12-12): **mode A** (give ARTEX what it needs inside the seal) as the default, with
**mode B** available for developer local runs only (section 8.3.2, "Isolation modes A and B").

*Increment 3* resolves all three in code (cloud-unit-tested; the live run is PC-verified separately):

- **Isolation mode A (default):** `deploy/Dockerfile.sandbox.lab-artex-debian12` runs as container-root and the
  `offline-lab-artex` compose profile runs it under a user namespace with only the setuid-drop capabilities added,
  `network_mode: none` and `no-new-privileges` kept on; `cmd/p2plab-artex` runs PostgreSQL dropped to `postgres`
  (`runuser`) and lets ARTEX isolate its own agents.
- **Isolation mode B (developer local only):** `P2P_LAB_ARTEX_ALLOW_UNISOLATED=1` on the runner → ARTEX's
  `ARTEX_ALLOW_UNISOLATED=1`; off by default, never a job field, never set by the shipped public build.
- **Tool calls:** prompted tool-calling in `internal/labartex/bridge.go` (broker unchanged).
- **Source path:** `P2P_LAB_TARGET_PATH` threaded into the task goal (`driver.go`, `cmd/p2plab-artex`).

**PC verification (2026-12-12, increment 3 → faults for increment 4).** A first PC run of mode A got further: the
image builds, and with the socket directory tightened ARTEX's self-test passed, it started, and the driver logged in,
created a task and set scope; with scripted answers the tool loop ran (goal/intent/worker/Bash, Bash as an
unprivileged user). It surfaced the remaining faults: ARTEX's self-test needs the DB unreachable by an unprivileged
agent (the image shipped the socket dir group-writable and used trust auth); `initdb`'s SQL_ASCII default broke
ARTEX's `record_fact`; the bridge's prose tool-call history was copied by models instead of the JSON protocol; a
failed task still exited 0 with an empty report that could read as clean; a budget hit wrote no report; and ARTEX's
file-read tool refuses `/work/target` (the shell can read it).

*Increment 4* fixes those (cloud-unit-tested; the live mode-A run is PC-verified separately):

- **DB hardening (the mode-A blocker):** `cmd/p2plab-artex` forces the PostgreSQL socket/data dirs to `0700` at
  runtime and initialises the DB with scram-sha-256 password auth (per-run CSPRNG password via a `0600` pwfile,
  removed after `initdb`, never on the argv) and a UTF-8 encoding/locale; the image ships the two DB dirs `0700`.
  Together these let ARTEX's isolation self-test pass in mode A without the dev-only opt-out.
- **Fail-closed reports (CWE-754):** `internal/lab` reports carry an `incomplete` flag; an errored, failed or
  timed-out run is written but marked incomplete (`report.md` banner, SARIF `executionSuccessful=false`), and
  `cmd/p2plab-artex` always writes a report then exits non-zero. A failed scan can no longer read as clean.
- **Tool-call history** is re-rendered in the JSON protocol in `bridge.go`; the **source goal** points agents at the
  shell for `/work/target`.

*Increment 5* fixes the three faults the increment-4 PC run surfaced (cloud-unit-tested; a confirming PC run is the
remaining step):

- **`initdb` pwfile:** the per-run password file is written outside the data dir (`os.CreateTemp` under `/work`,
  O_EXCL) — `initdb` refuses a non-empty data dir, which had stopped PostgreSQL.
- **Findings kept at the budget (CWE-754):** ARTEX/PostgreSQL/bridge run under a process context that outlives the
  task budget by a fixed 30 s grace, so a finding recorded right at the deadline is still exported (it was being lost
  when ARTEX was killed on the same timer).
- **Broker concurrency (CWE-400):** the bridge serializes calls onto one in-flight slot with a small bounded queue
  (ARTEX's planner + workers call concurrently; the broker answers one at a time), sheds load with 429 past the cap,
  and leaves the broker's 30/min rate limit untouched.
- **Startup failure** now writes an `incomplete` report before exiting non-zero.

What is **still unverified and needs a confirming PC run of increment 5**: the SQL-injection finding actually landing
in `report.md`/SARIF under the time limit with the grace window, a real target app under `dynamic`, and the full
gateway→node→lab e2e with its canaries. Nothing in that list is claimed working until its HistoryTest evidence exists.
Until then the `artex` engine is **not claimed fully verified** and stays off by default
(`GATEWAY_OFFLINE_LAB_ENGINES` / the runner image must opt it in).

### 8.3.4 Native tool-calling for agent engines (opt-in, off by default)

The lab inference broker (`internal/node/lab_broker*.go`) was built deliberately **chat-only**: it read
`message.content` from the model and dropped any `message.tool_calls`. That is the right default for the native
tree-scanner engine, which only needs chat triage. But a tool-calling agent model (e.g. gpt-oss:20b) returns its
plan as `tool_calls` with empty `content`, so ARTEX received empty answers through the bridge — the real cause of
the earlier zero-finding agent runs, a broker limitation rather than a hard model limit.

*Native tool-calling* carries model tool declarations and tool calls through the broker and the in-container
`labartex` OpenAI bridge, so an agent engine gets the function-call channel it drives through. The widening is
narrow and gated:

- **Off by default, enabled in two places.** The node/broker reads `lab_infer_tools` (from
  `P2P_NODE_LAB_INFER_TOOLS`, which the entrypoint rejects without a lab inference socket); the runner reads
  `P2P_SANDBOX_LAB_ARTEX_NATIVE_TOOLS` (rejected on an image that does not carry the `artex` engine). Both come
  from the single compose var `P2P_LAB_ARTEX_NATIVE_TOOLS` (default `0`). The flag is a runner/node capability,
  **never a lab job field**, so a caller cannot request it; it is surfaced in the lab `info` advert as
  `artex_native_tools` and carried in the runner-signed attestation, so the gateway records whether a given lab
  ran with native tools on.
- **The broker never executes a tool.** It relays the model's structured tool-call output between ARTEX and
  Ollama as opaque JSON; no tool is parsed, dispatched or run by the broker or the bridge. ARTEX itself runs its
  agent tools inside the sealed, no-network container exactly as before.
- **Bounded (CWE-400/CWE-20).** ≤64 tool declarations, ≤128 KiB of tool JSON, ≤32 tool calls per reply, tool
  names ≤128 bytes; over-long conversations are trimmed (leading system + first task turn kept, recent tail
  kept) rather than rejected, so a long agent run does not stall. When native tools are off, the broker's strict
  two-key message guard is unchanged and a `tools` field is an `unknown_field` error.
- **Graceful fallback.** If native tools are on but the broker refuses the `tools` field (HTTP 400), the bridge
  falls back to the existing prompted tool-call path, so a mismatch degrades rather than fails.

This widens a deliberate safety guard, so it is logged as an accepted, reviewed change (SECURITY-LOG 2026-12-13
"native tool-calling on the chat-only inference broker"; NIST CM-7, CM-3).

**PC run (2026-12-13, gpt-oss:20b).** A fair run on the owner's PC proved the point: with native tool-calling on,
gpt-oss:20b drove ARTEX to all three planted flaws (5 findings, `complete`) in the sealed container, 62 of 85 broker
calls carrying native tool calls. The model was never the limit. The run also surfaced six issues the branch did not
yet fix, all now addressed (SECURITY-LOG 2026-12-13 "ARTEX engine: gate fixes from the gpt-oss:20b PC run"):
group-not-just-other read bits for the dropped agents; a larger model context window for ARTEX's ~48-tool prompt
(`lab_infer_num_ctx`, auto-32768 on this path); a PID-1 process sweep so a worker's background helper cannot hold the
job pipe and skew the exit code; a native tool-name allow-list; disabling `ask_operator` in the unattended lab; and
`file:line` finding locations. The confirming clean run of the **unmodified** branch (gpt-oss:20b, with the e2e's new
`--strip-comments` so the fixture's planted-flaw comments do not give the answer away) is the remaining PC step; until
that HistoryTest evidence exists the engine is not claimed verified and `artex` stays off by default.

**PC run 2 (2026-12-13, unmodified branch).** With the fixture's hint comments stripped and no local patches,
gpt-oss:20b again found all three planted flaws (no false positives), ARTEX passing its isolation self-test with no
manual chmod. The run still ended `partial` with a spurious exit −1, from two issues now fixed: (a) `pg_ctl start`
daemonizes PostgreSQL, which outlived the driver and held the job's output pipe, so the driver now stops PostgreSQL
before exit (the PID-1 reaper does not catch it — PID 1 in the lab is the runner, not the driver); and (b) ARTEX will
not close its goal for a source-only review (its acceptance wants recorded network traffic, which an offline review
has none of), so `WaitForTask` now **settles** when the task stops advancing for an idle grace
(`P2P_LAB_ARTEX_IDLE_GRACE_S`, default 300s) and the driver treats a settle with findings as a complete static review
(with none, incomplete — fail-closed).

**PC run 3 (2026-12-13, idle-settle regression).** The confirming run exposed that the idle-settle just described was
keyed on ARTEX's *status text*, which stays `running` the whole time its agents work — so the 300s grace behaved as a
fixed cut-off: the scan was stopped mid-run with only 1 of 3 flaws recorded and then wrongly reported `complete`. The
fix makes the idle timer measure **real work**: the in-lab bridge exposes a monotonic model-call activity count and a
busy flag (`Bridge.Activity`), and `WaitForTask` resets its grace on any new model-call activity and never settles
while a call is in flight or queued. Idle-settle now runs only when this activity probe is wired; otherwise the driver
runs to the wall budget rather than trusting elapsed time (CWE-754). A settle therefore means no worker is running or
waiting — so a settle with findings is legitimately complete. The idle grace is now configurable end-to-end
(`P2P_SANDBOX_LAB_ARTEX_IDLE_GRACE_S` → compose), a runner-only knob (not attested).

**PC run 4 (2026-12-13, activity-based idle confirmed; grace tuned).** On the unmodified branch the activity-based
idle timer worked as intended: ARTEX was **not** cut off (agents worked ~25 min; the last model call was ~46 s before
the wall budget), and all three planted flaws (command injection, SQL injection, hard-coded key) landed in both
`report.md` and the SARIF file with no false positives, Postgres stopped cleanly, exit 0. The run still ended
`partial` only because the 300 s idle grace would have settled it ~46 s *after* the budget. Two follow-ups: (a) the
default idle grace is now **mode-aware** — 120 s for a static review (its real inter-call gap is ≤~32 s, so 120 s has
ample margin and settles well inside the budget to reach `complete`) and 300 s for dynamic; still overridable by env.
(b) The converter now fills the CWE column from a conservative vulnerability-class **name → id** map when the model
named the class without a `CWE-nnn` id (gpt-oss:20b did this), never guessing an id for an unlisted name. A static
review that stays busy right up to the wall budget still ends `partial` with all findings exported (a correct,
non-failing outcome); reaching `complete` depends on the scan going quiet before the budget, which the 120 s grace
makes reliable for a normal static run. A confirming PC run of the unmodified branch with these two changes is the
last step before PR 720 leaves draft.

### 8.4 Model privacy

The target's code and responses reach the model node through the broker or the agent loop. On a private network that
is the person's own nodes. On the public network it is strangers' nodes, so labs default to the existing
sensitive-prompt rule (private/trusted nodes only) unless the person opts out.

## 9. Threat model, abuse and misuse cases

Assets: third parties' systems (must never be reached), volunteers' machines, the person's code and findings, the
network's reputation. STRIDE summary, then misuse cases.

| # | Misuse / threat | Control | Reference |
|---|---|---|---|
| M1 | Aim the lab at an external site or IP | No field can hold an address; fixed tool set; tools run in the lab; netns has only `lo`; canaries; attestation | CWE-918, NIST SC-7, AC-4 |
| M2 | Prompt injection in the target ("fetch http://…", "run curl") | No network tools exist; any attempt fails in the netns; tool results framed `{"untrusted":true}` | OWASP LLM01, LLM06 |
| M3 | Operator or flow file re-enables network for a lab | Lab envelope is compiled in; flow keys and settings can only narrow; a lab with `network` != none is refused by the gateway and the runner | NIST CM-6, CM-7; ADR-035 narrow-only |
| M4 | Malicious target or engine escapes the sandbox to the volunteer's host | Container + seccomp + no caps + rootless; labs on the person's own runners by default (L3); public lab hosting only with container/VM isolation, never `host-os` | NIST SC-39, AC-6; CWE-250, CWE-693 |
| M5 | Lab data exfiltration via the result path | Only `collect` from `/work/out`, size cap; gateway stores, never executes or forwards; owner-only | CWE-200, NIST AC-3 |
| M6 | Covert channel through the inference broker | Broker accepts chat JSON only, strips URLs/tools, byte and token caps, forwards only to the P2P-AI scheduler; the model node has no lab access | CWE-918, CWE-400, NIST SC-7(5) |
| M7 | Testing someone else's code to find 0-days for later use elsewhere | Not fully preventable (same as any SAST/fuzzer); authorization statement + audit; per-key rate limits; reports private; the lab never touches a live system | NIST AU-2, AU-12 |
| M8 | Using the lab to develop malware or detection evasion | No AV/EDR in the lab to test against, engine images contain only listed tools, guardrail budgets, models' own refusals; detection-evasion is out of scope for engine images | CISA Secure by Design |
| M9 | Resource abuse (crypto-mining, fork bombs) on volunteers | Wall, CPU, memory, pids caps; credits/quotas as for other sandbox jobs | CWE-400, CWE-770, NIST SC-5 |
| M10 | Forged "passed" attestation by a modified runner | Gateway verifies signature and digests; trust limited to the person's own runners by default; public runners need reputation and a second canary-only probe job (L3) | NIST SI-7, AU-10, CWE-345 |
| M11 | XSS or terminal escapes from target output in the report | Output encoding, CSP, text-only rendering, control characters escaped | CWE-79, CWE-150, ASVS V5.3 |
| M12 | Secrets in the target (keys in the repo) leak into reports or logs | Reports owner-only; gateway logs only hashes; the lab runs a secret scan and redacts matched values in `report.md` (kept in SARIF location only) | CWE-532, CWE-200, NIST AU-9 |
| M13 | Supply chain: a poisoned engine image or ARTEX release | Images pinned by digest and cosign-verified; ARTEX release SHA-256 pinned; SBOM per image; images updated only by PR | SLSA, NIST SP 800-161, CWE-494 |
| M14 | Lab on a machine whose host loopback serves secrets (Ollama, gateway) | Separate netns; host-loopback canaries; the ADR-036 lesson tested every lab | NIST SC-7, CWE-284 |

## 10. Decisions for the maintainer

Answered 2026-12-08 (section 10.1). Recommendations below are now the defaults.

| # | Question | Options | Recommended |
|---|---|---|---|
| **L1** | ARTEX in the network (reverses the 12-08 "keep ARTEX out of P2P-AI")? | (a) only as an arm's-length image inside offline labs, no ARTEX code in nodes/gateways; (b) keep ARTEX NEXUS-only, labs use P2P-AI's own engine; (c) labs + ARTEX on the person's own machines only, never on public runners | **(a)**, with ARTEX labs also kept to own runners by L3 |
| **L2** | Which engine first? | (a) pluggable, native engine first, ARTEX second after the L0 spike; (b) ARTEX first; (c) both together | **(a)** |
| **L3** | Where can labs run? | (a) the person's own runners by default, public volunteer runners as a separate opt-in for both sides (container/VM only, never host-os); (b) own runners only, ever; (c) anywhere a lab-capable runner is | **(a)** |
| **L4** | Targets that need dependencies or several services | (a) pre-built/vendored upload or a separate prepare job with the package cache, then an offline lab; multi-service targets share one netns; (b) pre-built uploads only; (c) also allow an `internal: true` lab network for multi-container targets | **(a)** |
| **L5** | Approvals inside the lab | (a) intrusive steps run on their own inside the lab within guardrail budgets (the lab is the blast radius), with an "approve each active step" switch; (b) every active step needs a person's approval (the NEXUS engagement default); (c) fully autonomous, no switch | **(a)** |
| L6 | Platforms | Linux container labs first (Windows and macOS via Docker Desktop/Podman); native `linux-native` lab after making its netns mandatory; Windows native only after a PC spike | as written |
| L7 | Payloads in reports | Keep proof-of-concept inputs verbatim (owner-only) vs. replace with a description | keep verbatim, owner-only |

L6 and L7 go ahead as recommended unless the maintainer says otherwise.

### 10.1 Answers (2026-12-08 21:08Z)

The maintainer chose **all options, with the safety guards kept**. Every option becomes a setting; the recommended
option is the default; options that loosen a default only ever act **inside** the lab envelope (no network but lab
loopback, no URL/IP/registry targets, fixed tool set, canaries, signed attestation, owner-only reports). None of these
settings can turn a guard off; the gateway and runner refuse a lab whose profile would.

| # | Setting | Values (default first) | Guard that still holds |
|---|---|---|---|
| L1 | `GATEWAY_OFFLINE_LAB_ENGINES` + `GATEWAY_OFFLINE_LAB_ARTEX_PLACEMENT` | engines `native` (ARTEX opt-in: `native,artex`; empty ARTEX = NEXUS-only); ARTEX placement `own` \| `same-as-labs` | ARTEX only as a pinned, SHA-256-verified image inside a lab; no ARTEX code in nodes, gateways or apps |
| L2 | build order | native engine first, ARTEX next; both stay pluggable | engines can only narrow the envelope |
| L3 | `GATEWAY_OFFLINE_LAB_PLACEMENT` | `own` (+ `GATEWAY_OFFLINE_LAB_PUBLIC=on` and runner opt-in for public) \| `own-only` (public refused even if asked) \| `any-attested` | every runner needs a fresh passing attestation; non-own runners container/VM only, never `host-os`; `any-attested` still needs both sides' opt-in |
| L4 | `GATEWAY_OFFLINE_LAB_INTAKE` | `prebuilt,prepare` \| `prebuilt` ; `GATEWAY_OFFLINE_LAB_NETWORKS` `single-netns` \| `internal` | prepare jobs hold no engine or attack tools; an `internal` lab network has no gateway route and is covered by the canaries |
| L5 | `GATEWAY_OFFLINE_LAB_APPROVALS` + per-lab switch | `switch` (autonomous in lab, person may ask for per-step approval) \| `every` (each active step approved) \| `auto` (no per-step approvals, switch hidden) | turn, token and side-effect budgets, wall time and the audit chain apply in every mode; nothing leaves the lab without the normal result path |
| L6 | platforms | Linux containers first; `linux-native` lab with mandatory netns; Windows native after a PC spike | as written |
| L7 | `GATEWAY_OFFLINE_LAB_PAYLOADS` | `keep` (owner-only) \| `describe` | reports owner-only, rendered as text |

## 11. Opt-in in the desktop app and gateway

Off everywhere by default. All three sides must opt in for a lab to run: gateway, runner/node, and the person.

| Surface | Setting | Default | Notes |
|---|---|---|---|
| Gateway | `GATEWAY_OFFLINE_LAB=off\|on` | off | Enables `/v1/labs`; checked at start; refuses `on` if `GATEWAY_EXEC` is off |
| Gateway | `GATEWAY_OFFLINE_LAB_PUBLIC=off\|on` | off | Labs from or to public-network peers (L3) |
| Gateway | `GATEWAY_OFFLINE_LAB_ENGINES=native[,artex]` | `native` | Narrow-only list of allowed engines (L1) |
| Gateway | `GATEWAY_OFFLINE_LAB_ARTEX_PLACEMENT`, `_PLACEMENT`, `_INTAKE`, `_NETWORKS`, `_APPROVALS`, `_PAYLOADS` | see 10.1 | The answered options; none can lift the envelope |
| Gateway | `GATEWAY_OFFLINE_LAB_MAX_WALL_S`, `_MAX_INPUT_BYTES`, `_PER_KEY_PER_DAY` | 1800, 512 MiB, 10 | Caps (CWE-770) |
| Node / runner | `P2P_SANDBOX_OFFLINE_LAB=off\|on` | off | Runner advertises `lab: {backends, engines, attested_at}` only after the start check passes |
| Desktop app | Setup checkbox **"Offline security lab (experimental)"** | unchecked | Hover hint: "Test your own code with security tools in a sandbox that cannot reach the internet, your network or this computer's services." Greyed out without Docker/Podman (hardware gating, L6) |
| Desktop / IDE / web | **Labs** page | hidden until the gateway reports it | Pick target, engine, budgets; authorization tick; live status; report viewer; "Lab is offline" badge with the attestation result |
| Flow file | `lab:` section in `P2P-AI.md` | none | Narrow only: budgets, engine, approval switch; cannot add network |

The app names the feature in plain words everywhere: **"Offline lab: no internet, no network."**

## 12. Phases

| Phase | What | Depends on |
|---|---|---|
| L0 | Spikes: ARTEX offline with the broker shim (cloud); Windows per-job loopback scope (PC) | L1, L6 |
| L1 | Runner lab mode (container): mandatory netns, lab seccomp profile, canaries, signed attestation, `lab` capability | - |
| L2 | Gateway `/v1/labs`: schema, intake by `file_id`/project version, placement, attestation check, report store, caps, `GATEWAY_OFFLINE_LAB*` | L1 |
| L3 | Native engine: lab profile tools, engine image (pinned scanners), SARIF + Markdown report | L2, L2-decision |
| L4 | Inference broker + ARTEX engine image | L0, L1-decision |
| L5 | Desktop Setup checkbox + Labs page; IDE and web report views | L2 |
| L6 | Prepare job with package cache; `linux-native` lab; Windows native lab if L0 passes | L4-decision |

Per the batching rule, L1-L3 would ship as one PR, L4-L5 as the next.

## 13. Dependencies

Planning only; nothing is added by this change. Expected later, each to be pinned, CVE-checked (OSV, GitHub
Advisory, NVD, CISA KEV) and recorded when introduced: the lab engine image's scanners (for example `semgrep`,
`trivy`, `gosec`, `bandit`), any fuzzer, and the ARTEX release (AGPL-3.0, image only). Go standard library for the
gateway and runner parts.

## 14. Limitations and known risks

- An authorization statement records intent; it does not prove the person owns the code (M7).
- Attestations from runners not controlled by the person are only as honest as those runners (M10).
- A lab tests a copy, not the deployed system: configuration and infrastructure issues of a live deployment are
  out of reach by design.
- Container isolation shares the host kernel; a kernel exploit inside a lab is the residual risk (M4). A gVisor or VM
  backend for public lab hosting is a possible later hardening.
- ARTEX's offline behaviour is unverified until the L0 spike.
- Formal compliance with NIST, STIG or OWASP requires an assessment; this design follows those controls but does not
  by itself make the system compliant.

## 15. Troubleshooting (planned errors)

| Error | Meaning |
|---|---|
| `400 lab_field_not_allowed` | The request had a field such as `url`, `host` or `ip`; labs take uploads and project versions only |
| `503 no_lab_runner` | No attached runner has a fresh, passing lab attestation; check `P2P_SANDBOX_OFFLINE_LAB=on` and the runner log |
| `lab.egress_detected` | A canary connected out; the runner is out of lab service until its start check passes again |
| `422 lab_attestation_invalid` | The result's attestation signature, digests or canary flags did not verify; no report is published |
| `403 lab_engine_not_allowed` | The engine is not in `GATEWAY_OFFLINE_LAB_ENGINES` |

## 16. Test evidence

Docs-only change: docs bundle, API-docs coverage and link checks of this page pass,
[HistoryTest/runs/2026-12-08_205808Z_docs_e5b6152](../../HistoryTest/runs/2026-12-08_205808Z_docs_e5b6152) (pass),
[HistoryTest/runs/2026-12-08_210910Z_docs_2f5ab39](../../HistoryTest/runs/2026-12-08_210910Z_docs_2f5ab39) (pass, after the answers).
The build phases will add lab-mode e2e tests, including a negative test per row of section 5.2.
