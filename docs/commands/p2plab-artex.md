# `p2plab-artex` — ARTEX offline-security-lab engine driver

`p2plab-artex` is the lab driver for the **ARTEX** engine of the offline security lab (ADR-063,
[features/offline-security-lab.md](../features/offline-security-lab.md), design §8.3). It is the `p2plab`
entry baked into the **ARTEX lab image only**
(`deploy/Dockerfile.sandbox.lab-artex-debian12`, described in
[features/offline-security-lab-design.md](../features/offline-security-lab-design.md) §8.3.3); the native Go
`p2plab` ([p2plab.md](./p2plab.md)) stays native-only and is unchanged.

ARTEX is a separate AGPL-3.0 program (server-only: an HTTP backend with a PostgreSQL store, driven over a JSON API).
It cannot drop into the lab the way the native scanner does, so this driver brings ARTEX up **inside the one
no-network container** and drives one task, instead of exec-ing a CLI. No ARTEX code is linked into our Go
(design §8.3.1); the driver talks to ARTEX only over loopback.

> **Status:** the driver, API client, converter and env assembly are unit-tested
> ([`internal/labartex`](../../P2P-AI-Nodes/Go/internal/labartex)), and the image builds. In a live smoke PostgreSQL and
> the bridge start, then **ARTEX refuses to start**: its isolation self-test needs a root server, and the lab runs as
> UID 10002. No task or report has been produced yet. The `artex` engine is not runnable and stays off by default.

A person never calls `p2plab-artex` directly. The lab runner (`p2psandbox` in lab mode) sets its argv and
environment and runs it with no network. It is documented here so a reviewer can audit it and reproduce a run.

## Synopsis

```
p2plab-artex
```

Required privileges: **non-root**. The lab runner runs it as UID 10002 inside a container with `network_mode: none`,
`cap_drop: ALL`, `no-new-privileges`. It must not be run as root. There are no flags; everything is configured by
the environment the lab runner sets.

## What it does (fixed sequence)

1. Starts the **broker→OpenAI bridge** (`internal/labartex`) on a free loopback port, so ARTEX has a model. The
   bridge opens no network socket (it only dials the broker Unix socket), binds `127.0.0.1` only, requires a
   per-run bearer token, and clamps to the broker's limits. It **serializes** calls onto one in-flight slot (ARTEX
   runs a planner and several workers that call concurrently; the broker answers one at a time) with a small bounded
   queue that sheds load with HTTP 429 past the cap — the broker's own rate limit is unchanged.
2. Starts a local **PostgreSQL** on a Unix socket only (`-h ''` disables TCP), for ARTEX's graph stores. The socket
   and data directories are forced to `0700` and the database is initialised with **scram-sha-256 password auth**
   (per-run CSPRNG password, via a `0600` pwfile removed immediately — never on the argv, CWE-214) and a **UTF-8**
   encoding/locale. The password-auth DB and the `0700` socket are what let ARTEX's own isolation self-test pass in
   mode A: an unprivileged agent can neither reach the socket nor open the DB without the credential.
3. In `dynamic` mode, optionally starts the person's **own** app on loopback (`P2P_LAB_TARGET_CMD`) and waits for
   it to listen.
4. Starts **ARTEX** in the sealed degraded config (`ARTEX_SANDBOX=off`, recording proxy / update check off, LLM
   pointed at the bridge), reading ARTEX's one-time setup token from its stderr (the token line is consumed, never
   re-logged — CWE-532).
5. Drives one ARTEX task (init → login → create task → set scope to `127.0.0.1` → wait within the budget →
   list findings) and writes the standard lab report (`findings.json` + SARIF 2.1.0 + redacted `report.md`) via
   `internal/lab.WriteReport`. ARTEX and PostgreSQL run under a process deadline that outlives the task budget by a
   short grace, so a finding ARTEX records right up to the budget is still read and exported before they are stopped.

## Environment (set by the lab runner, never by the job)

| Variable | Type / allowed values | Default | Description | Security |
|---|---|---|---|---|
| `P2P_LAB_ENGINE` | must be `artex` | — (required) | Guard: refuses to run unless the engine is `artex`. | Fixed word, not attacker-controlled |
| `P2P_LAB_ARTEX_MODE` | `dynamic` \| `static` | `dynamic` | `dynamic` runs the person's app on loopback and lets ARTEX exercise it; `static` is source review only, no running app. | Validated allow-list; any other value is rejected |
| `P2P_LAB_INFER_SOCKET` | absolute path, ≤ 100 bytes | — (required) | The node's chat-only model-broker Unix socket. ARTEX needs a model, so this is required. | The only path to a model; chat text only, no network (CWE-918) |
| `P2P_LAB_INFER_MODEL` | model label | `p2p-lab-broker` | Model name reported to ARTEX via the bridge. | Cosmetic; the broker chooses the real model |
| `P2P_LAB_ARTEX_NATIVE_TOOLS` | `1` \| `0` | `0` (off) | Carries model tool declarations and tool calls through the broker/bridge so a tool-calling agent model can drive ARTEX with function calls. The runner sets it from `P2P_SANDBOX_LAB_ARTEX_NATIVE_TOOLS`. | Opt-in widening of the chat-only broker (NIST CM-7); the broker **never executes a tool**, only relays the model's structured output; payload bounded (≤64 tool decls, ≤128 KiB JSON, ≤32 calls/reply, CWE-400) |
| `P2P_LAB_OUT` | absolute path | `/work/out` | Folder the report is written to. | Written as data (mode 0700), never rendered |
| `P2P_LAB_TARGET` | short label | `your own code` | Target name/path, used in the task description and report. | Escaped in the report (CWE-79) |
| `P2P_LAB_TARGET_PATH` | absolute path | `/work/target` | Where the target's OWN source sits in the container; named in the task goal so ARTEX reads it there (static review). | Fixed runner path, never caller-supplied |
| `P2P_LAB_TARGET_URL` | loopback URL | `http://127.0.0.1:8080` | `dynamic` mode: where the person's app listens. | Must be loopback; scope is pinned to `127.0.0.1` regardless |
| `P2P_LAB_TARGET_CMD` | shell command | empty | `dynamic` mode: optional command to start the app inside the lab. | Executes the person's **own** code; only safe because the container has no egress + canaries (design §8.3) |
| `P2P_LAB_MAX_FINDINGS` | integer 1–10000 | 2000 | Cap on findings kept. | Bounds memory/output (CWE-400, CWE-770) |
| `P2P_LAB_ARTEX_IDLE_GRACE_S` | integer 0–86400 | 120 (static) / 300 (dynamic) | If ARTEX stops doing **real work** for this long before the budget, the driver finishes and exports rather than idling to the deadline. "Real work" is measured from the in-lab bridge's model-call activity, **not** ARTEX's status text (which stays `running` while agents work): the grace resets on any new model call and never fires while a call is in flight or queued, so a busy scan is never cut short. A static source review cannot close ARTEX's goal (no network traffic to attach), so without this it idles until `P2P_LAB_MAX_WALL_S`. `0` disables it. The runner sets it from `P2P_SANDBOX_LAB_ARTEX_IDLE_GRACE_S` (compose `${P2P_LAB_ARTEX_IDLE_GRACE_S:-0}`). | Idle-settle runs only with the activity probe wired; otherwise the driver runs to the budget (CWE-754: elapsed time alone is not idleness). A settle means no worker is running/waiting, so a settle **with** findings is a complete static review and one with none stays incomplete (fail-closed, CWE-754); bounded by the wall budget regardless (CWE-400) |
| `P2P_LAB_MAX_WALL_S` | integer 1–86400 | 1800 | The driver's own task budget. In the deployed stack the **gateway sets this to a margin (60s, capped at half) UNDER the runner's hard `wall_s` kill**, so the driver can export its report before the runner kills the job; the 1800 default applies only to a bare local run. | Hard deadline; cancels ARTEX and returns partial findings (CWE-400). A finished report is lost if this is ≥ the runner's kill, which is why the gateway subtracts a margin |
| `P2P_LAB_ARTEX_BIN` | absolute path | `/usr/local/bin/artex` | Path to the ARTEX binary in the image. | Fixed by the image |
| `P2P_LAB_ARTEX_ALLOW_UNISOLATED` | `1` to enable | unset (off) | **Mode B — DEVELOPER LOCAL TEST ONLY.** Sets ARTEX's `ARTEX_ALLOW_UNISOLATED=1` so ARTEX skips its own root-based agent isolation. | **SECURITY-WARNING:** dev-only; ARTEX's in-process agents can then read ARTEX's keys/DB inside the container. Never set by a lab job or the shipped public build; the sealed no-network container is the sole backstop. Default A keeps ARTEX's isolation |

## Isolation modes

- **A (default, "keep guards"):** ARTEX keeps its own agent isolation. The container runs as container-root under a
  user namespace (unprivileged on the host), with only the setuid-drop capabilities, `no-new-privileges` on and no
  network; ARTEX drops its agents to a user and the driver drops PostgreSQL to `postgres`. This is how the
  `offline-lab-artex` compose profile runs it.
- **B (developer local test only):** `P2P_LAB_ARTEX_ALLOW_UNISOLATED=1`. Not a public-network feature — see the table
  note. Only a developer sets it, on their own machine.

The bridge carries ARTEX's tool calls by best-effort *prompted* tool-calling (the chat-only broker is unchanged), so
ARTEX's agents can act even though the broker itself does no function-calling.

## Output

- `findings.json` — ARTEX findings translated to the lab's structured JSON (severity → SARIF level, CWE extracted
  from the finding text where present).
- `findings.sarif` — SARIF 2.1.0 for CI / code-scanning tools.
- `report.md` — a human report. Secret-like strings are redacted (CWE-532) and all finding text is escaped
  (CWE-79), because ARTEX output and any model answer are untrusted.

**Fail-closed reporting (CWE-754):** a report is **always** written, even when the run did not finish. A report from
an errored, failed or timed-out run carries `"incomplete": true`; `report.md` then leads with a warning and never
prints the clean "no findings" wording, and the SARIF sets `invocations[0].executionSuccessful=false`. So an
incomplete security assessment can never be mistaken for a clean pass.

Exit codes: `0` the task completed (or hit the budget but still produced partial findings) and the report was
written; `1` the run did not complete — a report is still written and marked incomplete; the stderr message carries
no secrets, password, setup token or source (CWE-532).

## Examples

```bash
# How the lab runner invokes the ARTEX image (no network, as UID 10002), dynamic mode:
P2P_LAB_ENGINE=artex P2P_LAB_ARTEX_MODE=dynamic \
  P2P_LAB_INFER_SOCKET=/run/p2p-lab-infer/infer.sock \
  P2P_LAB_TARGET_CMD='python -m myapp --port 8080' \
  P2P_LAB_TARGET_URL=http://127.0.0.1:8080 \
  P2P_LAB_OUT=/work/out p2plab-artex

# Static source-review mode (no app is run):
P2P_LAB_ENGINE=artex P2P_LAB_ARTEX_MODE=static \
  P2P_LAB_INFER_SOCKET=/run/p2p-lab-infer/infer.sock \
  P2P_LAB_OUT=/work/out p2plab-artex
```

## Troubleshooting

- `agent isolation self-test failed ... Startup is fail-closed`: expected today. ARTEX wants to run as root and drop
  its agent processes to another user, which the sealed, capability-free lab cannot give it. Do not set
  `ARTEX_ALLOW_UNISOLATED=1` to get past it; that is an open design decision (design §8.3.3).
- `initdb: executable file not found`: the image predates the 2026-12-12 fix; rebuild it.

## Dependencies

Go standard library + `internal/labartex` + `internal/lab`. The runtime image also needs `initdb`/`pg_ctl`/`createdb`
(PostgreSQL) and the ARTEX binary on `PATH`. ARTEX itself is the AGPL-3.0 fork
[`Shatoshinakamoto/ARTEX`](https://github.com/Shatoshinakamoto/ARTEX), shipped as source + `LICENSE` under
`/usr/share/doc/artex/` in the image (design §8.3.1). See
[features/offline-security-lab.md](../features/offline-security-lab.md) for the engine's place in the lab and its
threat model.
