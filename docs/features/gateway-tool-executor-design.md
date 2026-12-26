# A separately sandboxed gateway tool executor: design

**Status (2026-12-26):** a first, smaller version is built: [gateway-tool-executor.md](gateway-tool-executor.md) (ADR-064).
It reads compose files in a confined process and needs no socket, manifest or staged copies. This page stays as the
record of the wider plan; what it says about later slices is not built.

**Status when written:** design only (2026-12-15, this page; item PRC-H-12). No code was written and the requirement was not
met: R-023 in [REQUIREMENTS_TRACEABILITY.md](../REQUIREMENTS_TRACEABILITY.md) stays 📄 "design only. No
implementation exists". Nothing here is built, enabled or the default, and the gateway runs no caller-chosen code
on its own side today. This page is the design record for that later component, so the work has a scope, a trust
model and a build order before anyone writes it.

**Requested by:** Pheonix, through the R-023 row and [MASTER-TODO.md](../MASTER-TODO.md) section 3 ("Separately
sandboxed gateway tool executor (design only). (REQUIREMENTS R-023)"). **Owner:** the gateway thread.
**Deciders:** the maintainer. The isolation building blocks are already decided elsewhere: ADR-019 (one toolkit
registry, `gateway` kind runs in the gateway process and touches no node), ADR-004 (no arbitrary remote
execution, contributor nodes never execute tools), ADR-037 (the gateway's own sandbox), ADR-057 (native
sandbox) and [sandbox-runner.md](sandbox-runner.md) (the `p2psandbox` runner and its confinement).
  [agent-runs.md](agent-runs.md) describes today.

## Contents

1. [What exists and what is missing](#1-what-exists-and-what-is-missing)
2. [What the executor is, and what it is not](#2-what-the-executor-is-and-what-it-is-not)
3. [How it would work](#3-how-it-would-work)
4. [Tools, caps and limits](#4-tools-caps-and-limits)
5. [Approval, trust and re-checks](#5-approval-trust-and-re-checks)
6. [How it is secure](#6-how-it-is-secure)
7. [Build order](#7-build-order)
8. [Dependencies](#8-dependencies)
9. [Limitations and known risks](#9-limitations-and-known-risks)
10. [Troubleshooting](#10-troubleshooting)
11. [Test evidence](#11-test-evidence)

## 1. What exists and what is missing

| Question | Today | After the executor |
|---|---|---|
| Where does a model's tool call run? | By kind: `host` on the project node's MCP host or its `host` runner; `sandbox` as a signed `run_job` in the sandbox runner; `gateway` in the gateway process; `net` on a volunteer node through the egress proxy; `compose` on a node's compose broker | The same, plus `executor`: in a separate sandbox on the gateway host, for gateway-kind tools |
| Can the gateway process execute caller-chosen code? | No. Gateway handlers parse untrusted project content (compose files, patches, JSON) but never run it. The code that runs for a tool call runs on a node or its runner. `edit_lint.go` runs one fixed, read-only checker program, and only through the node's sandbox runner | Yes, but only pinned tool implementations with a fixed argv, in a separate no-network sandbox, on the gateway host |
| Who decides what may run? | The gateway's tool table plus `GATEWAY_EXEC` (for `/v1/runs` and exec-class tools) and, for nodes, `GATEWAY_TOOL_HOST` | The same, plus a pinned manifest inside the executor and a job that names a tool and validated arguments, never a command line |
| Where do the files come from? | The project copy lives on a node; gateway tools read it through the node (`read_file`) | The executor gets a read-only, digest-checked copy for the slices that need files, and nothing else |
| What is R-023 today? | 📄 design only. No source file and no test for a gateway tool executor (checked 2026-12-12, PRC-H-07; re-checked 2026-12-15) | Unchanged until a slice is built |

The gateway is the trust anchor for its API keys and holds project manifests, uploads and the context pool, so a
bug or a hostile input in a gateway-process handler would be a full gateway compromise. Today that risk is small
because the handlers do not execute code. The executor is what makes the later "gateway tool executor" safe to
build: it is the first place caller-influenced input would run gateway-side, and it must not run in the gateway
process.

## 2. What the executor is, and what it is not

**Is.** A separate process or container on the gateway host that runs a pinned list of gateway tools for a
gateway-signed job, with no network, a read-only root filesystem, dropped capabilities, `no-new-privileges`, a
non-root user, cgroup limits and write confinement (Landlock on Linux, the Windows equivalents from the runner).
It never runs an arbitrary command line: the job names a tool and validated arguments, and the executor maps
them to a fixed argv from its own pinned manifest. It talks to the gateway over a private socket that only the
gateway's user (or the gateway's SID on Windows) may open.

**Is not.** A contributor node (ADR-004 is unchanged: a volunteer's machine still never executes a tool on the
model's behalf). A replacement for the sandbox runner (nodes keep running their jobs in `p2psandbox`). A way to
give a model more access than the operator allows: the executor reads and writes under exactly the policy
`GATEWAY_EXEC_GATEWAY` and the run's project role already set. A place where a node can inject work: the executor
accepts gateway-signed jobs only.

**Why gateway-side and not node-side.** ADR-019 rule 3 says the `gateway` kind runs in the gateway process and
touches no node. R-023 asks for that kind to be separately secured. Node-side tools already get the runner's
isolation, so this page is about the tools that must stay on the gateway because their state is there (the
context pool, the task board) or because the operator wants them on the gateway host.

**ADR-004 stays intact.** "Contributor nodes never execute tools" is about nodes. The gateway is the trusted
server side and already executes its own policy and its own code; moving a tool into a sandbox does not move
policy to a contributor machine, and the tool table still decides the class (NIST SP 800-53 AC-3, AC-6;
CWE-862, CWE-863). A gateway-side executor is still the gateway's own decision, signed by the gateway's own key.

## 3. How it would work

```mermaid
flowchart LR
  M[model] -- "tool call" --> GW[gateway]
  GW -- "signed job: tool + validated args, deadline, caps" --> EX[executor<br/>separate sandbox]
  EX -- "fixed argv from the pinned manifest" --> C[sandbox unit<br/>no network, read-only root]
  EX -- "bounded result, allow-listed" --> GW
  GW -- "result marked untrusted" --> M
  N[node] -. "copy, read-only, digest-checked" .-> ST[gateway staging<br/>0700, removed after the job]
  ST -. "read-only bind mount" .-> C
  GW -. "refuses any peer<br/>that is not its uid" .-> EX
```

1. **Policy in the gateway, as today.** The run names tools; `parseRunTools` (agent_runs_api.go) accepts the new
   kind only when it has a runner and the tool is offered, and the same approval, trust and role checks apply
   (`toolApproval`, `agentAccess`, `agentTrust`). Nothing in the executor widens them.
2. **The gateway builds a job.** Tool id, version and digest from its pinned manifest, arguments as a bounded
   JSON value (reuse `parseToolRequest` bounds: at most 2 MiB of arguments, canonical paths, 1-300 s timeout,
   default 30 s), a deadline and the caps. It signs the job with its own key and sends it to the executor over a
   private Unix socket (or a Windows named pipe).
3. **The executor checks the sender.** On Linux, `SO_PEERCRED` must be the gateway's uid (and a configured gid);
   on Windows, the pipe ACL must allow only the gateway's SID. Then the signature, the TTL and the job id (a
   replay cache, as the runner already keeps) must be good, the tool must be in the pinned manifest with a
   matching digest, and the arguments must validate against the tool's schema with allow-listed strings and the
   same path rules as `validToolPath` (no `..`, no absolute paths outside the mount).
4. **The executor maps the tool to a fixed argv.** The argv comes from the executor's manifest, never from the
   caller, and no shell parses it (`execve` only, as the runner does). The arguments are passed the way the tool
   expects (argv, a file or stdin), each bounded. The unit runs with the limits below, with the staging copy
   read-only when the slice needs files.
5. **The executor returns a bounded result.** stdout and stderr are capped, only allow-listed fields are returned,
   a non-zero exit is a normal result rather than a leaked stack, and the gateway marks it untrusted like every
   tool result. The response shape is the one `runGatewayTool` already returns
   (`{"object":"workspace.tool_result", ..., "untrusted":true, "structured":result}`), so callers see one shape.
6. **The gateway applies the response** through the same path as a gateway-kind tool: the run's context limit,
   the event log, the artifact rules if the tool wrote anything, and the audit line.

**What it would carry, in order.** First the read-only tools that need no files, so the boundary can be proven
without moving data: the context pool tools (`context_search`, `context_outline`, `context_summary`,
`context_chunk`). Then the read-only tools that need the project copy: `find_definition` and `compose_check`.
Write and exec-class tools only later, behind an approval. The task board's writes are not first: a write through
the executor would need a scoped way to call the gateway's own task-board API, which is a separate design.

## 4. Tools, caps and limits

Today's values that the executor would reuse (they are the limits the gateway already applies to tool calls):

| Limit | Today (gateway) | Executor proposal |
|---|---|---|
| Arguments per call | 2 MiB (`agent.MaxToolArgBytes`, `parseToolRequest`) | Reuse: 2 MiB |
| Tool timeout | 1-300 s, default 30 s (`minToolTimeout`/`maxToolTimeout`/`defaultToolTimeout`) | Reuse, plus a job deadline of 120 s default and 300 s max |
| Concurrent tool calls | 32 (`maxConcurrentToolCalls`) | Reuse; one executor job at a time, a few executors for throughput |
| Result in agent context | 48 KiB (`agentMaxToolResultBytes`) | Reuse; executor output capped at 256 KiB |
| Tools per run / calls | 16 (`agentMaxRunTools`), 8 per step, 64 per run | Reuse |
| Executor job | none exists | Wall 120 s default / 300 s max, memory 512 MiB, 128 processes, no network, read-only root, non-root, tmpfs sizes bounded |
| Staging copy | none | Per run, 0700, read-only for the job, removed after it, digest-checked against the project manifest |

The numbers are proposals for the first slice, not built values. The executor must be bounded by the same rule
the runner uses: a job that fills its memory, its process table or its output is killed, not allowed to grow
(CWE-400, CWE-770, NIST SC-5).

## 5. Approval, trust and re-checks

- **Read-only** tools run at once for any project member, exactly like the gateway read tools today. No approval.
- **Write or exec-class** tools need the editor role and an approval of the run's key, with the arguments and
  their SHA-256 shown, and a re-check of the key, project and trust after the decision, as
  [agent-runs.md](agent-runs.md) describes today.
- **New setting:** `GATEWAY_EXEC_GATEWAY` (`off` default, `admin`, `all`), mirroring `GATEWAY_EXEC`. It governs
  only the executor. `GATEWAY_EXEC` keeps governing `/v1/runs` and the node-side exec tools; the two are separate
  on purpose, so an operator who allows node jobs does not accidentally allow gateway-side code.
- **`GATEWAY_TOOL_HOST` stays about nodes.** It decides which attached nodes may host tools; it never governs
  the gateway's own executor, and setting it to `gateway` must not be mistaken for enabling the executor.
- **Trust is never lowered.** A job from a lower-trust run cannot read a higher-trust staging copy: staging is
  per run and per key, removed after the job, and the executor still applies the run's trust level.
- **Re-checked on every call.** Key, project role, rate limit and quota are re-checked before each executor job
  the way `agentAccess` re-checks them today, and a revoked key or a changed role stops the call with the same
  error codes (`key_revoked`, `access_revoked`, 403/429).
- **MCP has no approval path**, so exec-class executor tools stay out of MCP sessions, exactly as sandbox tools
  do today. Read-only executor tools may join MCP only if the read-only rule holds for the session.

## 6. How it is secure

Threat model: the arguments are written by a model that may be steered by text in the project (prompt injection),
and the tool implementations are third-party or future code that may be buggy. The assets are the gateway host,
the other tenants' data on it, the gateway's keys, and the integrity of what the model sees. Attackers: a
prompt-injected model, a malicious tool manifest, a process that reaches the executor socket, and a buggy tool
that escapes its sandbox.

| Threat | Control | Reference |
|---|---|---|
| The tool escapes to the gateway host or another tenant | Separate process/container; read-only root; `cap_drop: ALL`; `no-new-privileges`; non-root user; seccomp (Docker default, never unconfined); Landlock write confinement outside the staging copy; the runner-style check that the unit really has no network before start; PID 1 reaps and kills leftover processes | CWE-250, CWE-693, CWE-284; NIST SC-39, AC-6; CIS Docker 5.3, 5.12, 5.21, 5.25; NSA/CISA Kubernetes Hardening |
| The job reaches the LAN, the host or cloud metadata | `network_mode: none`; the executor refuses to start when the unit has an interface other than `lo`; no DNS, no proxy, no host mount except the read-only staging copy | NIST SC-7, CWE-918, CWE-636 |
| Another process uses the executor | Socket mode 0660 in a 0700 directory, or a pipe ACL with only the gateway's SID; `SO_PEERCRED`/peer check before any work; the executor is started by the gateway with a pinned image digest and no runtime install | CWE-306, CWE-345, CWE-294; NIST IA-3, AC-6 |
| A job the gateway did not sign, or a replayed one | Ed25519 signature, gateway id, TTL and clock skew checked by the executor; replay cache keyed on job id; unknown tool or digest refused; malformed job refused before any work | CWE-345, CWE-294, NIST SC-8(1) |
| Shell injection or argument smuggling through the tool | The job carries a tool and typed arguments, never argv or a shell string; the executor builds a fixed argv; strings are allow-listed and bounded; paths use the same rules as `validToolPath` | CWE-78, CWE-88, CWE-20, CWE-22 |
| A tool reads another tenant's files or the gateway's secrets | Staging copy is per run and per key, read-only, digest-checked and removed; no gateway secrets in the unit's environment (built from scratch, `LD_*` refused); the tool's output is allow-listed before it reaches the model | CWE-639, CWE-200, CWE-459, CWE-377 |
| A tool exfiltrates over the network | No network in the unit; the only egress path would be a future proxy tool with its own allow-list and approval, never this executor | NIST SC-7, CWE-918 |
| The gateway is compromised and signs anything it likes | The executor still cannot be made to run an arbitrary command: argv is fixed by the manifest, so the worst is a pinned tool with hostile arguments inside its sandbox. This is an accepted limit, documented, not a control (the gateway is the trust anchor) | CWE-602 (documented trust boundary), NIST AC-6 |
| A poisoned tool manifest or an unpinned image | Manifest and image pinned by digest in the gateway and the executor, shipped inside signed images, no install at run time | NIST SP 800-161, SLSA, ASVS V1.14 |
| Resource exhaustion or a runaway job | Caps in the table, one job at a time per executor, a queue bound, kill on deadline, output and memory limits, exit on crash | CWE-400, CWE-770, NIST SC-5 |
| Hostile text reaches logs or the client | Logs carry the job id, key id, tool, exit and duration, never arguments, paths or output; the result is bounded and UTF-8 checked; peer text passes only for a refusal code | CWE-117, CWE-209, CWE-532, NIST AU-2, AU-3, AU-12 |
| Prompt injection in a tool result changes what the model does next | Results stay untrusted data (OWASP LLM01); the tool call is a proposal (LLM06); the executor does not change trust or policy | OWASP LLM01, LLM06 |
| Audit gap | One line per job in the gateway log and one in the executor log with the same job id | NIST AU-2, AU-3, AU-12 |

These are engineering controls, not a compliance claim; formal compliance needs an assessment.

## 7. Build order

1. **E0 spike.** The executor endpoint, the pinned manifest, the signature and peer checks, the replay cache and
   the caps, with one echo tool that ignores its input. Tests: unsigned job refused, replay refused, foreign
   peer refused, caps enforced, no network visible, malformed job refused before work. This slice proves the
   trust boundary and nothing else.
2. **E1 read-only, gateway-local data.** The context tools through the executor, with a differential test against
   the in-process results on the same inputs (identical where today returns a result, and the same limits and
   errors). No files move.
3. **E2 read-only, with a read-only digest-checked copy.** `find_definition` and `compose_check`, the staging
   lifecycle (create, check, use, remove, remove after a crash), concurrent jobs and a node that withholds a
   file (job fails closed). This is where the data path is proven.
4. **E3 write/exec behind approval.** `GATEWAY_EXEC_GATEWAY`, the approval showing tool, arguments and SHA-256,
   the post-decision re-checks, the MCP exclusion, and the Windows decision (reuse the runner's Windows helper or
   fail closed until then). Nothing here is enabled by default.
5. **E4 hardening.** Admin stats and metrics for executor jobs, the audit line, a load test, a security review,
   and a decision on whether any slice is on by default. The order exists so that the boundary (E0) and parity
   (E1) are proven before any data (E2) or privilege (E3) is added.

## 8. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library | toolchain of the gateway's image; no new module | The executor process, the socket and the signature checks | `govulncheck` before any slice; no new dependency is intended (CLAUDE.md section 2: minimize dependencies) |
| `p2psandbox` image or a new minimal image | pinned by digest | The sandbox unit and its confinement (Landlock, caps, non-root, no network) | Trivy or Grype before release; the image is the runner's existing one if reused |
| Container runtime (Docker or Podman) or a native Windows helper | the project's existing stack | Runs the unit on the gateway host | Same scan as the runner; no new runtime |
| `deploy/toolkits/*.json` manifests | existing registry format | The pinned tool list and digests | Same registry check as ADR-019 |

No new third-party Go module is planned for the first slices; if a slice needs one, it is added with a digest pin,
a licence check and a `govulncheck` entry in this table.

## 9. Limitations and known risks

- **Not built.** This page is design only; R-023 stays 📄 and no code or test exists for an executor.
- **A compromised gateway is not defended against.** The executor bounds what a compromised gateway can run
  (pinned tools, fixed argv, no network), but the gateway is the trust anchor and can sign jobs. That is
  accepted and stated, not hidden.
- **The copy hop.** Read-only tools that need project files now depend on the node for the files and add a
  staging copy on the gateway host, briefly, with a digest check. That is a new place where project data lives
  and a new failure mode (stale copy, withheld file) to operate.
- **No internet.** A unit with no network cannot run a tool that needs the web; those stay on a node through the
  egress proxy or become a separate gateway proxy tool with its own policy, which this page does not design.
- **Windows.** Until the runner's Windows helper or VM is reused, the executor is Linux-only and
  `GATEWAY_EXEC_GATEWAY` refuses to run on Windows (fail closed), so the "with Windows" release stays unaffected.
- **Latency and cost.** One extra hop and a staging copy for file tools. A tool that today returns in
  microseconds may take longer; measure before enabling anything by default.
- **Scope.** The executor does not make the gateway compliant, and it does not replace the sandbox runner or
  the node's isolation. It bounds the impact of a tool-handler bug. Formal compliance needs an assessment.

## 10. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Job refused `not_offered` | The tool is not in the pinned manifest, or the gateway registry and the manifest disagree | Check the manifest digest and `GET /v1/toolkits`; re-pin both |
| Job refused `foreign_peer` | Another user or process reached the socket | Fix the socket ownership/mode; only the gateway user should be able to open it |
| Job refused `bad_signature` or `replayed` | A stale, forged or reused job id | Check the gateway clock and the executor's replay cache; never reuse a job id |
| `staging_missing` or `digest_mismatch` | The copy changed, the node withheld a file, or the staging cleanup ran early | Re-materialize the copy; the job fails closed by design |
| `busy` | The executor is running one job | Wait, or run a second executor for throughput; do not raise the per-job caps |
| Limits hit (output, memory, time) | The tool produced more than the cap or ran past its deadline | Reduce the tool's output or the deadline; a killed job is a normal result, not a gateway error |
| Executor not started | The image is not pulled, the digest is wrong, or the start-up check failed | Check the gateway log for the start-up line; fix the image pin and start again |

## 11. Test evidence

None new — no code was written, so no test was run and nothing is archived. The page is a design record. To
write it the gateway code was re-read, not changed: the runner table (`tool_registry.go`), `edit_lint.go`,
`runSandboxTool` (`node_workspace_sandbox.go`), `composeCommand` (`compose_test_tools.go`), `netCommand`
(`net_tools.go`), `tool_host.go` (`GATEWAY_TOOL_HOST`), `gateway_sandbox.go` (`GATEWAY_SANDBOX=local`) and the
`p2psandbox` confinement in `docs/features/sandbox-runner.md` section 3. R-023 stays 📄 and cites this page
plus the open items; HistoryTest: not applicable (no run).

**Decision record proposed:** ADR-064, "A separately sandboxed gateway tool executor", recording the choice in
section 3 (gateway-signed jobs to a separate sandbox, fixed argv from a pinned manifest, `GATEWAY_EXEC_GATEWAY`
separate from `GATEWAY_EXEC`), the build order and the accepted limit that a compromised gateway is not
defended against. It is Proposed until E0 is built.