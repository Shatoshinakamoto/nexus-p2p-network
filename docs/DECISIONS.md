# P2P-AI — Architecture Decisions

The one list of architecture decision records (ADRs) for the whole repository. Until 2026-11-08 there were two
copies, `distributed-ai-model-network/docs/DECISIONS.md` and `p2p-ai-model-network/docs/DECISIONS.md`. ADR-001 to
ADR-010 were the same in both. ADR-011 to ADR-013 had the same numbers but different decisions, and ADR-014 was in
only one of them. They are merged here:

| Here | Was in `distributed-ai-model-network` | Was in `p2p-ai-model-network` |
|---|---|---|
| ADR-001 to ADR-010 | same | same (ADR-009 had the older NVIDIA-only wording) |
| ADR-011 C++ runtime and data plane first | ADR-011 | part of ADR-011 "Languages chosen per subsystem" |
| ADR-012 Two projects, languages per subsystem | ADR-012 | ADR-011 and ADR-012, merged |
| ADR-013 Fail-closed verification until real crypto is wired | ADR-013 | none |
| ADR-014 Public API is Ollama-compatible | none | ADR-014 |
| ADR-015 Compression is optional, never needed for correctness | none (cited in code, never written down) | none (cited in code, never written down) |
| ADR-016 Request and model distribution before distributed execution | none | ADR-013 (renumbered) |

Code comments that cite ADR-012 or ADR-013 (in `P2P-AI-Distributed/CPP/runtime`, then `distributed-ai-model-network/runtime`) use the numbering of the
first column, so their meaning did not change. `runtime/include/p2pgpu/compression.hpp` (and the removed legacy
gateway's compression config) cited an "ADR-015" for optional compression that was in neither file; it is written down
below with that number, so the comment stays correct. Add new decisions at the end with the next number; do not reuse a
number. Status changes are dated.

## ADR-001 — Gateway Is Control Plane Only

Status: Accepted

The gateway coordinates peers, scheduling, model placement, sessions, and policy. It must not relay tensor/activation payloads during normal distributed execution.

Reason:
- avoids gateway bandwidth bottleneck
- improves scalability
- separates trust/control from high-volume data
- permits direct worker-to-worker transport

## ADR-002 — Pipeline Parallelism First

Status: Accepted

The first true distributed execution mode is pipeline parallelism.

Reason:
- lower communication frequency than tensor parallelism
- easier to implement
- better fit for ordinary LANs
- provides a concrete proof that one model can span multiple machines

Tensor parallelism remains a planned capability.

## ADR-003 — Backend-Neutral Runtime

Status: Accepted

Protocol and runtime abstractions must not depend on Ollama or llama.cpp.

Initial backend may be llama.cpp/GGML.

Reason:
- allows CUDA, ROCm, CPU, and future accelerators
- prevents protocol lock-in
- keeps project differentiator focused on distributed execution

## ADR-004 — No Arbitrary Remote Execution

Status: Accepted

Workers expose typed operations such as model loading, tensor allocation, graph execution, transfer, cancellation, and health reporting. They do not expose shell or arbitrary command execution.

Reason:
- limits attack surface
- protects contributor machines
- makes authorization enforceable

## ADR-005 — Model Identity Uses Cryptographic Digest

Status: Accepted

Human-readable model names are metadata. Cryptographic digests are integrity identifiers.

Reason:
- prevents silent model substitution
- enables content-addressed caching
- supports reproducible execution plans

## ADR-006 — Worker Enforces Local Policy

Status: Accepted

A gateway instruction is not sufficient authorization. The worker independently validates identity, signed plan, model digest, device assignment, session authorization, and local resource policy.

Reason:
- prevents a compromised gateway from becoming unrestricted root authority over every worker.

## ADR-007 — Initial Failure Recovery Is Abort + Reschedule

Status: Accepted

The first runtime does not attempt transparent mid-generation worker replacement. A failed session is safely terminated and may be rescheduled.

Reason:
- substantially simpler correctness model
- checkpointed distributed KV recovery is deferred until the basic runtime is proven.

## ADR-008 — Control/Data Plane Separation

Status: Accepted

Control messages and tensor/activation data use logically separate channels and responsibilities.

Reason:
- protects tensor throughput from control traffic
- simplifies observability
- enables future high-performance transports

## ADR-009 — Initial Hardware Target

Status: Accepted

First physical prototype targets Linux + a GPU (NVIDIA CUDA or AMD ROCm/HIP; Vulkan is the portable path, e.g. AMD on Windows) + two machines + one GPU per machine. The ComputeBackend plan is CPU, CUDA, ROCm/HIP, Vulkan, Metal (`BackendKind`); nothing is vendor-gated. Ollama already supports ROCm/Vulkan.

Reason:
- reduces platform complexity while proving the distributed architecture.

## ADR-010 — Existing Native Inference Backend First

Status: Accepted

Use an established inference backend for GPU math/model execution rather than initially implementing transformer kernels from scratch.

Reason:
- distributed runtime is the project's novel component
- avoids duplicating mature GPU kernel and quantization work

## ADR-011 — C++ Runtime and Data Plane First

Status: Accepted (supersedes the earlier "Java is the primary control/runtime language" working assumption)

The worker/runtime contract for sharded inference is built in C++20 first; the control plane follows once the worker
contract is known.

Reason:
- native GPU ecosystems (CUDA, llama.cpp/GGML, NCCL) are C/C++
- avoids JNI/FFM friction

## ADR-012 — Two Projects, Languages Per Subsystem

Status: Accepted. Layout updated 2026-11-08 (see below).

The work splits into a data plane (the C++ sharded runtime in `P2P-AI-Distributed/CPP`, and the compute-supplier
nodes) and a control plane (gateways, web, protocol). Each folder owns its language and toolchain. The execution-plan
schema is owned by the runtime; the control protocol carries it.

Languages as first chosen: Protobuf for the control protocol; Go for the gateway, worker, CLI and Ollama integration;
C++ for native inference adapters and the runtime; TypeScript and React for the web app; Python only for tooling and
benchmarks; Rust only if later justified by tests. Reason: Ollama is Go plus native C/C++, GPU ecosystems are native,
and a clean Go/C++ boundary is preferred over JNI/FFM.

Update 2026-11-08: the control plane now lives in `P2P-AI-Gateways/` (Go is the reference gateway; Python,
TypeScript and Rust gateways follow the same `SPEC.md`) and the nodes in `P2P-AI-Nodes/` (Python, Go, Rust,
TypeScript, C++), following the `<Project>/<Language>/` convention. The web app moved from `p2p-ai-model-network/web`
to `P2P-AI-Web/TypeScript` on 2026-11-08; the gateways sign execution plans in the format the C++ runtime verifies.

## ADR-013 — Fail-Closed Verification Until Real Crypto Is Wired

Status: Accepted. Updated 2026-11-08: real crypto is wired.

No hand-rolled cryptography. Until a vetted signature library is wired in, `DenyAllVerifier` rejects every plan, and
the test-only verifier is labeled INSECURE — DEV ONLY.

Update 2026-11-08: `Ed25519Verifier` (libsodium) verifies execution plans and stage messages, and `MtlsTransport`
(OpenSSL, TLS 1.3, POSIX only) authenticates and encrypts worker-to-worker traffic. Both are enabled by
configuration. The stage worker refuses to start without a valid trust file and a pinned key for each trusted
gateway (exit 2), so it still fails closed. `DenyAllVerifier` and `PlainTcpTransport` remain, the latter labeled
INSECURE — DEV ONLY.

## ADR-014 — Public API Is Ollama-Compatible; Do Not Fork Ollama Initially

Status: Accepted

Wrap and integrate Ollama first; consider a fork only after the protocol stabilizes. The gateways expose Ollama- and
OpenAI-compatible APIs.

## ADR-015 — Compression Is Optional and Configurable

Status: Accepted (recorded 2026-11-08; the decision was already cited in `runtime/include/p2pgpu/compression.hpp`)

Compression of prompts, attachments and activations is optional and set by configuration. It must never be needed for
correctness: the uncompressed path always works, and a peer that does not support a format gets uncompressed data.
Compressed data is identified by digest, not by name (ADR-005), and decompression is bounded to stop decompression
bombs (CWE-409, CWE-770). Today the gateways gzip node request bodies above `GATEWAY_COMPRESS_MIN_BYTES` when the node
accepts gzip, and the C++ runtime ships only the `NoCompression` passthrough ([features/compression.md](features/compression.md)).

## ADR-016 — Build Request and Model Distribution Before Distributed Model Execution

Status: Accepted (was ADR-013 in `p2p-ai-model-network/docs/DECISIONS.md`)

The network must be useful even if cross-machine tensor execution never becomes practical (design PDF section 27):
routing whole requests to nodes that each run a full model comes first, sharded inference second.

## ADR-017 — NodeBridge Lifecycle: Retire It From Deployments

* **Status:** Accepted, option A (2026-11-08), by the project's default rule: the maintainer was asked and option A applies until they choose otherwise. Changing it means updating this ADR.
* **Update 2026-11-17:** points 3 and 4 are superseded by [ADR-031](#adr-031--ship-the-go-gateway-only-retire-the-python-typescript-and-rust-gateways-and-nodebridge): the Python, TypeScript and Rust gateways and NodeBridge were removed; the Go gateway is the only gateway.
* **Deciders:** the maintainer
* **Sources:** NEXT_TODO P1.4 ("versioned protocol ownership ADR") and 8.1, `docs/MASTER-TODO.md` section 1, `P2P-AI-Gateways/NodeBridge/README.md`

### Context

Nodes speak NODE-SPEC (`P2P-AI-Nodes/spec/NODE-SPEC.md`): they call out to `/v1/node/{hello,auth,capabilities,heartbeat,events,command_result}` and run only Ed25519-signed jobs. The gateways speak the older gateway contract (`P2P-AI-Gateways/SPEC.md`: `/v1/nodes/register|heartbeat`, with the gateway calling `<endpoint>/api/chat` under HMAC).

**NodeBridge** (`P2P-AI-Gateways/NodeBridge`, about 520 lines of Python) translates between the two. Since 2026-11-07 the **Go gateway** does the same job in process on its node port (`GATEWAY_NODE_LISTEN`, about 1,000 lines in `node_attach.go` plus 400 for approval), and no Compose file starts NodeBridge any more. Since 2026-11-08 the Go gateway also has node approval, and since this change it has a public Compose file with TLS on the node port.

The other three gateways (Python, TypeScript, Rust, together about 5,400 lines) still have no node port, so they reach nodes only through NodeBridge. Today NodeBridge is used only by the host test matrix (`scripts/e2e-matrix.*`, `scripts/e2e_tiers.py`).

NodeBridge as it stands has gaps the Go gateway does not: no TLS (its README says to put a reverse proxy in front), no per-IP hello rate limit, in-memory single process, no node approval, and it labels a normal Ollama worker in a way that can be mistaken for a sharded runtime worker (NEXT_TODO P1.4).

### Options

| | A. Retire NodeBridge from deployments (freeze, test-only, then delete) | B. Port node attachment to Python, TypeScript and Rust, then delete NodeBridge | C. Keep NodeBridge as a supported service |
|---|---|---|---|
| Work now | Small: mark it frozen and test-only, keep the matrix running | Large: about 1,400 lines of Go behaviour (attach, signing, approval, bounds) per language, three times, plus tests | Large: TLS, rate limits, approval, replicas, all in the bridge |
| Production surface | One gateway (Go) and no extra network service | Four gateways to secure and keep equal | Go gateway plus a second network service to secure and operate |
| Risk | The other gateways cannot serve real nodes until ported | Drift between four implementations of a security boundary | Two code paths for the same boundary (Go in process, bridge) |
| Fits the language plan | Yes: ports wait for the shared conformance suite (golden frames, signed plans) | Only once that suite exists | Works against it |

### Decision: A

1. The **Go gateway is the only production gateway** for node attachment. Every Compose file, the public gateway file and the peer-node installer target it.
2. **NodeBridge is frozen and test-only.** No new features; security fixes only. It must never be exposed beyond loopback or a private test network, and no deployment document may describe it as a way to run a gateway.
3. The Python, TypeScript and Rust gateways stay **reference implementations** for the API until each gets built-in attachment that passes the shared conformance suite (`docs/language-roadmap.md`: golden NODE-SPEC frames, signature vectors, approval and bounds tests). A port is a normal feature per language, in any order.
4. **NodeBridge is deleted** when no test needs it: either all three gateways attach natively, or the host matrix drops the non-Go gateways for node traffic.

### Consequences

* Security work on node attachment (TLS, approval, replicas, attestation) is done once, in Go.
* `scripts/e2e-matrix.*` keeps exercising NodeBridge with the Python, TypeScript and Rust gateways on loopback, so the protocol stays covered across languages until the ports land.
* The NodeBridge README already says "legacy adapter"; it gains a pointer to this ADR. P1.4's "NodeBridge horizontal-scaling strategy" and "bridge TLS/mTLS" items become void under A (they apply to the Go node port instead: [features/gateway-replicas.md](features/gateway-replicas.md), [configuration/gateway-compose.md](configuration/gateway-compose.md)).
* If the maintainer picks B or C instead, this ADR is updated and the work is added to `docs/MASTER-TODO.md` section 1.

### Security notes

Option A shrinks the attack surface (NIST SP 800-53 CM-7, SA-8 least functionality and secure design) and keeps one implementation of an authentication boundary (CWE-287/CWE-306 risks are reviewed once). It does not by itself make any gateway compliant with a standard.

## ADR-018 — Keep Node's Built-In `node:sqlite` for the Web App's Single-Node Store

Status: Accepted (2026-11-08). Recorded as an accepted risk in [SECURITY-LOG.md](SECURITY-LOG.md). It was written
as "ADR-015" and then "ADR-017" on the web branch; both numbers were taken on `main` first (compression and
NodeBridge), so it is ADR-018.

Context: `P2P-AI-Web/TypeScript/src/lib/db.ts` uses `node:sqlite` (`DatabaseSync`). It was flagged as
"experimental" when the app ran on Node 22. The runtime image now runs Node 26.13.0 (digest-pinned `node:26-alpine`),
where the module loads without an experimental warning (checked 2026-11-08 in the web image, SQLite 3.54.0). Upstream
PR nodejs/node#61262, "sqlite: mark as release candidate", moves it to stability 1.2 (release candidate). The exact
stability line in the v26 docs was not checked, because nodejs.org blocked the fetch.

Options:
1. Keep `node:sqlite`. No native addon, no extra supply chain, patched together with Node.
2. `better-sqlite3`: mature, but a native addon (prebuilt binaries or a compiler toolchain in the image build, one more
   package to track for CVEs). It gives no feature the app needs.
3. PostgreSQL (`deploy/postgres/schema.sql`, moved from `p2p-ai-model-network/database/` on 2026-11-12): needed only for several web replicas; adds a service to
   run and secure.

Decision: option 1. Constraints that keep the risk small:
- All SQL goes through `db.ts` (`all`/`get`/`run` with bound parameters, CWE-89), so a later swap touches one file.
- The Node major is pinned by the image digest and the CI web job runs the same major (26).
- Uses only the stable core API (`DatabaseSync`, `prepare`, `exec`); none of the `statement.set*` methods that upstream
  discussed removing.

Revisit when: a Node release changes the `node:sqlite` API, more than one web instance is needed (then PostgreSQL), or
SQLite needs encryption at rest beyond the volume (then the store, not the driver, changes).

## ADR-019 — Prebundled Developer MCP Toolkits: One Registry, Gateway-Mediated Model Access

* **Status:** Accepted 2026-11-09 on the recommended options by the project's default rule (the maintainer asked for the capability on 2026-11-09 and was shown this record; a different choice means updating this ADR).
* **Deciders:** the maintainer; thread "Prebundle dev MCP tools and context pooling", with the "Build platform roadmap phases 2 to 7" and "Build file uploads, workspaces and MCP" threads
* **Sources:** maintainer request 2026-11-09 ("prebundling all the needed MCP tools for development: debugging, programming, executing, testing; prebundled common languages and toolchains; Ollama models can directly interact with the MCP tools"); [platform-roadmap.md](platform-roadmap.md) sections 5 and 7; [features/files-workspaces-agents-mcp-design.md](features/files-workspaces-agents-mcp-design.md) D9 to D11; [MASTER-TODO.md](MASTER-TODO.md) sections 4 and 11

### Context

What exists on 2026-11-09:

- One MCP toolkit, `fs-workspace` (eleven file tools), embedded in the Go node and run in a supervised Node.js process; the Go gateway holds a hard-coded tool table for it (`node_workspace_tools.go`, kind `host`). A second kind, `sandbox`, is reserved with no runner.
- Agent runs ([features/agent-runs.md](features/agent-runs.md)) are the only way a model reaches tools: the gateway asks the model on a node, checks each proposed call against the run's policy, runs it on the project's node copy, and feeds the result back. Write tools wait for an approval of the run's key. The remote MCP endpoint ([features/remote-mcp-endpoint.md](features/remote-mcp-endpoint.md)) gives outside MCP clients the same tools. Both accept `host` tools only.
- The capability record ([features/peer-capabilities.md](features/peer-capabilities.md)) carries one optional `mcp_toolkit {name, version}`, written by `deploy/probe-platform.sh` from `P2P_NODE_MCP_TOOLKIT`.
- The `dev-core` sandbox images ([features/dev-images.md](features/dev-images.md)) bundle toolchains (Python, Node.js, GCC, make, git, pytest) for the sandbox runner ([features/sandbox-runner.md](features/sandbox-runner.md)), but no MCP servers. Phase 5 (`exec-sandbox`: run a command or the tests in the sandbox as tools) is being built by the platform-roadmap thread on the sandbox runner.
- Standing rules: no arbitrary remote execution (ADR-004), fail closed (ADR-013), nodes are contributor machines and never a policy decision point, writes need approvals (D9), minimal dependencies (CLAUDE.md section 2).

The request has three parts: (1) every tool of the development loop (read and change files, run and debug, test, inspect) prebundled and versioned, (2) the common languages and toolchains prebundled, (3) the Ollama models that run on nodes able to call those tools.

### Options for "models call the tools directly"

| | A. Gateway-mediated loop (today's agent runs) for every toolkit, plus an inline form in chat completions | B. Node-local loop: one signed `run_agent` command, the node runs model and tools itself and enforces the policy | C. Model-side MCP client on the node (Ollama or a sidecar connects to the MCP servers) |
|---|---|---|---|
| Where policy and approvals are enforced | The gateway, where keys, project roles, trust levels, quotas and approvals live | The contributor's node (a compromised or dishonest node runs any tool with the user's files) | The node; no approval step is possible before a call |
| Round trips | One heartbeat per tool call (0-5 s), as today | None per call | None per call |
| Works with every node language | Yes (the loop is in the gateway) | Needs the loop in five node implementations | Needs an MCP client per node language, or one in Ollama |
| Fits ADR-004 / fail-closed | Yes | No: the signed command would have to describe a policy the gateway cannot check was followed (CWE-602, client-side enforcement) | No |
| Evidence and audit | Every call is an event on the gateway | Node-reported only | None |

### Decision

1. **Option A.** The gateway-mediated loop stays the only way a model reaches a tool. "Directly" means: any toolkit the gateway registers is callable by the model in an agent run, and (slice T3) in a normal chat completion for read-only tools, so Ollama-compatible clients and the web app get tools without a separate agent API. B and C are rejected for the trust reasons in the table. Latency is addressed later by scheduling the model and the project copy on the same node (a scheduler hint, not a boundary change).
2. **One toolkit registry.** Every toolkit has one manifest, `deploy/toolkits/<name>.json` ([files/mcp-toolkits.md](files/mcp-toolkits.md)): name, version, kind (`host` runs in the node's MCP host, `sandbox` runs as a signed `run_job` on the sandbox runner, `gateway` runs in the gateway process and touches no node), the pinned tool-manifest digest for host toolkits, the tools with their access class, and which image presets bundle it. The gateway's Go tool table must equal the registry (a test fails otherwise), so a toolkit cannot appear in one place and not the other. Toolkits are prebundled or absent: there is no install at run time (ASVS V1.14, SLSA).
3. **Access classes decide the policy, not the kind.** `read` tools run at once for any project member; `write` tools need the editor role and an approval of the run's key (unchanged, D9/E2); `exec` tools (sandbox kind) are defined by the exec-sandbox work and are refused in agent runs until that policy exists. A toolkit kind registers a runner in `toolRunners` from its own file; agent runs and the MCP endpoint accept any kind that has a runner and whose tools have a defined class. The `gateway` kind ships read tools only in version 1.
4. **Capability record.** `mcp_toolkits: [{name, version}]` (at most 16) joins the record; `mcp_toolkit` stays accepted as its first entry. `probe-platform.sh` reads `P2P_NODE_MCP_TOOLKITS` (`name:version,...`). A `requirements.mcp_toolkit` matches any listed toolkit. `GET /v1/toolkits` lists the gateway's toolkits and tools, so clients learn names, classes and schemas from the gateway, never from a node.
5. **Prebundled toolchains** stay the `dev-core` family of sandbox images (platform roadmap phases 4 and 5, platform thread): the registry's `images` field records which preset ships which toolkit, and a runner image writes `mcp_toolkits` into its record.

Slices and owners:

| Slice | Content | Owner |
|---|---|---|
| T1 | Registry manifests and the table check; `mcp_toolkits` in the record and the probe; `GET /v1/toolkits`; the `gateway` kind (constant, runner registration, read caps); agent runs and the MCP endpoint accept `host` and `gateway` tools | this thread |
| T2 | The `sandbox` kind: `exec-sandbox` (`run_command`, `run_tests`) and `git` (`git_status`, `git_diff`, `git_log`) as signed `run_job` steps on the project copy's node, the runner for the kind, the `exec` class gated by `GATEWAY_EXEC`; listed in the registry | platform-roadmap thread (its exec-tools branch) |
| T3 | Inline tool use: `POST /v1/chat/completions` and `/api/chat` with `p2p: {project_id, tools, max_steps}` run a bounded loop (read tools only, at most 8 steps, same budgets) and answer as a normal completion | this thread |
| T4 | `test-runner` (run the project's tests with a structured report; rerun failures with tracebacks, the "debugging" part), `lang-tools` (lint, format, type-check) and `git_commit` (in the copy; no credentials) as sandbox-kind toolkits | this thread, after T2 |

### Consequences

- One policy engine for every toolkit; adding a toolkit is a manifest, a runner and tests, not a new trust boundary.
- A model's tool call still costs a heartbeat round trip. Co-locating the model and the copy is a later scheduler change.
- The other node languages gain toolkits when they gain the MCP host or the sandbox runner; the registry and the gateway side do not change for that.
- The context pool (ADR-020) is the first `gateway`-kind toolkit.

### Security notes

ADR-004 and ADR-013 hold: nothing a node reports can widen what a model may do; the gateway's table decides a tool's class (NIST SP 800-53 AC-3, AC-6; CWE-862, CWE-863). Policy stays server-side (CWE-602). Tool results stay marked untrusted (OWASP LLM01) and tool calls are proposals (OWASP LLM06). Toolkit manifests are pinned by digest and shipped inside signed images (NIST SP 800-161, SLSA). None of this makes a deployment compliant with a standard by itself; that needs an assessment.

## ADR-020 — Context Pool: A Persistent, Project-Scoped Store of Chunks, Indexes and Tiered Summaries on the Gateway

* **Status:** Accepted 2026-11-09 on the recommended options by the project's default rule (as ADR-019).
* **Deciders:** the maintainer; thread "Prebundle dev MCP tools and context pooling", with the "Build file uploads, workspaces and MCP" thread
* **Sources:** maintainer request 2026-11-09 ("capable context pooling for dynamic, growing projects that may require a lot of context to fully process and comprehend"); [features/agent-runs.md](features/agent-runs.md) limits; [features/projects-and-workspaces.md](features/projects-and-workspaces.md); [features/text-extraction-and-search.md](features/text-extraction-and-search.md); [features/gateway-api-routes.md](features/gateway-api-routes.md) section 6 (embeddings)

### Context

A model working on a project sees at most `GATEWAY_CONTEXT_BUDGET_TOKENS` (and 2 MiB) of conversation, 48 KiB per tool result and 32 steps. A project of a few hundred files cannot be read in one run, and every run starts from nothing: what one run learned about the project is gone when the next starts. The project's files are versioned on the gateway (manifest path, file id, SHA-256), so the gateway knows exactly what changed between versions. Embeddings exist as an API but only HTTP-registered nodes and the gateway's local Ollama serve them; attached NODE-SPEC nodes have no embed command yet (MASTER-TODO section 3). Text extraction for Office documents lives in the node's toolkit, not on the gateway.

### Options

| | A. Node-side: a toolkit on the project copy indexes and summarizes | B. Gateway-side package over the project's own blobs, persisted per project | C. An external vector database or indexing service |
|---|---|---|---|
| Persistence across runs and context windows | Weak: copies move between nodes and are dropped (`copy_stale`) | Strong: keyed by file digest under the gateway's data folder, survives restarts, shared by every run and member | Strong |
| Needs a model | Summaries need model calls the node cannot route for itself | Through the gateway's own chat and embeddings paths, billed to the caller's key, at the caller's trust level | Yes, plus its own |
| New dependency or service | No | No (standard library) | Yes (against CLAUDE.md section 2 and D1) |
| Where project text goes | Stays on the node that already has the copy | Stays on the gateway that already stores the files | A third place to protect and delete |
| Deletion guarantee (H1) | Per copy | One folder per project, removed with the project and with a key purge | Another system to purge |

### Decision: B

1. **Storage.** `GATEWAY_WORKSPACE_DIR/context-pool/<project id>/` (folder 0700, files 0600): per file digest a chunk file with the chunks and their lexical postings, an index of path to digest and state for the current version, per-file summaries, a tree of folder and project summaries, and optional embedding vectors. Everything is keyed by the file's SHA-256, so a new project version processes only the files that changed, and snapshots share entries. Data is derived from the project's files and has the same sensitivity; project roles apply to every read.
2. **Chunking.** Version 1 indexes text files (valid UTF-8, at most 1 MiB, text media types or known source extensions) into line-aligned chunks of about 1,200 estimated tokens with a small overlap, split at blank lines and definition starts when possible. Chunk ids are `<sha256>:<n>`, and every chunk knows its path and line range, so a hit can be reopened with `read_file`. Documents (docx, xlsx, ...) are added later through `extract_text` on a node copy; they are not parsed on the gateway.
3. **Retrieval.** Lexical BM25 over a tokenizer that splits identifiers (camelCase, snake_case, dots) is always available and needs no model. Dense retrieval is optional: with `GATEWAY_CONTEXT_POOL_EMBED_MODEL` set and a node that serves it, chunks and queries are embedded through the embeddings path, and ranks are fused (reciprocal rank fusion). When embeddings are unavailable the pool answers with lexical results and says so (`retrieval: "lexical"`); it never fails a search because a model is missing.
4. **Summary tiers.** Tier 0, the outline, is deterministic (tree, sizes, languages, definitions found by simple patterns) and never calls a model. Tier 1 summarizes each file from its chunks, tier 2 each folder from its children, tier 3 the project, by model calls through the chat path (`GATEWAY_CONTEXT_POOL_SUMMARY_MODEL`, or a model named in the build request that the key may use). Each summary records its source digests, model, trust level and time and is marked untrusted. A summary whose sources changed is `stale` and is rebuilt on the next build; the outline is rebuilt at once.
5. **Builds.** `POST /v1/projects/{id}/context/build` (editor) starts one background build per project at a time, cancellable, with caps (files, bytes, chunks, model calls and wall time per build) and the caller's rate limit, quota and concurrency slots on every model and embedding call. `GET .../context` shows the state. Builds are off unless `GATEWAY_CONTEXT_POOL` is set.
6. **Exposure.** Four read tools of the `gateway` kind (ADR-019), callable by viewers through the tool route, agent runs and the remote MCP endpoint: `context_search` (query to ranked chunks with path, lines, score and snippet), `context_outline`, `context_summary` (a path, or the project) and `context_chunk` (a chunk id to its text). `POST .../context/search` offers the search to plain clients. Results pass through the same caps and are marked untrusted like every tool result. An agent run may ask for `context: {"pool": "auto"}`: the gateway then runs `context_search` with the user's last message before the first step and adds the hits as a tool call and tool message, marked untrusted, never as a system message.
7. **Trust levels.** Index and chunks involve no model, so they carry no level. Summaries are built at the level of the key that started the build and record it; a caller whose required level is stricter than a summary's is not shown it (it reads as stale, and a build at the stricter level replaces it). Embedding and summary calls go only to nodes at or above the builder's level (no fallback).
8. **Deletion.** Project deletion and the purge of a key's data remove the project's pool folder, next to the existing node-copy clean-up (H1 guarantee). Retention follows the project.

**Implementation slices (2026-11-09).** Slice 1 (lexical): points 1, 2, the lexical part of 3, tier 0 of 4, 5 (builds without model calls), 6 (three tools: `context_search`, `context_outline`, `context_chunk`, and the search route), 8; documented in [features/context-pool.md](features/context-pool.md). Slice 2a (2026-11-09): file and project summaries with `context_summary` and trust levels of summaries (point 7; the folder tier is not built). Still open: embeddings (they need an embed command on attached nodes) and the `context: {"pool": "auto"}` run option.

Not in version 1: document parsing on the gateway, cross-project pools, memory of past conversations (a later record), per-blob encryption beyond the volume, and sharing the pool between gateway replicas (it is per replica like files, D1).

### Consequences

- A run can ask "where is X handled" and get the right 5 chunks of a 2,000-file project within its budget, and the project's outline and summaries are the same for every run and member until files change.
- Builds cost model calls, so they are explicit, bounded and billed to the key that starts them; the lexical tier costs nothing but disk.
- Attached nodes cannot serve embeddings until NODE-SPEC gains an embed command (MASTER-TODO section 3); until then dense retrieval needs the gateway's local Ollama or an HTTP node, and the pool works lexically everywhere.

### Security notes

Project roles on every call and every build (NIST SP 800-53 AC-3; OWASP API1), summaries and hits marked untrusted and the summarization prompt told to describe, never to follow, file content (OWASP LLM01), trust levels on model calls with no fallback (AC-4, SC-24), caps on every count and size (CWE-400, CWE-770, SC-5), paths only from the project manifest (CWE-22), logs without content (AU-3, CWE-532), derived data deleted with its source (SI-12). The summaries are model output and can be wrong; the chunks are the ground truth and every summary names its sources. This is not a compliance claim.

## ADR-021 — Decentralized Discovery, Public Network Access and the `decentralized/` Project

* **Status:** Accepted 2026-11-09 on the recommended options by the project's default rule (as ADR-019 and ADR-020). Design only; nothing is built.
* **Deciders:** the maintainer; thread "Design decentralized discovery and public frontend"
* **Sources:** maintainer request 2026-11-09; [features/decentralized-network-design.md](features/decentralized-network-design.md); federation design (PRs #109, #111, #113); [public-network.md](public-network.md).

### Context

Gateways and nodes are connected by hand. The maintainer wants opt-in discovery (nodes find the best-latency gateway and
connect), opt-in public network access (a request may run on another discovered gateway, and nodes may refuse to serve
such requests), and a separate `decentralized/` project with a mobile-friendly React front end and a TypeScript gateway
with project memory and an admin view across gateways.

### Options (discovery)

| | A. Central directory | B. Signed advertisements, several operator-chosen directories, gossip later | C. DHT |
|---|---|---|---|
| Spoofing | directory can lie | directory cannot forge (signatures), can only hide | Sybil and eclipse exposure, signed records |
| Control | single | none | none |
| New dependency | none | none | large |

### Decision

* Option B. Advertisements are Ed25519-signed with the gateway key, carry a sequence number and a 24 hour maximum
  lifetime, and contain no user or node data. No hard-coded directory.
* Latency is measured by the node with a signed, nonce-based probe and never taken from the advertisement.
* Discovery never confers trust: a node attached through discovery is `public` at that gateway until an admin raises it.
  Nodes never receive tokens from a directory.
* Public network access is split into `offer` and `consume`, both off by default, built on the federation member
  protocol. A node serves public-network requests only with `serve_public_network: true` (default false); the gateway
  filters by it (a restriction a node may request) and signs an `origin` field the node also checks. Public requests
  need a key with `min_trust: public`, never carry project content, and are never forwarded twice.
* `decentralized/` is a new top-level folder (gateway and directory in TypeScript, React web app, shared protocol
  vectors). Its gateway is a new server that must pass the existing conformance suite for the routes it claims; the
  context pool is ported with format compatibility tests rather than reimplemented differently. The admin view shows
  full data only for the maintainer's own gateways and advertised or observed data for others.
* Coordinator gateways (model and cluster recommendations) come last and only recommend.

### Consequences

Phases and gates are in the design page, section 7. The large phases (public network, TypeScript gateway, web app)
wait for the maintainer's go. Open questions are in section 9 with a recommended answer applied meanwhile.

### Security notes

Threat model T1 to T14 in the design page; ASVS V2, V4, V5, V13, V14; NIST SC-5, SC-8, SC-12, SC-23, IA-3, AC-6; CWE-295, CWE-345, CWE-807, CWE-636, CWE-770, CWE-918.

## ADR-022 — Experimental Autopilot and Auto Improve: Missions With Owner-Written Acceptance Checks, Proposals Only, Off by Default

* **Status:** Accepted 2026-11-10 on the recommended options by the project's default rule (as ADR-019 to ADR-021). Design only; nothing is built.
* **Deciders:** the maintainer; thread "Design experimental autopilot and auto-improve"
* **Sources:** maintainer request 2026-11-10; [features/autopilot-and-auto-improve.md](features/autopilot-and-auto-improve.md); ADR-004, ADR-013, ADR-019, ADR-020; [features/agent-runs.md](features/agent-runs.md).

### Context

The maintainer wants (1) a network capable of whole development workflows, (2) an experimental **Autopilot** that keeps working a project until it is finished and testable, attaching logs, outputs and source, (3) an experimental **Auto Improve** that keeps brainstorming routes, features and third-party integrations, using local or public network resources through the gateway, and (4) toggles, status logs, tool calls and stats in both web frontends. Toolkit additions are owned by the "Prebundle dev MCP tools" thread.

### Decision

1. **A mission engine on the gateway**, built on agent runs, the orchestrator and the context pool. Policy stays on the gateway (ADR-004, CWE-602); the model and nodes are untrusted.
2. **Off by default at three levels** (gateway env, per-project owner toggle, explicit mission start) plus an admin kill switch; an unreadable setting means off.
3. **Autopilot is done only when the owner's acceptance checks pass**, run by the gateway in the sandbox; the model cannot edit or satisfy them. Completion produces a dossier (source digest, check logs, tool-ledger head hash, usage).
4. **Auto Improve produces proposals only.** It has no write or exec tools, sends a scope summary rather than file contents, and defaults to own/trusted nodes; `public` scope is a separate opt-in. Proposals are triaged by a person.
5. **Approvals are not delegated.** Writes and exec keep the per-call approval of the starting key; the engine has no approval power; no standing approvals in v1 (O1).
6. **Hard caps** (concurrency, tokens per day, cycles, wall time, minimum cycle interval) with defaults as limits; a mission re-checks key, role, switches and caps every step; after a restart missions come back paused.
7. **A hash-chained tool ledger** and shared tool-call stats are the dashboards' data, in the Go gateway's bundled web app and in the decentralized web app, through one API shape.
8. **Gateway-kind tools may include project-data writes (`task_update`) if they carry the `write` class and an approval** — a proposed change to ADR-019 rule 3 ("read tools only in version 1"), to be settled in slice X4 with the toolkit thread; until then the task board is written by the engine, not by the model.

### Consequences

Large background spend is possible but bounded; every change to a project still passes a person; a weak model can stall a mission but cannot widen its authority. The slice order and open questions are in the feature page, sections 10 and 11.

### Security notes

Threats T1 to T14 in the feature page. NIST AC-2, AC-3, AC-6, AU-9, CM-7, SC-5, SC-7, SI-7; OWASP LLM01, LLM02, LLM06; ASVS V5, V14; CWE-77, 117, 345, 770, 862, 918. No compliance is claimed.

## ADR-023 — Idle-Time Network Self-Training: Experience Sharing First, Local Adapters Behind an Evaluation Gate, No Cross-Operator Weight Exchange

* **Status:** Proposed 2026-11-11; accepted the same day by the maintainer's choice "safe parts only for now" (levels A and the idle measurement, slices S1 to S4, may be built; S5 stays design until asked; S6 is not proposed). Built: S1 (Go gateway experience store), S2a (Go node idle detection).
* **Deciders:** the maintainer; thread "Design idle-time network self-training"
* **Sources:** maintainer request 2026-11-11; [features/network-self-training.md](features/network-self-training.md); ADR-004, ADR-005, ADR-006, ADR-013, ADR-020, ADR-021, ADR-022; [public-network.md](public-network.md); [features/tool-capability-plan.md](features/tool-capability-plan.md) section 6.

### Context

The maintainer wants idle nodes of the decentralized network, when their operators opt in, to train in the background so the network's models learn each other's strategies and routes for particular languages and operating systems, using popular and efficient public methods, with equally efficient alternatives to training. The nodes are volunteer machines with 1B to 14B Ollama models; the measurements of 2026-11-11 show that examples and a tool shortlist already lift a 3B model from 73% to 90% on the tool scorecard. Cross-operator training is the textbook federated-learning setting, whose poisoning defences are known to be beaten by adaptive attacks, and the project's reputation and quarantine designs are not built.

### Decision

1. **Three levels, built in order: A experience sharing (no weights), B local adapters (weights on one operator's nodes), C cross-operator adapter exchange (not proposed).** "Strategies and routes" are carried by signed **experience records** (recipes, facts, route outcomes, antipatterns) produced by the gateway from its own event logs, never by a model directly; consumed as untrusted examples in prompts and as router data.
2. **Opt-in at every level, off by default, fails closed:** node `self_training` block (reported in capabilities and enforced before any handler, as `serve_public_network`), gateway `GATEWAY_SELF_TRAINING` and kinds, project `allow_training_data`; an admin kill switch.
3. **Idle is decided by the node** from its own signals (no jobs, CPU, RAM, GPU, time windows, battery, user input, daily budgets), and idle work is **preempted** within seconds by real work; the trainer is a separate killable process.
4. **The first idle job is measurement, not training:** scorecard and canaries per model digest and environment, scores trusted for routing only from `private` and `trusted` nodes.
5. **Records cross gateways only through the signed federation protocol** (`fed_experience`), accepted from `trusted` members by default, `public` refused until reputation exists. Records carry shapes and counts, never project text, prompts or secrets.
6. **Adapters (level B) never leave their operator in v1**, are trained only on projects that opted in plus distillation pairs, pass an evaluation gate re-run on a second trusted node, need operator approval, and become a new catalog digest before anything routes to them (ADR-005). Rollback is a catalog edit. The trainer is one sidecar container image with `cpu`, `cuda` and `rocm` backends (later `mlx`), chosen by the node from the devices it sees; CPU-only training is limited to small models with longer caps, a host Ollama with a GPU only serves the adapter, and a missing backend refuses the job rather than running it elsewhere (maintainer requirement 2026-11-11; feature page 2.4.1). Status 2026-11-11: the maintainer chose "safe parts only for now": level B stays design.
7. **Level C needs, before it is designed further:** robust aggregation, built reputation and quarantine, a verification scheme for contributions, a privacy mechanism and licence checks.

### Consequences

The network gains shared strategies and a learned router without any training toolchain, GPU requirement or new dependency; a node owner controls when and how much idle work runs. Real weight training stays local and gated, so no third-party weights reach users through this feature. The slice order, caps and open questions are in the feature page, sections 2.6, 9 and 10.

### Security notes

Threats T1 to T12 in the feature page. NIST AC-6, AU-2, AU-3, AU-12, CM-7, SC-5, SC-6, SC-28, SI-7, SR-3, SR-4; OWASP LLM01, LLM03 (training data poisoning), LLM06; CWE-20, 74, 200, 294, 345, 359, 400, 494, 636, 770, 778, 807. No compliance is claimed.

### Update 2026-11-11 (slice S3 as built)

Decision 5 is built on the Go gateway with two deliberate differences (feature page, section 2.1b). (a) Accepting records is off by default (`GATEWAY_EXPERIENCE_ACCEPT_TRUST=none`) instead of on for `trusted` members: receiving other operators' data is its own opt-in, and the hub relays only with `GATEWAY_FEDERATION_HUB_EXPERIENCE`. (b) Records are not signed one by one by the sending gateway: members hold no list of each other's keys, so the hub, which authenticated the sender's key for its session, stamps the origin and signs the relay command. A hub key can therefore place records in members that opted in; they are closed-shape data kept apart from a gateway's own records and read by nothing that acts. Per-record signatures become worth building together with a directory of member keys.

## ADR-024 — The Federation Hub Is the Public Network's Website; Hubs Nest, Clusters Group Members, Projects Are Placed by Pooled Power

* **Status:** Accepted 2026-11-12 by the maintainer's answers to the federation design's four questions. Design only; nothing in section 9 of the design is built.
* **Deciders:** the maintainer; threads "Build platform roadmap phases 2 to 7" (hub side) and "Design decentralized discovery and public frontend" (site).
* **Sources:** [features/federation-design.md](features/federation-design.md) sections 8 and 9; [features/network-map.md](features/network-map.md); ADR-021.

### Context

Federation v1 (slices 7a to 7d) gave independent gateways an opt-in, outbound link to a hub with a two-command allow-list. The design left four questions open: whether the hub is its own command, whether the first operator website is the admin GUI or a copy of the public web app, which member nodes serve federated work, and whether an official hub ships as a default. The maintainer answered them on 2026-11-12.

### Decision

1. **The hub goes hand in hand with the decentralized network** (a public network of usable models from free volunteers). It stays its own role, process and keys (`federation-hub`) and is deployed together with the decentralized site as **hub mode**.
2. **The decentralized web frontend is the Federation Hub**: the original website's layout, design and functions, with the hub views on top (members, clusters, project placement, a live network diagram) for a signed-in web admin. The browser never holds a hub key: the site's server reads the hub with a read-only `monitor` key and sends allow-listed admin calls only.
3. **Hubs nest** (a hub may be a member of a hub), bounded at depth 3, with a `hub_path` loop check; effective trust is the lowest level along the chain.
4. **Clusters** are admin-defined groups of members; volunteers who join openly land in one cluster.
5. **Projects are placed by pooled power**: a pure, deterministic function (weighted rendezvous hashing over `slots x reliability`, an equal share per active project, two to eight members each) gives a routing preference with fallback, never a hard move. Projects reach the hub only as HMAC pseudonyms.
6. **Federated work stays on `trusted` member nodes by default** (O3).
7. **No hub URL or key ships as a default** (O4, "it depends"); an official hub would be an opt-in preset.

### Consequences

The network can grow by adding hubs under hubs, and the site shows and manages it without gaining hub admin power in the browser. Placement needs only counts and reliability the hub already measures. Members and child hubs still self-report capacity, so placement and the gateway count are hints, labelled as such.

### Security notes

Least privilege for the site (monitor role, allow-listed writes, audit), data minimisation (project pseudonyms, counts only), fail-closed loop and depth checks (CWE-835, CWE-400), and trust that can only go down along a chain (NIST AC-4, CWE-807).

## ADR-025 — Release Shape: One Volunteer Docker Setup With Host Ollama First, and One Universal Rust + TypeScript Desktop App

* **Status:** Accepted 2026-11-15 by the maintainer's answers to four questions. Plan only; nothing is built yet.
* **Deciders:** the maintainer; thread "Restructure around one volunteer Docker setup and desktop app".
* **Sources:** [restructure/README.md](restructure/README.md), [restructure/docker-consolidation.md](restructure/docker-consolidation.md), [restructure/desktop-app.md](restructure/desktop-app.md); the all-in-one volunteer design ([features/volunteer-all-in-one.md](features/volunteer-all-in-one.md)); the load and chaos runs of 2026-11-14 ([commands/load-test.md](commands/load-test.md#results)).

### Context

The repository has 41 Compose files and four folders a volunteer or operator might run. The bundled Ollama container cannot use AMD GPUs on Windows or Apple GPUs, where the host's own Ollama can. The Python Node Manager cannot start the Docker setup we release, and operators have no desktop tool. The load and chaos runs showed Go nodes answering in about 18 ms against about 1 s for Python nodes, but mostly because only the Go node has instant job pickup.

### Decision

1. **One release Docker setup**, `deploy/volunteer`, in the roles node, gateway, or both, with the two releases already decided (standard, and with Windows). **The host's Ollama is used first** through `ollama-guard`; the bundled Ollama starts only when the host has none or the volunteer asks for it.
2. **One universal desktop app**: a Tauri (Rust) shell with a TypeScript front end and a Node/Volunteer and Gateway/Network switch in the header.
3. **Node languages:** all five stay selectable, **Go is the default**; the Go gateway is the default gateway.
4. **Keys:** the app generates the admin key and enrollment tokens, makes or imports the gateway's TLS certificate (local CA first, import, Let's Encrypt later), and exports a join file that the Node view imports. The gateway's private signing key never leaves its machine.
5. **Docker control:** the app manages only our own Compose project's containers, by label, and only pulls images by digest. It does not install or reconfigure Docker Desktop.

### Consequences

Volunteers get one app and one setup. Five node images still have to be built, scanned and tested every release, and the non-Go nodes need instant pickup and the served-models-only rule before they match Go and before the language comparison means anything. Host Ollama on a native Linux engine needs the Ollama bound to the Docker bridge address, to be tested before it becomes the Linux default. Per-node, expiring enrollment tokens need new gateway admin routes. Retiring `deploy/peer-node`, `deploy/everything` and `deploy/gateway` stays the maintainer's call after the PC comparison runs.

### Security notes

Isolation of the volunteer design is unchanged. The app uses typed, allow-listed IPC with no shell (CWE-20, CWE-78), keeps secrets in the OS keychain or owner-only files (NIST IA-5, CWE-522, CWE-532), checks certificates and pins (CWE-295, NIST SC-8, SC-12), and touches only labelled containers (NIST AC-6). Docker socket access is root-equivalent on Linux; the docs say so and point to rootless Docker or Podman.

### Follow-up decisions (2026-11-17)

Pheonix answered the two calls this ADR left open (thread "Finish housekeeping and leftover work"):

* **Python Node Manager: retired, desktop app only.** It is deprecated now: the dashboard, its log and the Windows
  installer's welcome page say so and point to the P2P-AI desktop app. It still works so existing users can keep
  running or repair it, and it is removed in a later release.
* **`deploy/peer-node`, `deploy/everything`, `deploy/gateway`: deprecated now, removed after the next release.**
  Their setup scripts print a notice on stderr only (stdout and exit codes unchanged), their READMEs and release
  archives say so, and they point to `deploy/volunteer` and the desktop app. They are still built, tested and released
  until then, because about 150 places (release products, tests, the website support page, docs) still use them.

Security: nothing about isolation or secrets changes. Deprecated code keeps getting security fixes until it is
removed (NIST SA-22: an unsupported component is removed, not left in place).

## ADR-026 — NAT Traversal Without Port Forwarding: One Connectivity Agent at the Edge

* **Status:** Accepted 2026-11-16 by the maintainer's answer "Go with recommendations" to the seven questions in section 10 of the design (every question on option a). Phases 0 and 1 are being built.
* **Deciders:** the maintainer; thread "Design STUN auto-connect without port forwarding".
* **Sources:** maintainer request 2026-11-16; [features/nat-traversal-design.md](features/nat-traversal-design.md); TandemForge `docs/p2p-cluster-rooms.md` (commit `690fb00`); ADR-021, ADR-024, ADR-025; [features/egress-proxy.md](features/egress-proxy.md).

### Context

Nodes and federation members only dial out, but gateways and hubs must be reachable, which today means port forwarding. Since ADR-025 many gateways are volunteers' home PCs. ADR-021 section 3.1 ("Why not STUN") assumed gateways are public servers; that no longer holds. TandemForge already connects peers behind NAT with STUN, hole punching and a relay fallback. Nodes in the volunteer Docker setup cannot send UDP: their only way out is the `gateway-relay` CONNECT proxy.

### Options

| | A. Native traversal in every gateway and node language | B. One Go connectivity agent at the edge (node side replaces `gateway-relay`, gateway side forwards to the local listener) | C. Port TandemForge's own UDP protocol | D. Overlay network (WireGuard, Tailscale) |
|---|---|---|---|---|
| Languages covered | each needs STUN, QUIC, relay, rendezvous | all, with no code change | each needs a port | all, but an external daemon |
| Sandboxed volunteer node | needs UDP out of the sandbox | unchanged | needs UDP out of the sandbox | needs a TUN device (root) |
| Crypto | TLS 1.3 per language | TLS 1.3 end to end, unchanged | own frame format, ChaCha20 only (not FIPS) | WireGuard (not FIPS) |
| Attack surface | five to nine copies | one | five to nine copies | large, third party |

### Decision

* Option B: a connectivity ladder (LAN, public or port-forwarded, opt-in router mapping, QUIC hole punching after STUN, relay), raced, fastest verified path wins; every path ends in the existing TLS, pin, enrollment and challenge checks.
* Rendezvous on the existing directories and hubs, signed by the pinned keys; relays are an opt-in role of public gateways and hubs, forward only to registered gateways, and never see plaintext.
* Port forwarding stays a supported path and is never asked for; `reach: auto` is the default.
* Phases: 0 protocol and NAT self-test, 1 relay (removes port forwarding everywhere), 2 rendezvous and hole punching (adds quic-go), 3 federation, 4 router mapping, 5 desktop panel, 6 optional native Go, 7 TURN and mDNS, 8 TandemForge interop.

### Consequences

One agent to build, fuzz and patch instead of nine. Gateways and nodes of every language gain traversal without code changes, at the cost of one local hop. Relay operators spend bandwidth and see metadata (who and when, not what). quic-go becomes a dependency of the agent in phase 2.

### Security notes

Threat model R1 to R12 in the design: TLS end to end with pinned keys (NIST SC-8, SC-23, IA-3; CWE-295, CWE-345), traversal confers no trust (CWE-807), signed and replay-protected candidates with the `p2pegress` address policy against reflection (CWE-918, CWE-294, CWE-406), relays that are not open proxies (CWE-441), quotas (CWE-400, CWE-770; NIST SC-5), truncated IPs in logs (CWE-532), FIPS-capable TLS 1.3 suites (FIPS 140-3; SP 800-52r2).

## ADR-027 — Desktop App Visibility and React Redesign: Owned Radix Components, a Node Activity List, Port Before New Pages, Metadata Only

* **Status:** Accepted 2026-11-16 by the maintainer's answers to four questions. Plan only; nothing is built yet.
* **Deciders:** the maintainer; thread "Plan desktop app visibility and React redesign".
* **Sources:** [restructure/desktop-visibility-and-redesign.md](restructure/desktop-visibility-and-redesign.md); [restructure/desktop-app.md](restructure/desktop-app.md); ADR-025.

### Context

The desktop app shows whether the stack is running but not what it is doing. Volunteers cannot see what the gateway asks of their computer (commands, MCP tool calls, file changes), because nodes keep no list of it. The front end is hand-written DOM code with 27 lines of CSS.

### Decision

1. **Components:** React 19 + TypeScript with Tailwind CSS 4 and Radix UI primitives, styled copies kept in our repository (the shadcn pattern), lucide icons; no full UI kit.
2. **Volunteer activity:** a new read-only, loopback-only `GET /activity` list on the node's status server (NODE-SPEC section 9), bounded, Go node first; the app does not parse container logs for it.
3. **Order:** a clickable mockup for approval (R0), then a port of today's features with no behaviour change (R1), then new pages.
4. **Content:** activity feeds show metadata only (tool, path, outcome, size, time); diffs of workspace copies open on click on the volunteer's own machine; prompts are never shown.

### Consequences

NODE-SPEC and five nodes gain a new route and conformance vectors; non-Go volunteers see less until their node has it. The redesign starts with no new features, so the first visible change is the look. New UI libraries are added one pull request at a time, each pinned and scanned.

### Security notes

Metadata-only feeds and a secret-free activity list keep prompts, file contents and keys off screen and out of diagnostics (CWE-200, CWE-532, NIST AU-9). The list is loopback-only and read-only (NIST AC-6, SC-7) and bounded (CWE-400, CWE-770). React renders node and user text as text under a strict CSP (CWE-79, ASVS V14.4). Owned component copies keep the dependency set small and reviewable (NIST SSDF PW.4, SP 800-161).

## ADR-028 — TandemForge Joins P2P-AI as a Node: Embedded Python Node, Runners by Isolation Level, Code Opt-In

* **Status:** Accepted 2026-11-16 by the maintainer's answers to eight questions (D1 to D8). Design only; phase 0 records it. Numbered 028 because ADR-027 is expected for the desktop visibility plan (PR #512).
* **Deciders:** the maintainer; thread "Plan TandemForge interop with P2P-AI networks".
* **Sources:** maintainer request 2026-11-16; [features/tandemforge-interop.md](features/tandemforge-interop.md); ADR-021, ADR-024, ADR-026; TandemForge `docs/p2p-cluster-rooms.md`, `supervisor.py`, `autonomy.py` (commit `690fb00`).

### Context

TandemForge should attach to P2P-AI gateways and do what volunteer nodes do. Volunteers run code only inside the `p2psandbox` container; TandemForge runs on the user's own operating system, often without a container engine.

### Decision

1. TandemForge embeds the Python node `p2pnode` (same protocol, auth and vectors); a native Rust node follows later as a sixth implementation (D1).
2. After joining it shares inference only; code is a separate opt-in (D2). Separate key files for the node and for TandemForge rooms (D5).
3. Code runs only in a runner behind the local socket: the `p2psandbox` container by default when an engine is present, with a user setting to choose the host runner (D7); otherwise a host runner inside an OS sandbox (`isolation: host-os`); otherwise, if the user opts in, a list-only runner (`isolation: policy-only`, INSECURE) (D3).
4. Runners report `isolation`; gateways send code to host peers only behind `GATEWAY_ACCEPT_HOST_RUNNERS`, `GATEWAY_ACCEPT_POLICY_ONLY_RUNNERS` and, for public-network code, `GATEWAY_PUBLIC_HOST_CODE`, all off by default. Public code may reach a `policy-only` host when both sides opt in (D4, accepted risk).
5. Connectivity is ADR-026: `p2preach` shipped next to the app first, a native Python dial side later (D8). TandemForge attaches to member gateways, never to hubs; rooms are designed to become federation members, built only after a later decision (D6).

### Consequences

No protocol fork: TandemForge passes the same vectors as the other nodes. The gateway gains three switches and an `isolation` check (phase 4). Host isolation is weaker than a container, most of all for `policy-only`, which the gateway and the user both see.

### Security notes

Deny-by-default execution (NIST CM-7), canonical-path command lists with a deny floor (CWE-78, CWE-184), file scopes with OS enforcement (CWE-22, CWE-59, CWE-367; NIST AC-3, AC-6), no network for jobs on `host-os` (NIST SC-7, CWE-918), isolation-aware routing (NIST AC-4), resource limits (CWE-400, CWE-770), separate keys (CWE-732). The public-code-on-`policy-only` risk is accepted and logged in SECURITY-LOG with its safeguards.

## ADR-029 — An End-User Agentic IDE: Monaco With VS Code Extension Support in Tauri, Its Own Repository

* **Status:** Accepted 2026-11-17 by the maintainer's answers to D1 to D4. Design only; nothing built. Numbered 029 because ADR-027 is expected for the desktop visibility plan (PR #512).
* **Deciders:** the maintainer; thread "Plan an agentic IDE for the network".
* **Sources:** maintainer request 2026-11-17; [restructure/agentic-ide-plan.md](restructure/agentic-ide-plan.md); ADR-022, ADR-025, ADR-026, ADR-028.

### Context

End users reach the network through a gateway's web app. The maintainer wants an agentic IDE instead: a real editor with chat, chat history, Autopilot and Auto Improve switches and a gateway picker, in a VS Code-style layout, built in Rust + React (Tauri), not Electron, and interoperable with TandemForge.

### Decision

1. The editor is Monaco inside a Tauri + React app with a VS Code-style layout, with VS Code / VSCodium extension support through `@codingame/monaco-vscode-api` and Open VSX; Node-based extensions run in a separate sidecar process (D1).
2. A VSCodium / VS Code extension is built as a side track, sharing one TypeScript gateway client with the IDE (D1).
3. The app lives in a new repository, `P2P-AI-IDE`; the plan and ADR stay here (D2).
4. Chat tools run locally on the open folder by default, with a setting to run them on the gateway; missions always run on the gateway (D3).
5. Sign-in is a key per gateway plus email sign-in where the gateway offers accounts; universal accounts on the gateway of gateways get their own design later (D4).
6. The IDE never holds an admin key and has no Auto Train control.

### Consequences

A third app to maintain, smaller than the desktop app. A Node runtime ships inside the IDE only for extensions. Missions and server runs need a Go gateway until the other gateways catch up.

### Security notes

Rust core owns all file, network and key access (NIST AC-6, CWE-22, CWE-59); keys in the OS keychain (CWE-522); signed adverts verified client-side (CWE-345); edits only as reviewed patches; extensions only from Open VSX by user action, in a separate process with workspace trust (CWE-829, CWE-494, NIST SA-12); strict CSP in the web view (CWE-79).

## ADR-030 — Universal Accounts: A Home Account Service Beside the Hub, Short Tokens per Gateway, Encrypted Temporary Copies That Sync Back

* **Status:** Accepted 2026-11-17: the maintainer took the recommended answers to U1 to U6. Design only so far; phase A1 next.
* **Deciders:** the maintainer; thread "Plan universal accounts across gateways".
* **Sources:** maintainer request 2026-11-17; [features/universal-accounts-design.md](features/universal-accounts-design.md); [restructure/agentic-ide-plan.md](restructure/agentic-ide-plan.md) section 13; ADR-021, ADR-024, ADR-029 D4.

### Context

Every gateway has its own users, so a person using several gateways, the IDE and TandemForge needs a key or account per gateway, with projects and usage split between them. The maintainer wants one account kept on the gateway of gateways, temporary copies on visited gateways that sync back, and git-style history.

### Decision

1. An account service runs beside a federation hub; any operator may run one, the root hub runs the default, and accounts can move home (U1). Written in Go (U2).
2. Apps sign in on the home's own page (OAuth 2.0 for native apps with PKCE); gateways get 5-minute tokens with one gateway as audience and a pairwise subject; never the password (U3).
3. A visited gateway keeps only an encrypted copy whose key lives in memory, is shredded at session end and purged after 24 hours; public gateways keep none unless the owner turns on the project's public switch (U4).
4. Changes are pushed back within seconds; conflicts become a second version to merge with diff review (U5).
5. History is real git repositories per project on the home, with quotas (U6).
6. Opt-in for gateway operators (`GATEWAY_ACCOUNTS_ACCEPT=off` by default); per-gateway keys keep working.

### Consequences

A new Go service and token checks in the Go gateway first; other gateway languages later. The home is a high-value target, mitigated by opt-in, many possible homes and moving accounts. New gateway settings must be shown in the desktop app and the volunteer setup.

### Security notes

Audience-bound short tokens (RFC 9068, CWE-294, NIST IA-5); pairwise subjects (OIDC Core 8.1, CWE-359); AES-256-GCM copies with crypto-shredding (SP 800-38D, SP 800-88, CWE-312, CWE-459); Ed25519 (FIPS 186-5) or ES256; SP 800-63B password rules ported from `accounts.ts`; home key delivered in the hub's signed identity (CWE-345).

## ADR-031 — Ship the Go Gateway Only: Retire the Python, TypeScript and Rust Gateways and NodeBridge

* **Status:** Accepted 2026-11-17 by the maintainer (decision card "bring all gateways to Go parity, or ship Go only?", option "Go only, retire the rest"). Supersedes point 3 and 4 of ADR-017.
* **Deciders:** the maintainer; thread "Decide gateway language parity".
* **Sources:** the resolved-threads audit of 2026-11-17 (capability records and `/v1/runs` only in Go), ADR-017, ADR-025 ("less is more").

### Context

Four gateways implemented one API (`P2P-AI-Gateways/SPEC.md`). On main at 56e497b the Go gateway had about 97,500 lines with tests; Python about 5,600, TypeScript about 4,100 and Rust about 10,900. Only Go had the node port (nodes attach over the network with enrollment, approval and TLS), `/v1/runs`, capability records, missions, federation, discovery and open enrollment. The other three reached nodes only through NodeBridge, which ADR-017 had already frozen as test-only. Every Compose file, the desktop app and `scripts/p2p.py` already defaulted to Go. Since 2026-11-10 the Go gateway had 8 commits and the other three plus NodeBridge had 1.

### Options

| | A. Go only, retire the rest | B. Port everything to Go parity | C. Freeze the three as API-only references |
|---|---|---|---|
| Work now | Delete about 21,000 lines, move tests to Go | Port about 90,000 lines of features three times | Delete NodeBridge only |
| Later | One gateway to secure and extend | Every new feature four times, drift risk on a security boundary | Three frozen copies that drift from the spec |

### Decision: A

1. The **Go gateway (`P2P-AI-Gateways/Go`) is the only gateway.** `P2P-AI-Gateways/Python`, `P2P-AI-Gateways/Rust`, `P2P-AI-Gateways/NodeBridge`, their Dockerfiles (`deploy/Dockerfile.gateway.{python,rust,typescript}`, `deploy/Dockerfile.bridge`), `deploy/bridge_keygen.py` and their requirement locks are removed. The last commit that has them is 56e497b.
2. **The TypeScript gateway's code is not lost:** the decentralized gateway (`decentralized/gateway`, ADR-021) is built on it as a library. It moves to `decentralized/gateway-core` (same package name `p2p-gateway`) and is maintained as part of the decentralized project only, not as a standalone gateway.
3. **Nodes stay in all five languages** (ADR-025). They attach to the Go gateway's node port; `scripts/e2e-matrix.py` now attaches each node language straight to it, with no bridge.
4. **The conformance suite stays** and runs against Go by default, and against the decentralized gateway with `--gateway dts`.
5. `scripts/e2e-tiers.ps1` and `scripts/e2e_tiers.py` are removed: they needed NodeBridge's made-up hardware profiles and its request log. A Go node-port version is a follow-up in `docs/MASTER-TODO.md`.

### Consequences

* Security work on the gateway (authentication, node attach, approval, TLS, quotas) is done and reviewed once.
* The `GATEWAY_LANG` Compose variable keeps working only with `go`; any other value fails the build because the Dockerfile no longer exists.
* Bringing a language back means restoring it from 56e497b and making it pass the conformance suite and the node port tests first.

### Security notes

Less code facing the network (NIST SP 800-53 CM-7 least functionality, SA-8 secure design); one implementation of each authentication boundary (CWE-287, CWE-306) and no unmaintained copies left to rot with unpatched dependencies (NIST SI-2, SP 800-161). The removed images and Python locks also leave the CVE-scanning surface. This does not by itself make the gateway compliant with any standard.

## ADR-032 — A Private Master Gateway Registers Public Gateways and P2P-AI-Stuns; Gateways and Nodes Can Opt Out

* **Status:** Accepted 2026-11-21. The maintainer chose "Go with recommendations" for M1-M7 ([features/master-gateway-design.md](features/master-gateway-design.md) section 8). Phase 1 (setup STUN list with the TandemForge preset) and phase 2 (the master switches on gateways and nodes) are built; phases 3-6 follow.
* **Deciders:** the maintainer; thread "Plan master gateway and STUN opt-out".
* **Sources:** maintainer request 2026-11-18; ADR-021 (discovery), ADR-024 (federation hub, O4), ADR-026 (NAT traversal, Q2), ADR-028 (isolation), ADR-031 (Go gateway only).

### Context

Every public-network link is operator-chosen and off by default, so a new volunteer has nothing to connect to until someone hands them a directory, hub, relay or STUN server. The maintainer wants one project-run, private master gateway on a Cloudflare domain that gateways and the project's own STUN servers (P2P-AI-Stuns) register with, that the apps read STUN servers from, and that can send work to registered gateways and their nodes. Gateways and nodes must be able to opt out, knowing that they then lose auto-discovery and may need port forwarding when public STUN fails.

### Decision

1. The master gateway is the **Go gateway as an open root federation hub plus a small registry service**, deployed from the private master repository. Registration reuses the signed advert of `decentralized/protocol`.
2. Gateways have **`GATEWAY_MASTER=on|off`**, **on by default** (opt-out; ADR-037 D4 changed this on 2026-11-30: off by default, opt-in), shown on the first setup page with what opting out costs. Off means no registration, no member link, no master work.
3. Master work arrives with a **new origin `master`**; nodes refuse it when **`serve_master`** is false. It is separate from `public_network`, which stays off by default.
4. "Unrestricted" means **no gateway-side quota for master work**; the owner's own requests go first and the node's sandbox, isolation level and offered work types are never bypassed.
5. **P2P-AI-Stuns** is `p2preach stun-serve` packaged on its own; the master lists a server only after it answers a STUN probe, in a list signed by the master key. The master URL and public key ship in releases (changes ADR-024 O4 for the master only).
6. The setup gets a **STUN server list** (`--stun-servers`, `P2P_REACH_STUN_SERVERS`) used by the connectivity agent and the NAT check, with a **"Use TandemForge template"** preset (TandemForge's four public servers).
7. `decentralized/` is **copied**, not moved, to the private master repository: the protocol is used by all five nodes and the Go gateway.

### Consequences

* New volunteers connect with no addresses to paste; the master becomes a central service the project must run and keep up. The decentralized design keeps working without it.
* Cloudflare's proxy carries the master's HTTPS but not STUN (UDP): P2P-AI-Stuns servers need their own public IPs with DNS-only records.

### Security notes

Pinned master key and signed lists (CWE-295, CWE-347, NIST SC-8, SC-12, SC-23); a separate trust origin with a node-side switch (NIST AC-3, AC-6, CWE-862); rate limits, caps and expiry on the registry (CWE-400, NIST SC-5); public STUN only by the person's choice (CWE-359). Opt-out by default is a privacy trade-off the maintainer decides (M1). This record does not by itself make anything compliant with these standards.

## ADR-033 — Nexus Engine Models Join P2P-AI as a Node Backend, Tool Loops Stay on the Gateway, OS-Named Toolkits

* **Status:** Accepted 2026-11-23. The maintainer chose: N1 both backends now with the native runtime experimental; N3/N4 the gateway runs tool loops with an own-machine opt-in; N5 all three sharing ways; N2 and N6-N8 the recommended answers ([features/nexus-engine-integration-design.md](features/nexus-engine-integration-design.md) section 9). Nothing is built yet.
* **Deciders:** the maintainer; thread "Plan Nexus Engine support in P2P-AI".
* **Sources:** maintainer request 2026-11-23; the `nexus-engine` repository at `be88fa4`; ADR-019 (toolkit registry), ADR-026 (NAT traversal), ADR-030 (universal accounts), ADR-031 (Go gateway only); MCP exec sessions (T4).

### Context

Nexus Engine is the project's own model framework: a Track 1 proxy in front of Ollama (ToolCards, Data Airlock, context packing) and a Track 2 native runtime for `.nexus` / `.nxm` files with about 40 developer routes. Its proxy and runtime have no authentication, keep caller-keyed memory and artifacts, and its native runtime fails most real-model parity checks today. The maintainer wants Nexus models served beside Ollama models with their capabilities and developer APIs, a P2P-AI compatibility layer inside Nexus Engine, volunteers' Docker sandbox toolkits usable by Nexus models with the OS of each call explicit (`linux:filesystem`), across networks, and a way to share one's own coding agent's MCP tools with another user's model.

### Decision

1. The Go node gets a **`backend` setting** (`ollama`, `nexus-proxy`, later `nexus-runtime`); both come now; `nexus-runtime` is off by default and labelled experimental until it passes a parity gate against Ollama (N1 answered, N2).
2. Nexus Engine gets a **P2P-AI profile**: stateless per request, request tools compiled to ToolCards, tool calls returned not run, the Ollama routes the node uses, a bearer token, a version handshake and a copied conformance test.
3. The **gateway runs the tool loop** for every model; the model host never holds the caller's rights, except a person's own Nexus on their own machine when they opt in (N3 answered). Tool calls reach volunteers **through the gateway** over the nodes' outbound links (N4).
4. A project can hold **one copy per OS**; tools are listed per OS as `linux.filesystem.read_file` (shown as `linux:filesystem`) and routed strictly, with no fallback to another OS (N6).
5. A **tool share connector** publishes chosen MCP tools of a person's coding agent into a project as toolkit kind `peer`, read-only by default, owner approval for the rest; direct pairing between two apps and plain model-as-provider use are planned too (N5 answered: all three).
6. Nexus developer APIs: inference and read-only info through the gateway; control routes only on the owner's machine (N7). macOS copies run in a macOS VM on Mac volunteers (N8).

### Consequences

* Callers get Nexus's token savings without new routes; old gateways and nodes ignore the new optional fields.
* A project with two OS copies doubles disk use on volunteers and the copies can drift until synced on purpose.
* The tool share connector lets other project members trigger programs on the owner's computer under approvals.

### Security notes

Token on the Nexus profile (CWE-306, NIST IA-3); stateless profile and no stored-data routes through the gateway (CWE-639, CWE-359, NIST AC-4); control routes local only (CWE-862, NIST AC-3, AC-6); gateway-run tool loop against confused deputy (CWE-441); strict OS routing (CWE-706); owner approvals and read-only default for shared tools (CWE-250, NIST AC-6, CM-7); tool output stays untrusted (OWASP LLM01); audit of each tool call (NIST AU-2, AU-3, AU-12). This record does not by itself make anything compliant with these standards.

## ADR-034 — Go Nodes Only in Setups; Deprecate the Python, TypeScript, Rust and C++ Nodes, Keep Their Code

* **Status:** Accepted 2026-11-23 by the maintainer (decision card "Drop the other node languages how: deprecate or delete?", option "Deprecate, keep the code"). Changes point 3 of ADR-031 and the "keep all five selectable" answer of ADR-025.
* **Deciders:** the maintainer; thread "Bundle compose files into the volunteer app".
* **Sources:** maintainer request 2026-11-23 ("do the same with the nodes for now while we work out and test further with full network layout and schemes before porting over to other languages"), ADR-025, ADR-031.

### Context

The gateway is Go only since ADR-031. The volunteer setup (`deploy/volunteer`) and the desktop app already ran only the Go node; `deploy/peer-node` still offered five languages, and the other four lack the gateway relay, instant pickup and workspace tools. The desktop app now carries its setup files inside the binary (docs/features/bundled-setup.md), so what the setups offer is what every volunteer gets.

### Decision

1. **Every setup runs the Go node.** The desktop app and `deploy/volunteer` stay Go only. `deploy/peer-node/setup.sh --lang` and `setup.ps1 -Lang` refuse `python`, `rust`, `typescript` and `cpp` unless `P2P_ALLOW_DEPRECATED_NODE=1` is set; only our own tests set it.
2. **The other four nodes are deprecated, not deleted.** Their code, tests and Dockerfiles stay; each folder has a `DEPRECATED.md`. The developer and test stacks (`docker-compose.yml`, `deploy/compose.yml`, `scripts/p2p.py`, `scripts/e2e-matrix.py`) keep building them for the tests that use them.
3. **New node features land in Go.** Bringing a language back into setups means catching up with the Go node and passing the node conformance vectors and per-language load runs again, after the full network layout has been tested (also with Docker and Podman).

### Consequences

* One node to secure and extend in what volunteers run; the deprecated ones cannot be picked by mistake.
* The desktop app's bundle (`P2P-AI-Desktop/core/setup-bundle.list`) carries only the Go node and Go gateway sources.

### Security notes

Deny by default for the deprecated nodes (NIST CM-7 least functionality); the volunteer-facing setups keep only the node with the gateway relay, so no setup gives a node container a route to the LAN (CWE-923, NIST SC-7). Dependencies of the kept code are still scanned while it stays (NIST SI-2, SP 800-161). This record does not by itself make anything compliant with these standards.

## ADR-035 — A Universal Sandbox Copy by Default, Per-OS Copies Synced Through Gateway Draft Lines, and a `P2P-AI.md` Flow File

* **Status:** Accepted 2026-11-23. S1-S6 answered 2026-11-23 by the maintainer, each as "support all": S1 all four flow file formats (Markdown + YAML header default; Markdown + TOML header, pure YAML and JSON also accepted); S2 all three sync methods (`drafts` default, `shared-volume` and `git` opt-in); S3 `universal-first`, `os-direct` and `universal-only` all selectable as default (ships `universal-first`); S4-S6 every option selectable with the recommended defaults (lite image, throw-away universal copies, installs off). Details ([features/universal-sandbox-and-flows-design.md](features/universal-sandbox-and-flows-design.md) section 10). Nothing is built.
* **Deciders:** the maintainer; thread "Plan universal sandbox and configurable agent flow".
* **Sources:** maintainer request 2026-11-23; ADR-025 (one volunteer setup), ADR-033 (OS-named toolkits, one copy per OS), ADR-034 (bundled Go-only setups); workspace sync, workspace tools, agent runs and sandbox runner features.

### Context

The all-in-one volunteer setup has a Linux sandbox runner (tmpfs `/work`, cleared per job), a Windows VM with its own node, and one node copy per project. The maintainer wants a universal sandbox on by default with its own toolkits that shares the project with the Linux, Windows and macOS environments, and a user-written file that controls the flow between them (for example: edit in universal first, then sync, build, debug and fix inside each OS), with advanced options and new containers where needed.

### Decision

1. A new **`universal` container** (profile on by default) runs a persistent workspace mode of `p2psandbox` with the sandbox runner's hardening and OS-neutral toolkits (`filesystem`, `git` without remotes or hooks, `code` via language servers, `quality`, `build`, `sync`; later `security` and `cross`), tools named `universal.<toolkit>.<tool>` (ADR-033 naming).
2. A project holds **one copy per kind** (`universal`, `linux`, `windows`, `macos`). By default copies never share a writable folder; they sync through **draft lines** on the gateway (signed, content-addressed manifests per run), with a read-only same-machine cache. Opt-in: a shared volume on one machine (read-only mounts plus a writable overlay per copy, refused for public projects) or git bundles carried through drafts. Only an approved **promote** changes the project's main version.
3. A **`P2P-AI.md`** file at the project root (Markdown body for the model, strict YAML header for the gateway; also accepted: a TOML header, `.p2p-ai/flow.yaml` or `.p2p-ai/flow.json`, one source per project, same schema) picks a preset and sets targets, stages, sync, conflicts, models, approvals and limits. It is read from the main version only, and can only narrow gateway and owner policy.
4. The **flow engine** lives in the Go gateway's run executor and offers each stage only its copy's tools.
5. Presets: `universal-first` (default), `os-direct`, `universal-only`, `matrix-test`, `review`, `port`.

### Consequences

* Models get a tool-rich, persistent place to edit, and the OS copies stay close to what users run.
* Disk use per project grows on volunteers (up to four copies); quotas and throw-away universal copies limit it.
* Tool lists grow per copy kind; stage-scoped tools and Nexus ToolCards keep prompts small.

### Security notes

Flow can only narrow policy and is read from the main version (CWE-15, CWE-269, NIST AC-3, AC-6); strict YAML subset with size limits (CWE-776, CWE-400, CWE-20); signed, digest-checked sync with refused symlinks, hooks and flow-file changes without approval (CWE-345, CWE-494, CWE-59, NIST SI-7); universal container without network, capabilities or root (NIST SC-39, CIS Docker); git without hooks, fsmonitor, filters or remotes (CWE-78, CWE-829); package registries opt-in behind the egress allow-list with hash-pinned installs (NIST SP 800-161); audit events for sync, promote and flow changes (NIST AU-2, AU-12). This record does not by itself make anything compliant with these standards.

## ADR-036 — OpenAI Codex's Windows Sandbox as an Opt-In Windows Backend Through One Helper Program

* **Status:** Accepted 2026-11-30. The maintainer chose "Helper program, opt-in backend" on 2026-11-30 and asked that it work hand in hand with the universal sandbox (ADR-035). C1 (helper) and C3 (Windows sandbox runner backend) built 2026-11-30; C2 (IDE), C4 (TandemForge), C5 (desktop app setup buttons) open.
* **Deciders:** the maintainer; thread "Add Codex Windows sandbox support" (proposal and research doc in the thread).
* **Sources:** openai/codex `codex-rs/windows-sandbox-rs` at tag `rust-v0.172.0` (Apache-2.0); ADR-028 (runner isolation levels), ADR-035 (per-OS copies); the AppContainer toolkit (`toolhost_windows.go`), the VM runner (`p2psandbox`), the IDE's `localbox_win.rs` and TandemForge's `winsandbox.py`.

### Context

OpenAI publishes the Windows sandbox of its Codex CLI as open-source Rust. It has two levels: a restricted token of the user (no admin; writes limited, reads and network not limited by the OS) and an elevated mode (one-time admin setup; commands run as separate local accounts whose network is blocked by Windows Firewall and WFP filters, with read and write ACLs). P2P-AI had four hand-written Windows sandboxes, all AppContainer or low-integrity based; AppContainer often breaks normal developer tools, and none of them gave a desktop a "different account + network block" mode. The crate is not on crates.io, its API is internal and changes weekly, and the Go node cannot link Rust.

### Decision

1. One helper program, **`p2p-winbox-codex.exe`** (`P2P-AI-Nodes/winbox-codex/`), wraps the Codex crate pinned to one release tag, with its own `Cargo.lock`, and speaks a small JSON contract on stdin/stdout ([commands/p2p-winbox-codex.md](commands/p2p-winbox-codex.md)). Codex's runner and setup programs are copied unchanged from the same tag and built beside it.
2. Windows backends are named `vm`, `appcontainer`, `codex-elevated`, `codex-restricted`. Runners report `backend` and `backends` next to `isolation` in their sandbox record; `vm` is `container`, the others `host-os` (so `GATEWAY_ACCEPT_HOST_RUNNERS` still applies). Our AppContainer sandboxes stay the default.
3. **`codex-restricted` never runs model-initiated work**: the helper refuses it for `origin: "model"`, the gateway never sends it code, and the Windows sandbox runner does not offer it. It is for a person's own commands (IDE, TandemForge).
4. The universal sandbox's Windows copies pick a backend from a list: gateway ceiling `GATEWAY_FLOW_WINDOWS_BACKENDS` (default `vm,appcontainer,codex-elevated`), owner setting `windows_backends`, and `windows: {backends: [...]}` in the flow file, narrow-only; no allowed backend online is `no_capacity`, never a fallback (gateway side in PR 637).
5. The Windows sandbox runner gets `P2P_SANDBOX_BACKEND=codex-elevated` for desktops: every step runs through the helper, after a start-up proof (setup complete, a probe runs as another account, a loopback connection fails).

### Consequences

* Desktops can run project builds and tests with real toolchains while the user's own files and the network stay out of reach.
* The helper pulls about 500 crates (Codex's telemetry, network proxy and protocol crates) for a small feature; some carry advisories only a Codex release can fix (accepted risk, SECURITY-LOG 2026-11-30).
* Elevated setup changes the machine (local accounts, firewall and WFP rules) and shares them with an installed Codex CLI.
* Each Codex tag bump means re-copying `vendor/codex/`, re-scanning and re-testing on the PC.

### Security notes

Least privilege and network isolation for untrusted code (NIST AC-6, SC-7, SC-39); allow-list validation of every request field at the helper's trust boundary (OWASP ASVS V5.1, CWE-20, CWE-22, CWE-78, CWE-88, CWE-426); no elevation prompt from a job (CWE-250); fail-closed start-up proof (NIST SI-6); pinned supply chain with an own lockfile and recorded scans (NIST SSDF PS.3, SP 800-161). This record does not by itself make anything compliant with these standards.

## ADR-037 — Desktop App Setup: Gateways and Tool Nodes Host the Sandbox, Public STUN by Default, Master Gateway Opt-In, Native Windows Mode

* **Status:** Accepted 2026-11-30. D3 and D4 answered 2026-11-30 08:44Z ("Both"), D1 and D2 08:48Z ("do both": the
  gateway runs the sandbox itself and nodes can be tool nodes or model nodes), D5 08:51Z ("Now, as phase P6"). Phase
  P1 (STUN default and master opt-in) is built; P2 (pickers) is built 2026-11-30 with the narrowing in decision 5;
  P3a (node roles, tool host, the gateway's own tools node), P3b (built-in tools node) and P3c (`offers.sandbox`) are
  built 2026-12-01; P4 (auto-join and the public network) is built 2026-12-01; P5 and P6 follow.
* **Deciders:** the maintainer; thread "Plan desktop app config and gateway sandbox sharing" (plan doc in the thread).
* **Sources:** maintainer request 2026-11-30; ADR-025 (one volunteer setup), ADR-026 (NAT traversal, decision Q2
  "no public STUN unless asked"), ADR-032 (master gateway, decisions M1 and M5 "on by default"), ADR-035 (universal
  sandbox), ADR-036 (Codex Windows backend); [features/desktop-config-gateway-sandbox.md](features/desktop-config-gateway-sandbox.md).

### Context

The volunteer setup and the desktop app lag behind what the gateway and nodes can do. A gateway-only computer runs no
work environment, so a node that only has models cannot use toolkits unless it runs its own sandbox. Node auto-join
(`discovery: auto` with gateway open enrollment) exists but is not offered. STUN servers were empty unless someone
clicked a preset, and the master gateway was on by default although nothing needs it for STUN. Docker and Podman are
a hidden choice, and the Codex Windows sandbox has no setup option.

### Decision

1. **D1/D2, both ways.** A gateway can run the sandbox and toolkits itself (`GATEWAY_SANDBOX=local`), and any node can
   be a models node, a tools node (sandbox and copies, no models) or both. The gateway sends model steps to model
   nodes and tool calls to the host chosen by `GATEWAY_TOOL_HOST=gateway|tools-node|any`, never below the run's
   trust level. Model access stays on the signed node link; each node's Ollama stays behind its own guard.
   *How it is built (2026-12-01, maintainer answer "Both A and B"):* P3a, built: "the gateway runs a sandbox" is a
   second node with role `tools` beside the gateway (`setup.sh --gateway-sandbox tools-node`), known by peer id
   (`GATEWAY_LOCAL_TOOL_PEERS`, trust `private`), so the gateway keeps one tool path. P3b, built (maintainer pick
   "Built-in tools node", 2026-12-01): `GATEWAY_SANDBOX=local` runs that tools node inside the gateway process (the
   Go node's package `builtin`), talking to a runner container (`setup.sh --gateway-sandbox local`). P3c, built: the signed
   advert field `offers: {"sandbox": true}`, accepted by every verifier.
2. **Auto-join.** Setup and the app offer join by file, auto-join a public gateway, or auto-join one whose signed
   advert has `offers.sandbox`. Auto-joined nodes are `public` trust.
   *How it is built (P4, 2026-12-01, maintainer picks "Pin it in the signed advert" and "Pick the gateway during
   setup"):* a gateway that lets nodes from the public network join (`setup.sh --open-enrollment --advertise-to`)
   publishes a signed advert with `tls_pin_sha256`, the fingerprint of its own-CA certificate; a node with
   `--join auto` picks once at setup time (`p2pnode --join-pick` in a locked-down container), trusts that one leaf
   (`tls.pin_only`), joins with no token, and stays locked to it like a join file until "Find again". No token ever
   goes to a discovered gateway. `--serve-public-network` lets the node run public-network requests (off by default).
3. **D3, public STUN by default.** `setup.sh --stun public|custom|off` (default `public`: Google, Cloudflare,
   Nextcloud, the TandemForge set). A typed `--stun-servers` list means `custom`. This replaces ADR-026 Q2 for the
   volunteer setup; the hint and setup's summary name who sees the address, and `--stun off` asks nobody.
4. **D4, master gateway opt-in.** `--master` defaults to `off`; the Go gateway's `GATEWAY_MASTER` defaults to `off`
   and the Go node's `serve_master` to `false` (`P2P_NODE_SERVE_MASTER` default 0). Turning it on in the app needs the
   second confirmation. This replaces ADR-032 M1 and M5 defaults; everything else in ADR-032 stays.
5. **Pickers.** Container engine (Automatic, Docker, Podman) moves to the top of Setup; a separate "Windows jobs run in"
   picker offers VM, AppContainer, Codex elevated and Codex restricted (own commands only, ADR-036 rules).
   *Narrowed when built (2026-11-30):* the container stack's picker (`setup.sh --windows-jobs`) offers the VM and
   Codex elevated only. The Windows runner `p2psandbox.exe` serves `vm` and `codex-elevated` and refuses the rest;
   AppContainer is the native node's toolkit isolation and Codex restricted never runs gateway work, so both arrive
   with the native Windows mode (P6) instead of being offered where they cannot run.
6. **D5, native Windows mode (P6).** The app can run the Go gateway and node as native programs with Codex or
   AppContainer for Windows jobs and the Ollama guard as a loopback proxy, without Docker or Podman. The Linux
   sandbox, egress proxy and browser are then off and the app says so.

### Consequences

* Existing setups keep what their `.env` says on Set up again (`P2P_MASTER=on` written by an older setup stays on;
  the app shows it). New setups share nothing with the master until the person opts in.
* The Python, TypeScript, Rust and C++ nodes (deprecated by ADR-034) keep `serve_master` default `true`; they are not
  offered by the setup or the app. *Changed 2026-12-26:* they default to `false` as well, so that no node takes the
  master's work without its operator's yes. Set `"serve_master": true` to keep the old behaviour.
* Phases: P1 STUN default and master opt-in; P2 engine and Windows-backend pickers; P3 gateway sandbox, tool and model
  nodes, `offers.sandbox`; P4 auto-join; P5 desktop pages for features set only by env; P6 native Windows mode.

### Security notes

Least functionality by default for the master link (NIST CM-7); the public STUN default is a disclosed privacy
trade-off (CWE-359) with a one-click off; the model host never holds caller rights and tool calls never go below the
run's trust level (NIST AC-4, AC-6, CWE-269); allow-listed setup values (CWE-20). Formal compliance needs assessment.

## ADR-038 — Nexus Engine Preferred When Found, Sliced Split Sessions, P2P-AI Roles Inside NEXUS Desktop

* **Status:** Accepted 2026-12-01. X5 05:08Z (separate workspace tab), X1 05:14Z (Nexus proxy always, native if
  proven), X2 05:15Z (both, stage worker first, then Nexus swarm protocol), X3 05:16Z (share code, Go sidecars), X4
  05:16Z (all four capabilities in order).
* **Deciders:** the maintainer; thread "Plan Nexus Engine as the network's runtime".
* **Sources:** maintainer requests 2026-12-01 (Nexus over the Ollama distributed path when detected, Nexus used across
  the network, P2P-AI gateway and node with every desktop-app capability inside nexus-engine, a separate P2P-AI tab
  page in NEXUS Desktop); ADR-031, ADR-033, ADR-034, ADR-037;
  [features/nexus-network-runtime-plan.md](features/nexus-network-runtime-plan.md).

### Context

ADR-033 made Nexus Engine an opt-in node backend. Nexus has since built the P2P-AI profile (its phase N1), a Rust port
of P2P-AI's advert and join-file checks, a real layer-slice executor inside one process (RCR-1) and memory-driven slice
loading. It has no executor that splits one model across computers; its "distributed swarm" routes are planners. P2P-AI
splits models with its own C++ stage runtime over gateway-signed plans (S5), on GGUF files from Ollama. The IDE,
TandemForge and Nexus advert parsers refuse the ADR-037 fields `offers` and `tls_pin_sha256`.

### Decision

1. **X1 (answered 2026-12-01):** Go node `backend: auto` (default) finds Nexus only at owner-set or fixed local addresses by the token
   handshake, prefers the Nexus proxy for every model, uses the native runtime only for models on the parity-gate pass
   list, and falls back to Ollama when Nexus is down.
2. **X2 (answered 2026-12-01, "A and B"):** first a Nexus stage worker (`nexus-runtime stage`) built on RCR-1 that speaks `P2PG` v0.1 and verifies
   `P2PGPU-PLAN-V1`; the gateway picks `engine: auto|nexus|cpp` per pipeline inside the signed plan, Nexus first,
   C++ as fallback. Then (phase E10) Nexus's own swarm protocol between peers named in a gateway-signed swarm
   grant, spec reviewed before code; engine `nexus-swarm`.
3. **X3 (answered 2026-12-01):** NEXUS Desktop carries the P2P-AI node and gateway by sharing code (the P2P-AI desktop core crate and setup
   pages at pinned versions, the Go binaries as checked sidecars), not by porting them; node and gateway stay Go.
4. **X4 (answered 2026-12-01, "A, B, C, D"):** after tool-loop savings, all four go on the network in this order:
   sweep jobs, embeddings and retrieval, councils across nodes, shared `.nxu` training.
5. **X5 (answered 2026-12-01):** the P2P-AI pages sit in NEXUS Desktop as a separate "P2P-AI Network" workspace tab with its own menu.
6. **Now, without a choice:** the IDE, TandemForge and Nexus parsers accept `offers` and `tls_pin_sha256` (phase E0b).

### Consequences

* "Nexus first" never loses a model: the proxy fronts the same Ollama, and split sessions keep the C++ path.
* A second engine under split sessions means a second decoder of untrusted frames to fuzz and keep in step.
* NEXUS Desktop releases depend on pinned P2P-AI parts; a P2P-AI option reaches NEXUS Desktop with a version bump.

## ADR-039 — Nodes Serving Several Upstreams (Main First or Parallel) and the Dev-Orchestrator Role with Class Slots

* **Status:** Accepted 2026-12-01. O1 05:47Z (Dev-Orchestrator is a mode of the Go gateway), O2 05:47Z (classes
  under 30B / 30B-600B / 600B+), O3 05:48Z (main first by default), O4 05:48Z (a multi-OS tool node fills a place in
  each OS it offers), O5 05:48Z (signed-in account, one per account, leases, standby list). Part F (the Dev-Orchestrator inside
  the P2P-AI IDE with the owner's own sandbox OSes) added 05:50Z; O6 05:53Z (own sandboxes are extra, outside the 12 places), O7 05:54Z (the IDE
  bundles the Go gateway as a sidecar with the shared desktop core crate). Pheonix added 06:22Z the
  swarm-slot rule, Part G (two routing setups) and Part H (Codex Linux/macOS sandboxes); O9 06:34Z (a swarm entry node
  takes one slot); O8 06:35Z (pjev-2b after a licence check,
  optional size variants installed only on request and removable), O10 06:35Z (both: own pinned helpers by default, an installed Codex CLI opt-in). All
  choices answered. Nothing is built.
* **Deciders:** the maintainer; thread "Plan multi-gateway nodes and orchestrators".
* **Sources:** maintainer request 2026-12-01; ADR-026 (NAT traversal), ADR-030 (accounts), ADR-034 (Go-only nodes),
  ADR-037 (auto-join, node roles, `offers.sandbox`), ADR-038 (Nexus backends, stage worker, swarm grants);
  [features/multi-upstream-dev-orchestrators-plan.md](features/multi-upstream-dev-orchestrators-plan.md).

### Context

A Go node serves exactly one gateway, and auto-join (ADR-037 P4) picks one. Volunteers with spare capacity cannot help
a second gateway, and a personal developer who wants a well-rounded set of network nodes has to run a full public
gateway.

### Decision

1. **Several upstreams per node** (default at most 4, at most 8), one session each, all feeding one scheduler in front
   of the existing executor limit. Modes `main-first` (others are standby and run only while the main upstream is idle
   or offline, the default) and `parallel` (weighted round robin). Bounded per-upstream queues that refuse at once when full, a
   model-load guard, per-upstream work copies, trust and node keys.
2. **Dev-Orchestrator**: a mode of the Go gateway (`GATEWAY_ROLE=dev-orchestrator`), an owner-only role for personal developers that gathers nodes through auto-join **slots**,
   reached through p2preach (STUN, hole punching, relay). Nodes opt in (`help_dev_orchestrators`, default off).
3. **Slot caps** (can only be lowered): big Nexus 10, big Ollama 5, medium Nexus 20, medium Ollama 10, small Nexus 40,
   small Ollama 20, tools 12 places, 3 for each of Linux, Windows, macOS and universal (a multi-OS node fills one in each OS it
   offers). Classes are measured
   (`model_info`, digest, timed check), never believed. Classes: small under 30B, medium 30B
   to under 600B, big 600B+ or Nexus stage/swarm nodes. Slots are leases released after 30 min idle; standby nodes
   wait on a separate list; a Dev-Orchestrator is listed only for a signed-in account (ADR-030), one per account.
4. Advert fields `role` and `open_slots` are accepted by every strict parser before any Dev-Orchestrator advertises.
5. **In the P2P-AI IDE** (Part F, added 2026-12-01): a "Be a Dev-Orchestrator" switch runs the Go gateway in that
   mode, and the owner supplies their own sandbox OSes and toolkits with the desktop setup app's sandbox options
   (Linux image kinds, universal, Windows VM or Codex, engine, web). Own sandboxes are extra and never use the 12
   tools places (O6); the IDE bundles the Go gateway as a
   sidecar with the shared desktop core crate and sandbox pages, one install (O7).
6. **Swarm slots:** up to half of each Nexus pool may be swarm entry nodes (a Nexus node with a fully connected sliced
   swarm behind it); the entry node takes one slot (O9).
7. **Routing (Part G):** two routing setups at once in the Dev-Orchestrator: 9router-style (combos, fallback, tiers,
   RTK, built in Go) over Ollama nodes, with smart routing by a local typed-decision model (pjev-2b by default, optional sizes on request, O8), and Nexus routing over
   Nexus nodes, including the mid-prompt injection relay to nodes that support it.
8. **Codex sandboxes (Part H):** Go node backends `codex-linux` and `codex-macos` beside the ADR-036 Windows backend,
   advertised in `offers.sandbox.backends`; the IDE runs them locally and can target nodes that offer them. Built as
   our own pinned helpers by default, with an installed Codex CLI as an opt-in (O10).

### Consequences

Volunteers can share spare capacity safely; developers get a capped, balanced pool without a public gateway. New
abuse surfaces (slot hogging, fake classes, fake adverts, Sybil orchestrators) are handled by caps, leases,
measurement, signed adverts with pins and account-bound listing (plan section 6).

## ADR-040 — Auto Benchmark, Universal Recommendation Score and a Signed Universal Model Descriptor (Proposed)

* **Status:** Proposed 2026-12-03 (Pass 5 brainstorm). Nothing is built. Design: [brainstorm/02-auto-benchmark-and-recommendation.md](brainstorm/02-auto-benchmark-and-recommendation.md); numbers: [brainstorm/calculations.md](brainstorm/calculations.md).

### Context

The node recommender (`P2P-AI-Nodes/Go/internal/node/models.go`, `SelectModels`) picks from a static dense catalog
using 0.9 × VRAM (0.5 × RAM on CPU, ≤ 14B). Every `setup.sh` profile sets `OLLAMA_NUM_PARALLEL=2`. Nothing measures
the machine, so average users get the same settings whether they have a DDR4 laptop or an RTX 4090.

### Decision (proposed)

1. **Auto mode** in setup and the desktop app: detect → probe a tiny model (≤ 60 s) to get `eta` = measured /
   roofline → predict every catalog entry → score → confirm the top pick for 60 s → tune one knob at a time by
   golden-section search (optional Bayesian optimisation for interacting knobs) → advertise.
2. **Score** `U = Q · min(1, T/T_target)^0.5` (targets: chat 15, agent 30, batch 5 tok/s), with knapsack packing
   when several models share one machine.
3. **Advertised bench numbers** are optional capability fields. They are a prior for the scheduler's speed score,
   capped at 2x the gateway's fastest measured node of that model, and never raise trust.
4. **UMD**: a signed JSON descriptor (canonicalised like P2PAD-V1) that maps one model identity across Ollama, GGUF
   and NEXUS formats. It is not a new weight format.

### Consequences

Better default placements and slot counts, at the cost of a probe on first run and new strict-parser fields.
Predictions are models, so confirmation runs are mandatory before any code relies on them.

## ADR-041 — NEXUS Engine Classes in Adverts, Heavy/Light Engine Routing, Conversion Jobs and the Multi-OS Dev Profile (Proposed)

* **Status:** Proposed 2026-12-03. **Partly built 2026-12-05 (opt-in, off by default):** item 1 (engine lanes in adverts, `engines` capability) and item 2 for chat requests (classifier as an in-tier reorder rather than a `wEngine` score term, so it can never cross tiers; client policies), see [restructure plan](restructure/NEXUS-NODES-RESTRUCTURE.md) NR-1..NR-3. Items 3-5 open. Design: [brainstorm/04-nexus-integration-and-engine-routing.md](brainstorm/04-nexus-integration-and-engine-routing.md). Builds on ADR-033 and ADR-038.

### Context

ADR-038 prefers NEXUS when it is found (`preferNexusInCluster`, `filterNodesByEngine` in `agent_runs_exec.go`), but
adverts do not tell clients which kind of NEXUS lane a node offers, and no rule decides which requests benefit
from NEXUS (ToolCards save 47–52 % of tool-run tokens) and which are better served by Ollama.

### Decision (proposed)

1. Engine classes `ollama`, `nexus-proxy`, `nexus-native` and `nexus-swarm` in signed adverts. NEXUS-only models live
   in the `nexus/` namespace, and models are only labelled native after parity.
2. A heaviness score `h` per request: NEXUS at ≥ 0.45, Ollama at ≤ 0.30, hysteresis between them, scheduler weight
   `wEngine = 15`. The trust filter always runs first.
3. Dual-engine volunteers keep one memory ledger per device, and the ADR-039 caps remain upper bounds.
4. `convert` is a typed job, verified by re-conversion on a second node or by parity, and it respects licence flags.
5. A `dev` profile (`python3 scripts/p2p.py dev up`) for Windows and Linux Docker, with one owner-only named volume
   `p2p-projects`.

### Consequences

Fewer prompt tokens network-wide for tool-heavy runs. New advert fields and a classifier that must be measured on a
replayed trace before it becomes the default.

## ADR-042 — Automatic Gateway Clustering by Tier × Pool × Shard (Proposed)

* **Status:** Proposed 2026-12-03. **Built 2026-12-05 as opt-in (off by default):** shard placement, trust class in the key, cap, merge hysteresis, rebalance, admin status (`autocluster.go`, NR-4). The tier stays `Node.Cluster`; the shard is a separate label `Node.Shard`. Shard-aware routing is NR-6. Design: [brainstorm/05-auto-clustering.md](brainstorm/05-auto-clustering.md).

### Context

`GATEWAY_CLUSTERS` defaults to `edge:0,mid:16,apex:64`, and `Registry.assign` is static. Clusters are never created
as volunteers join.

### Decision (proposed)

1. A cluster is identified by (tier, pool, trust, shard). Setting `GATEWAY_AUTO_CLUSTERS=off|engine|total` (default
   `off`).
2. Sizes `GATEWAY_CLUSTER_SIZE_{OLLAMA,NEXUS,MIXED,TOTAL}` (default 8). A new shard opens when one is full, and
   shards merge below 0.5 N for longer than `MERGE_AFTER` (900 s). Shard count is capped at 64, and nodes with
   in-flight work never move.
3. N is sized by Erlang C, using `N = max(3, ceil(slots / slots_per_node))`.
4. The scheduler still ranks nodes. Shards add locality, failure isolation and per-shard inventories for
   federation and sync.

### Consequences

The network organises itself as it grows. Shard names and membership are new state that must stay stable under
churn, and they are off by default until the simulation and Docker experiments pass.

## ADR-043 — Repository Split: the private master repository for the Master Gateway and Frontend, Admin Scopes on Opted-In Gateways (Proposed)

* **Status:** Proposed 2026-12-03. Nothing is built. The private master repository already exists and holds ADR-032 phase 3 (the private master repository, #1, 2026-11-21), as the maintainer confirmed on 2026-12-03. Design: [brainstorm/06-repo-split-private-master.md](brainstorm/06-repo-split-private-master.md). Builds on ADR-032 and ADR-037.

### Context

The master gateway (ADR-032) and its frontend are planned to be private, while P2P-AI becomes the public release
repository. A fork would drift, and member-side code must stay auditable.

### Decision (proposed)

1. The private master repository **consumes** the public gateway Go module through a `gateway/ext` extension package, plus a shared
   `@p2p-ai/ui` package. It does not fork the gateway.
2. Member-side code (what an opted-in gateway runs) stays public. `GATEWAY_MASTER_ADMIN=off|observe|propose|apply`
   (default `off`). `apply` needs two signatures, an allow-list without node execution or trust changes, a nonce,
   an expiry and a target id.
3. Before the public switch: run `gitleaks --all`, then either `git filter-repo` or a fresh history.
4. P2P-AI-IDE-Private is a mirror, not a GitHub fork (a private fork of a public repo is not possible), and it runs
   autopilot as proposals only (ADR-022).

### Consequences

Clear open/closed boundary; the private repo must track public module versions.

## ADR-044 — Tool-Only Nodes as Run Orchestrators and One Sync Fabric (Proposed)

* **Status:** Proposed 2026-12-03. Nothing is built. Design: [brainstorm/07-tool-only-nodes-and-sync.md](brainstorm/07-tool-only-nodes-and-sync.md). Builds on ADR-037, ADR-039 and ADR-024.

### Decision (proposed)

1. A tools node (no model) may run an agent loop under a **run grant** that is signed and scoped: project version,
   token and time budget, search width and depth, trust floor, routing profile, expiry. Every model call still goes
   through the gateway scheduler, and the tools node never contacts model nodes directly.
2. One `syncfabric` package with four layers:
   * L1: signed Merkle anti-entropy for inventories.
   * L2: content-addressed workspaces (existing), extended to gateway ↔ gateway.
   * L3: CRDT boards (LWW, OR-Set, sequence) with hybrid logical clocks.
   * L4: swarm artifacts by digest.

   Federation sync of projects and boards is opt-in per project.

### Consequences

Sandbox capacity scales separately from model memory, and dev orchestrators can share boards. Signed deltas,
size caps and CRDT property tests are required.

## ADR-045 — Routing Profiles: Engine Combinations and Ladder Strategies (Proposed)

* **Status:** Proposed 2026-12-03. Nothing is built. Design: [brainstorm/08-private-frontend-and-routing-studio.md](brainstorm/08-private-frontend-and-routing-studio.md). The routing studio UI is private (ADR-043); the profile schema and its evaluation are public gateway code.

### Decision (proposed)

1. A strictly validated `routing_profile` JSON per project or request. It names the allowed engine lanes per role
   (planner, worker, verifier, summariser) over every combination of `ollama`, `nexus-proxy`, `nexus-native`
   (static or dynamic slicing) and tools nodes.
2. Strategies `fixed`, `tiered` and `climb` (existing `ROUTING_MODE`), plus `till_solved`, `ladder_up`,
   `ladder_updown` (AIMD with hysteresis), `council` (best of N) and `search` (ERA-style). The rungs are edge, mid,
   apex and distributed (tier 4).
3. Budgets are mandatory. Escalation signals: verifier failure, tool error loops, token entropy, timeouts. The ladder
   learns `P(solved | tier, task class)` from experience-store `route` records.

### Consequences

Illustrative numbers put climbing at about 1/6 of apex-only cost with a higher success rate. The real numbers must
come from the project eval set.

## ADR-046 — Licence Selection and Automatic Licence Detection (Proposed)

* **Status:** Proposed 2026-12-03. Nothing is built. Design: [brainstorm/12-license-selection-and-routing.md](brainstorm/12-license-selection-and-routing.md) D29, with the licensing vocabulary from nexus-engine's `registry/unx-license-flags.json` and its aggregation. This ADR owns the choice; the detection mechanism is the open question below.

### Decision (proposed)

1. A licence panel on the desktop app, the web app and `p2pai chat`. The person picks, per project and
   per request, the licences they accept, as checkboxes whose text states what the licence permits for the
   three uses that matter: use the model, copy its outputs into the project, redistribute the project.
   Commercial redistribution is not pre-ticked. A project that runs only on the owner's own machine gets an
   explicit "my own licences, nothing from the network" choice.
2. The end set is a **strict intersection**: the project's required licences, the account's accepted set and
   the request's accepted set. A request may narrow, never widen. This is the same rule the flow file uses —
   `approvals.writes` and `approvals.exec` can only narrow the owner's setting — and the same
   "strictest of gateway policy / owner / flow file / request" rule as the flow-file settings.
3. Detection is layered and never guesses: a signed UMD descriptor first, then a NEXUS component record,
   then weight metadata (GGUF `license`/`license_name`, safetensors, the node's Ollama `license`) read through
   the same sanitised path the gateway already uses, then a licence file at a commit when the weights came
   from a repository. Anything unrecognised becomes `unknown`, and `unknown` means ask — it never falls back
   to permissive. The whole SPDX expression is kept as evidence, and the most-restrictive union decides;
   `A OR B` records which branch the person chose.
4. The accepted set and the detection source are recorded per run (model id, descriptor id, flags, accepted
   set, outcome). Prompts and tool arguments are never logged.
5. `p2pai chat` takes `--licence` (repeatable), `--licence-any` and `--explain-licences`, and stops with a
   documented exit code and a one-line reason when project material would go to a model whose licence is
   unresolved, rather than inheriting a default from shell history.

### Consequences

* The person makes the choice in plain language about properties ("use, modify, copy outputs, redistribute")
  instead of reading a clause, and the network refuses to route around the choice.
* Detection is evidence, not proof: a volunteer's empty or stale `license` string must never be read as a
  permissive licence, so an empty field means `unknown` and a question, not a permission.
* Distribution and training stays a human check. The panel decides whether a model may be used at all; it
  must not decide whether the project may be redistributed.

### Security notes

Untrusted descriptor and metadata input (CWE-20, CWE-116); the licence decision is an authorization, so a
missing or spoofed field must deny, not allow (CWE-863, NIST AC-3, AC-6); requests cannot widen the
project's setting (CWE-269); detection results are returned only to a caller allowed to see the model, and
node names are never exposed for a licence filter (CWE-200); the decision is audited (NIST AU-2, AU-3) while
prompts stay out of logs (CWE-532). This record does not by itself make anything compliant with these
standards.

### Open question

Whether the accepted set lives on the account (one choice for all projects) or only on the project, and who
may change it. The design allows both, with the project as the default and the account as a fallback, but
the storage and the "who may change it" rule need a decision before the first build.

## ADR-047 — Licence-Based Request Routing (Proposed)

* **Status:** Proposed 2026-12-03. Nothing is built. Design: page 12 D30, building on ADR-045 and the
  `routing_profile` schema. This ADR owns the routing rule; ADR-046 owns the selection and detection.

### Decision (proposed)

1. Before a request is routed, the project's required licences and the accepted set are intersected with the
   model's flags. A model that cannot satisfy the intersection is not offered, whatever else its lane allows.
2. Outcomes are named and recorded: `routed`, `licence_denied`, `licence_unknown`, `licence_conflict` and
   `no_licence_compatible`. An unknown licence is not routed to a project that requires a named licence
   unless that project explicitly allowed unknown for this request. When no compatible model exists the run
   fails with a code and a record; there is no fallback to an incompatible model.
3. A built-in rule, mirroring nexus-engine's `UNX-SR-22` export gate, is on by default and is not
   configurable away per request: `unknown` plus a named requirement refuses; both `commercial-allowed` and
   `non-commercial` in one descriptor is self-contradictory and refuses; `non-commercial` against a project
   that requires `commercial-allowed` refuses. Copyleft and share-alike are a **warning with a consequence**
   (the project must adopt the same licence when it redistributes), not an automatic block.
4. `routing_profile` gains a fixed-key `licence` block (`required`, `accepted`, `unknown` as `ask` / `stop` /
   `allow-this-request`, `deny_use`, `on_unresolved`), or moves to a `routing_profile: 2` if the block changes
   the schema's fixed key sets. Values are enumerated or bounded and checked at validate time; an id that is
   not in the registry is an error, not a runtime surprise. The studio UI that produces the JSON stays
   private (ADR-043); the schema and evaluation are public gateway code.
5. `p2p.model_engine` keeps its exact contract (`any` | `nexus-proxy` | `ollama`, `400 invalid_request`
   otherwise). Licence is additive: a caller that does not set it behaves exactly as today, and
   `served_model_engine` still exposes only the engine kind, never node names.
6. An optional `licence` key in `P2P-AI.md`, documented in `docs/files/flow-file.md` and
   `universal-sandbox-and-flows-design.md` §6.3, with the same strict-key and strictest-of rules.
7. Every refusal and every route records the model, the descriptor it came from, the aggregated flags, the
   accepted set used and the outcome. The gateway never asserts a legal conclusion: it records declared facts
   and the decision taken, and the person who will ship the result remains the decision-maker.

### Consequences

* A request can no longer be silently routed into a licence the project cannot answer for; the failure is a
  named code, a reason and a record, and the alternatives are shown.
* The cost is a detector and a routing constraint before the first token, so a project that requires a named
  licence may find fewer compatible models — and the system says so instead of quietly using the wrong one.
* Licensing stays a human question about distribution and training. No automatic call decides whether a
  derivative is lawful.

### Security notes

Licence data is untrusted input from nodes and volunteers (CWE-20, CWE-345, CWE-347 when descriptors are
signed); the constraint is enforced server-side on every routing path, not in the UI (CWE-862, NIST AC-3,
AC-6); the refusal and the record are the audit trail (NIST AU-2, AU-3) without prompts or tool arguments in
logs (CWE-532); a user's own constraint is least-privilege, not a global ban, and is reversible (NIST AC-6,
CM-7). This record does not by itself make anything compliant with these standards.
## ADR-048 — Node Streaming and Context Hygiene: Adaptive Event Batching, Context Buckets, Cancel Reaches Prefill (Proposed)

* **Status:** Proposed 2026-12-03 (brainstorm Pass 6). Nothing is built. Evidence: [brainstorm/15-source-audit-hot-path.md](brainstorm/15-source-audit-hot-path.md) A1, A2, A6, A9; numbers in [brainstorm/calculations.md](brainstorm/calculations.md) §13 and §16.
* **Status update 2026-12-07:** Built: points 1 (sender goroutine) and 3 (cancel reaches prefill) are on by default; points 2 (Go node `ctx_buckets`, gateway `GATEWAY_CTX_AFFINITY`) and 4 (node `result_copy: on_request`) plus A7 (`concurrency_from_ollama`) and D2 (`kv_bytes_per_token`, gateway `GATEWAY_KV_EXACT`) are opt-in switches, off by default ([features/runtime-routing.md](features/runtime-routing.md)). The status stays Proposed until the PC measurements decide the defaults.

### Context

* The node flushes token events at 8 tokens or 200 ms (`executor.go:472`), and posts each batch synchronously
  (`node.go:277`). So per-job streaming is capped at `min(decode, 8 / round trip)`: 80 tok/s at 100 ms.
* Client `num_ctx` reaches Ollama unchanged (`node_attach.go:1336` → `ollama.go:360`). Any change of value reloads
  the model, which takes 55–62 s for Qwen2.5-32B on the reference PC.
* `Ollama.Stream` uses `context.Background()` (`ollama.go:376`, `:378`), so a cancel cannot stop prefill.

### Decision (proposed)

1. **One sender goroutine per job.** Each POST carries every token that accumulated while the previous one was in
   flight, bounded by `maxJobEvents` and the 8 MiB result cap. Hash and count checks are unchanged.
2. **Context buckets.** The node rounds `num_ctx` **up** to {2048, 4096, 8192, 16384, 32768, 65536, 131072},
   capped by the model's maximum. It reuses a loaded runner whose ctx is at least the request. The gateway prefers
   nodes already at that bucket (ctx affinity).
3. **Per-job cancellable context** passed into `Stream`, cancelled by `Executor.Cancel` and on gateway disconnect.
4. **The result copy (`result_gzip_b64`) is sent only on request.**

### Consequences

* Per-job streaming reaches the decode rate on WAN links. Reload thrash from near-equal ctx values disappears.
  Cancelled best-of-N branches free their slot at once.
* Rounding up uses more KV per slot. D2's exact accounting must see the bucket, not the request.
* Each part is node-local and measured by the fake-gateway tests in page 15 §8 before merging.

## ADR-049 — Bandwidth-Normalised Speed Score and Opt-In Tier Spill (Proposed)

* **Status:** Proposed 2026-12-03 (Pass 6). Nothing is built. Evidence: [brainstorm/15-source-audit-hot-path.md](brainstorm/15-source-audit-hot-path.md) A3, A4, A5.
* **Status update 2026-12-07:** Point 2 (tier spill) is built as `GATEWAY_TIER_SPILL_SEC`, default 0 = off ([features/runtime-routing.md](features/runtime-routing.md)). Points 1 and 3 are not built.
* **Status update 2026-12-08:** Point 1 is built opt-in as `GATEWAY_SPEED_SCORE=bandwidth` (default `tps`), with B_eff = tokens/s x the GB the gateway placed for the model. Point 3 is built (always on, same order): the request path builds no explain maps; `BenchmarkRank1024` went from 4.73 ms / 24,603 allocations to 1.92 ms / 2,075 per rank of 1,024 nodes. `maxTPS` was already computed once per pass.

### Decision (proposed)

1. Replace the per-node tok/s EWMA in the speed score (`scheduler.go:881`, `:556`) with
   `B_eff = tok/s × active bytes per token` of the model that produced the sample. Nodes are then compared by
   delivered memory bandwidth, not by how small their last model was.
2. Add `GATEWAY_TIER_SPILL_SEC` (default 0 = off). When a tier's best candidate has an expected wait above the
   threshold and a higher tier has an idle eligible node, the higher tier may take the job. Trust floors still apply
   first.
3. Build `why` explanation maps only when `explain` is requested, and cache `maxTPS` per ranking pass.

### Consequences

Big-model nodes stop losing up to 25 points for doing harder work. Spill trades a little apex capacity for lower
p95 wait, and it stays off until a trace replay shows the gain.

## ADR-050 — Prefix-Affinity Routing (Proposed)

* **Status:** Proposed 2026-12-03 (Pass 6). Nothing is built. Design: [brainstorm/15-source-audit-hot-path.md](brainstorm/15-source-audit-hot-path.md) §6 and [brainstorm/16-quantum-gates-tensor-networks-and-evolution.md](brainstorm/16-quantum-gates-tensor-networks-and-evolution.md) QG-5.
* **Status update 2026-12-07:** Built as the opt-in `GATEWAY_PREFIX_AFFINITY` (off by default; [features/runtime-routing.md](features/runtime-routing.md)). Stays Proposed until a trace replay measures the gain.

### Decision (proposed)

1. The gateway computes chained SHA-256 hashes of the request's prefix blocks with a per-gateway secret salt. It
   keeps an LRU map from hash to the nodes that recently served that prefix with the same model digest.
2. A `wPrefix` term (proposal: 20) is added to the score for nodes that hold the longest matching prefix.
   Rendezvous hashing spreads new prefixes evenly.
3. Only hashes are stored, never prompt text. The salt stops cross-gateway correlation (CWE-200).

### Consequences

Multi-step agent runs and shared system prompts stop re-reading their prefix: 12.5 s per step for 8k tokens on an
RTX 3060, 208 s on a CPU (calculations.md §16). Affinity can concentrate load, so the queue term still dominates
when a node is busy.

## ADR-051 — Registry Facade, Copy-on-Write Routing Snapshot and Gateway Package Seams (Proposed)

* **Status:** Proposed 2026-12-03 (Pass 6). Nothing is built. Design: [brainstorm/17-restructure-registry-snapshot-and-packages.md](brainstorm/17-restructure-registry-snapshot-and-packages.md).
* **Status update 2026-12-08:** D38 groundwork built: `BenchmarkRank1024` and the R-1 guard as a ratchet test.
* **Status update 2026-12-08 (later, owner choice "Registry restructure (ADR-051)"):** R-1 built (41 direct sites -> 0, `Reg.View`, hard grep guard); R-2 built opt-in (`GATEWAY_ROUTE_SNAPSHOT=on`, `route_snapshot.go`; the lease "CAS" is `AcquireKV`'s live re-check); RS-1 built (public `ext` + `gatewayrun` packages); RS-2 built in the private master repository (PR 32, `master/gateway` pins this repository's gateway). R-3 and R-4 are not built ([features/gateway-extensions.md](features/gateway-extensions.md)).
* **Status update 2026-12-12 (R-3 started, incremental):** three leaf sub-packages exist under `P2P-AI-Gateways/Go/internal/`: `sched` (until-solved-index ladder maths), `federation` (nested-hub limits, hub_path check, request chain, id pattern) and `master` (signed opt-in builder, released-profile verifier, master origin constants). Each is a pure move (`git mv`, then export) with forwarding aliases in package gateway (`sched_forward.go`, `federation_forward.go`, wrappers in `master_owner.go`), so no caller changed and behaviour is identical. `import_boundary_test.go` enforces the trust-line import rule. `registry`, `attach`, `api` and `agent` are NOT built: they need the `Server`/`Registry`/`Node` types (core.go) moved first, because 250 of 255 files reference them. Residual plan and measurements: [architecture.md](architecture.md) "Gateway package seams (R-3)". Tracked as PRC-F-28a..d in [page F](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md).
* **Status update 2026-12-12 (R-3 step 6):** `internal/agent` exists as a leaf slice: the code that checks and cleans model-written tool arguments, the repair format, the text tool-call reader and the tool-name allow-list now sit in a package that imports nothing of the gateway. `attach` is not started (no pure slice; it needs `Node`/`Registry`).
* **Status update 2026-12-12 (R-3 step 5):** `internal/api` exists as a leaf slice (token bucket, keyed rate limiter, auth-failure lockout, ADR-053 bounded-map helpers). The endpoints and `KeyStore` stay in gateway until `SharedState` is a leaf (PRC-F-28c).
* **Status update 2026-12-12 (R-3 step 4):** `internal/registry` exists as a leaf slice: the model catalog with digest pinning, the UMD block and the recommender moved out of `internal/gateway` (forwarding aliases left behind; `registry` may import only the leaf `licence`). `Node` and `Registry` themselves did not move: their unexported fields are read by 100+ methods across the scheduler, shared-registry, federation-hub and attach files, so the next step is to move their value types (`PlatformCaps`, `fitCard`, `nodeSched`, `SharedState`) as leaves first (PRC-F-28a).

### Context

The gateway is one Go package of 143 non-test files and 63,276 lines. Seven files outside the registry take its
mutex directly (29 sites) and read its node map (13 sites). Each request ranks every node under that one lock.

### Decision (proposed)

1. **R-1:** every outside reader uses registry methods. A CI grep guard forbids `.Reg.mu` outside the registry.
2. **R-2:** routing reads an immutable snapshot behind an `atomic.Pointer`, rebuilt at most every 50 ms or on a
   lease change. Leases use a per-node compare-and-swap on the in-flight count.
3. **R-3:** split the package along trust lines (`registry`, `sched`, `attach`, `api`, `agent`, `federation`,
   `master`). The private master repository then imports a tagged public module and adds `master` through a registration hook,
   instead of forking (refines ADR-043).
4. **R-4:** a node `jobstream` type owns the ADR-048 changes.

### Consequences

Requests rank in parallel. Routing data is at most 50 ms stale, and the lease CAS keeps capacity exact. The
public binary contains no master-only code. The moves are large but mechanical, and each step merges alone.

## ADR-052 — Routing Default: Climb from a Per-Class Best Start, Not the Yo-Yo Ladder (Proposed)

* **Status:** Proposed 2026-12-03 (Pass 7). It amends the default in proposed ADR-045 / [brainstorm 08](brainstorm/08-private-frontend-and-routing-studio.md) §4.5. The math is built: `scripts/capacity_model.py` section 17 and the private routing studio (`master/web/src/routing.ts` in the private master repository). Design: [brainstorm/12](brainstorm/18-private-master-audit-and-routing-studio.md) §4.

### Context

Page 08 proposed `ladder_updown` (the "yo-yo": down one rung after `s` straight successes, up after a failure) as
the default routing strategy. The ladder was then modelled exactly as a Markov chain over difficulty, start rung
and streak, on a 50/50 easy/hard stream with costs 1/4/16/64 and a fixed per-attempt overhead V:
* the yo-yo costs **26.5–43.1** units per task at V = 0, against **22.5** for climbing from the edge;
* it wins only at large V (32) with long runs of one task kind (rho 0.99): 67.8 against 90.8;
* choosing the start rung per task class costs 22.5 / 35.2 / 66.4 at V = 0 / 8 / 32;
* the previous task's class used as the class signal still beats the best yo-yo at rho 0.9 and 0.99.

### Decision (proposed)

1. The default strategy is `climb`, starting at `bestStart(posteriorP(class), V)`. The posteriors are the Beta
   posteriors per (task class, rung) from the experience store's `route` records. V is the measured per-attempt
   overhead (prompt re-read plus verifier).
2. In a session, the rung that solved the previous task is a class feature.
3. `ladder_updown` stays a selectable strategy for long runs of one task kind with expensive attempts.
4. The studio and any profile editor show the best start beside the strategy table.

### Consequences

Expected cost falls by 15–48 % against the yo-yo default at V ≤ 8 on the model stream. The result rests on
illustrative p values. Experiment queue row 21 (Brainstormed.md) replays measured `route` records before this
becomes Accepted.

**Status update 2026-12-08:** built opt-in for agent runs as `X-P2P-Route: climb-best[:tiers]` with
`X-P2P-Task-Class` (`climb_best.go`, [features/runtime-routing.md](features/runtime-routing.md) section 2.3). The
posteriors come from the gateway's own validated test results per (class, tier), with the pass-11 priors worth two
observations, not yet from experience-store `route` records (those name a model, not a rung). The default stays
unchanged (no route = no ladder). Point 2 and the studio column (point 4) are not built.

## ADR-053 — Bounded Security State Evicts or Refuses, Never Clears (Built in TypeScript and Go)

* **Status:** Proposed 2026-12-03 (Pass 7) as a codebase rule. Built in `decentralized/directory` and the private master registry (findings P7-S1, P7-S2, P7-S3). Go gateway audited and built 2026-12-07 (step 4, [features/bounded-security-state.md](features/bounded-security-state.md)): rate limiter, auth-failure lockouts, rendezvous budget (gateway and p2preach), licence-attestation pacing, account limiter. Design: [brainstorm/12](brainstorm/18-private-master-audit-and-routing-studio.md) §2.

### Context

Three bounded maps holding security state used `if (map.size > N) map.clear()`: the directory and registry rate
limiter, the Stuns probe pacing, and the rendezvous connect budget. It bounds memory (CWE-770), but filling the map
with fresh keys reset every client's limits at once. Every IPv6 address also counted as a separate source,
although one client usually holds a /64.

### Decision (proposed)

1. A bounded map of rate, pacing or quota state may **evict** entries that no longer matter, or the oldest or
   least recently used ones, and may **refuse** new keys (fail closed). It may never clear.
2. Per-source accounting keys an IPv6 address by its /64 (`rateKey`); exact-address checks keep the full address.
3. Each such map gets a test that fills it and checks that an earlier client's state survives.
4. Audit the Go gateway's limiters and caches for the same idiom on a machine with Go.

### Consequences

Floods cost an attacker one budget per real /64 instead of resetting everyone. Memory bounds are unchanged. The
pacing map can refuse probes for up to one minute under a genuine flood of 4,096 targets, and that is intended.

## ADR-054 — P2P-AI ↔ NEXUS Engine Profile Contract: Limits, Token Ledger, Tool-Safe Routing (Built; upstream asks Proposed)

* **Status:** Built 2026-12-04 (Pass 8) in the Go node and Go gateway (C1–C4). The upstream asks (U1–U3) are proposed
  to nexus-engine and not built there. Guide: [features/nexus-model-engine.md](features/nexus-model-engine.md) §2.1.
  Extends ADR-038 (E1–E3); E5 (engine-aware scoring) stays open.

### Context

An audit of both repositories (nexus-engine `a8fd0d7`) found that the integration worked but was blind in places:

1. The node did not know the proxy's C8 limits (`--p2p-max-tokens` 4096, `--p2p-max-body-bytes` 4 MiB,
   `--p2p-max-concurrent` 8). Each overrun cost a round trip to a certain 400/413/503 before the Ollama fallback,
   and the handshake itself counts against the proxy's concurrency cap, so a busy proxy answered it with 503 and the
   node took Nexus out of use although nothing was wrong.
2. The proxy reports what context packing saved (`x-nexus-original-tokens`, `-packed-tokens`, `-tokens-saved`), but
   the node dropped those headers, so the network had no measurement of Nexus's main benefit (rule: measure before
   optimizing).
3. The gateway gave tool requests to a `nexus-proxy` node whatever its features; a proxy without `tool-calls-out`
   answers without tool calls, so an agent step silently lost its tools.
4. Capabilities were re-sent only when the engine kind changed, so a proxy upgrade that changed features stayed
   invisible until the node restarted. A 501 (a route the build does not serve) took Nexus out of use.
5. The shared facts (profile name and version, features, routes, limits, copy names, headers) lived in two repositories
   with nothing to detect drift. The OS name differs: adverts use `mac`, tools and copies use `macos`.

### Decision

* **C1 limits.** Node keys `nexus_max_tokens` / `nexus_max_body_bytes` / `nexus_max_concurrent` with the proxy's
  defaults and ranges; an optional handshake `limits{}` record replaces them when valid. In `auto` an over-limit or
  over-concurrency call goes straight to Ollama; in forced `nexus-proxy` a token or body overrun fails locally. The
  in-flight slot is released exactly once on every path. A 503/429 handshake keeps the last state.
* **C2 token ledger.** The three headers become `nexus_tokens{original, packed, saved}` in the completed event (only
  from headers; the field is stripped from every backend chunk). The gateway re-validates and counts
  `p2p_gateway_nexus_prompt_tokens_total{cluster, kind}` for `nexus-proxy` nodes only; it never reaches clients.
* **C3 tool-safe routing.** The gateway keeps `Node.NexusFeatures` (strict allow-list, at most 32) and removes
  `nexus-proxy` nodes without `tool-calls-out` from the candidates of a request with tools. This can only remove a node,
  never add one (NIST AC-6). An explicit `model_engine: nexus-proxy` request with no tool-safe node fails closed.
* **C4 freshness and contract.** Capabilities are re-sent when the engine fingerprint (kind, profile version, engine
  version, features, limits) changes. 501 is a per-request failure. `deploy/nexus/profile-contract.json` pins the
  shared facts and `scripts/nexus_profile_contract.py check [--nexus-src DIR]` compares both trees (source text only,
  fail closed on anything not found).
* **Upstream asks (proposed to nexus-engine):** U1 send `limits{max_tokens, max_body_bytes, max_concurrent}` in the
  handshake (profile v1 compatible: an optional field); U2 let the handshake skip the concurrency cap or answer it
  first; U3 teach `verify_p2p_advert` the ADR-039 `role` and `open_slots` fields and document `mac` ↔ `macos`;
  run the contract checker in nexus-engine CI.

### Consequences

* Fewer wasted round trips: with the default 8-slot cap, a burst of 12 calls costs 4 local fallbacks instead of 4 HTTP
  503 answers (each one a TCP round trip plus the proxy's admission work).
* The saving of context packing becomes a number per cluster: `1 - packed/original` over any window, the input
  that ADR-038 E5 scoring needs.
* Tool requests never land on a node that cannot return tool calls. A cluster whose only nodes are such proxies refuses
  tool requests instead of answering them wrongly.
* Drift between the repositories becomes a failing check instead of a production surprise. The regex-based reader
  needs updating after large upstream refactors; it reports those as drift.
* Not done: the stage tool cards (`p2p.stage`, G5), an engine choice for plain inference (G6), and E5 scoring.

## ADR-055 — Per-Job Token Sender, Cancel Into Prefill, Node Event Body Floor (Built)

* **Status:** Built 2026-12-04 (Pass 9) in the Go node and Go gateway. Builds ADR-048 items A1 and A9
  ([brainstorm/09](brainstorm/15-source-audit-hot-path.md), [brainstorm/13](brainstorm/19-serving-phases-energy-and-queues.md) §1).
  The other node ports are not changed yet (D52).

### Context

1. **The streaming cap (A1).** `executor.go` made the stream callback POST every 8 tokens and wait for the answer.
   A job therefore streamed at most `8 / round trip` tokens per second: 80 tok/s at 100 ms from a GPU that decodes
   169 tok/s.
2. **Cancel did not reach prefill (A9).** `Ollama.Stream` ran with `context.Background()`, so `cancel_job` and
   shutdown were seen only at the next chunk. A cancelled 32k-token prompt kept an RTX 3060 busy for 49.9 s, in a
   slot the gateway already counted as free.
3. **The event body limit.** While building A1 we found that the gateway read `/v1/node/events` with
   `GATEWAY_MAX_BODY_BYTES`, whose floor is 1024. Larger batches could then be refused with 413, which fails the job.
   One old 8-token event of escaped characters could hit the same limit.

### Decision

* **One sender goroutine per job** (`executor_sender.go`):
  * The callback queues tokens and returns at once.
  * The first token is sent alone. After that, each event carries everything that accumulated during the previous
    POST, with at most 512 tokens and 16 KiB of JSON-encoded text (`encodedLen`, an upper bound) per event.
  * A tool call closes the batch before it, so order is kept.
  * With round trip ≈ 0, fewer than 8 tokens wait at most 25 ms.
  * `finish` drains the queue before `completed`. `abort` drops it on cancel or error.
  * Exactly one event is in flight per job, so order, `result_sha256` and `token_events` are unchanged.
* **A context per job:**
  * `Cancel` and `Shutdown` call `job.stopLocked`, which cancels it.
  * `Ollama.StreamCtx` and the NEXUS backend close the backend request at once, during prefill too.
  * A caller-cancelled request does not mark NEXUS down.
  * An error after a stop is reported with the stop code (`cancelled` or `unavailable`).
* **Gateway:** an authenticated peer's `/v1/node/events` body is read with `max(GATEWAY_MAX_BODY_BYTES, 64 KiB)`.
  The bound is fixed and applied only after session auth.
* **NODE-SPEC:** §3.3 has a "Token batching" paragraph. §11 Cancellation and Shutdown describe closing the request
  during prefill; the other ports *should* do the same.

### Security

* CWE-354 / NIST SI-7: event order and completeness are unchanged (one sender, ordered retries, hash and count
  checks).
* CWE-770 / CWE-400: bounded events (512 tokens, 16 KiB encoded), a queue bounded by the job's output cap, one
  goroutine per running job that ends on every path, and a fixed 64 KiB event read bound reachable only by
  authenticated peers.
* CWE-400: a cancelled or shut-down job no longer holds the GPU through its prefill.

### Consequences

* Measured in the mock (100 ms per event, 200 tokens in 1 s): 2.55 s → 1.21 s, 25 → 12 events, 78 → 165 tok/s. With
  a local gateway the event count is unchanged (39 vs 38 for 300 tokens). Cancel during a 30 s prefill: 0.20 s.
* Mutation checks: the old executor fails the rate test, `context.Background()` fails the prefill test, a raw-byte
  batch bound fails the encoded-size test, and a 1 KiB floor fails the gateway test.
* `TestShutdownAbandonsJobsStuckInOllama` became `TestShutdownStopsJobsStuckInOllama`: such a job is now stopped and
  the node drains. Abandoning remains only for a backend that ignores a closed request.
* Fewer events per job make the gateway's bounded per-job buffer (`maxJobEvents`) harder to overflow.
* Open: the live PC → VPS run, and the Python, TypeScript, Rust and C++ ports (D52).


## ADR-056 — License-Aware Routing: Digest-Pinned License Facts, Narrow-Only Request Policy, Receipts (Accepted; L0, facts and receipts Built)

* **Status:** Accepted 2026-12-08 (Pheonix: "Extend the existing registry"): ADR-056 is built on the ADR-046/047
  licence registry, not as a separate bit set. Built 2026-12-08: registry flags `no-host`, `host-is-distribution`,
  `distill-derivative`, `output-naming` and the id `mnpl-0.1`; rule L0 (`GATEWAY_LICENCE_SHARED_NETWORK`, default on);
  the facts file `deploy/model-licenses.json` (`GATEWAY_MODEL_LICENCES_FILE`,
  [configuration/model-licenses.md](configuration/model-licenses.md)); receipts `X-P2P-Model-License` /
  `X-P2P-License-Obligations` (`GATEWAY_LICENCE_RECEIPTS`); L-F1 (`licence` on the Qwen 3B candidates,
  `ollama_models.py --commercial-only`). The request side is the existing `licence` body object (LIC plan), not new
  headers; P3/P4 are not built.
* **Earlier status:** Proposed 2026-12-04 (Pass 10). The reference rules, golden tables and project license detection are
  built as `scripts/license_policy.py` (25 tests), with the generated tables in
  [brainstorm/license-matrix.md](brainstorm/license-matrix.md). The gateway, API and UI phases P1–P4 are proposed
  ([brainstorm/14](brainstorm/20-license-aware-routing.md)). Not legal advice.

### Context

1. **Model licenses differ, even within one family, and the network routes as if they did not.**
   * Qwen2.5 0.5B, 7B and 14B are Apache-2.0, but Qwen2.5 3B and Qwen2.5-Coder 3B are the non-commercial Qwen
     Research license.
   * Gemma 1–3 use the Gemma Terms, while Gemma 4 is Apache-2.0.
   * The MNPL forbids supplying the model as a hosted service even free of charge, so a public node may not serve it
     at all.
2. **The gateway knows nothing about licenses.**
   * `CatalogModel` (`models_catalog.go`) has a name, digest, VRAM and auto-provision, but no license.
   * `/api/show` drops Ollama's `license` field.
   * The shipped candidate list (`deploy/ollama-models.json`) and the web seed include the two non-commercial 3B
     models.
3. **Side models see user content** with a model the user did not choose (`GATEWAY_CONTEXT_POOL_SUMMARY_MODEL`,
   `GATEWAY_CONTEXT_POOL_EMBED_MODEL`, `GATEWAY_AUTOPILOT_ASSIST_MODELS`).
4. **The user's request:** pick the project license, tick acceptable model-license groups (like an effort selector),
   detect licenses automatically, and never pass work to a conflicting model.

### Decision

* **License is a property of the digest** (D53). The catalog gains `license` (an SPDX id or `LicenseRef-*`),
  `license_bits` and `training_data`. They are filled from a reviewed `deploy/model-licenses.json`, and an
  uncatalogued model is `UNKNOWN`.
* **Four layers** (D54):
  * L0 serving: `NO_HOST` is never served on a shared network (D56), and `HOST_IS_DIST` gets a receipt.
  * L1 use: `NC` is refused when the project is commercial, `DISTILL` when it trains on outputs.
  * L2 obligations: `ATTRIB` and `NAMING` are reported, never blocked.
  * L3 preferences: one strict-open option refuses `AUP|FIELD|MAU|GEO|HOST_IS_DIST`.
* **The rule** (D55):
  * `allowed ⇔ group ∈ ticked ∧ (bits & forbidden & ~(ATTRIB|NAMING)) = 0`, one AND per model, checked once per
    request.
  * A multi-stage job passes only if every stage passes: tiered draft, final, summary, embedding, failover re-plan and
    federation member.
* **Narrow-only policy** (D57): key policy ∩ project policy ∩ request (`X-P2P-Project-License`,
  `X-P2P-Accept-Licenses`, `X-P2P-License-Use`, or a `p2p.license` body object stripped before forwarding). This is
  the same pattern as `X-P2P-Trust`.
  * A refused named model gets 403 `license_conflict`.
  * Under `auto` or tiered routing, refused models are skipped and listed in the explain record.
* **Receipts** (D59): `X-P2P-Model-License` and `X-P2P-License-Obligations` on every answer. The license id and digest
  are stored with the job.
* **Project license detection runs on the client** (D60):
  * Signals: manifests, then SPDX headers, then LICENSE text.
  * Text score: min(word-set Dice, bigram Dice), accepted at ≥ 98 with a 2-point margin over the runner-up.
  * Disagreement goes to the user. Only the SPDX id is sent.
* **Defaults** (D61): commercial on, unknown off, strict-open never a default. A copyleft project gets a strict-open
  *suggestion*.
* **Model license detection runs at the gateway, from its own Ollama** (P4), using a model-license template set. A
  node's claimed license may only narrow (CWE-807).

### Security

* CWE-494: license facts live with the pinned digest in the operator-reviewed catalog.
* CWE-807: a node's license claim never widens what it may serve.
* CWE-639 / NIST AC-4: the request policy is narrow-only, and every routing stage uses filtered lists.
* CWE-636 / NIST SC-24: `UNKNOWN` is refused unless ticked. If the admissible share drives ρ' ≥ 1, the gateway refuses
  with 503 rather than queueing without bound (CWE-400).
* CWE-20 / CWE-674: exact group allow-list, and a bounded SPDX grammar (256 characters, 32 tokens).
* CWE-117 / CWE-79: error text is built only from allow-listed names.
* CWE-59 / CWE-22 / CWE-400 / CWE-1333 for detection:
  * top-level fixed names only, symlinks refused;
  * 256 KiB per file;
  * linear parsing with no backtracking regular expressions.
* NIST PT-2/PT-3: the project's LICENSE text never leaves the client.

### Consequences

* Measured on choosealicense.com (`bec700d`, 47 templates):
  * 45/47 are named correctly and 0 wrongly. AFL-3.0 and OSL-3.0 are handed back to the user as ambiguous.
  * CC-BY-4.0 vs CC-BY-SA-4.0 is 98.5 on word sets but 96.5 on bigrams, so word sets alone would confuse attribution
    with share-alike.
  * This repository's LICENSE is detected as Apache-2.0 (99.0 vs 94.4).
* On the reference table with equal capacity per model:
  * the default commercial policy keeps 81 % of models;
  * strict-open keeps 43 %, which makes a ρ 0.5 pool unstable. That is why strict-open is not a default.
* Mutation check: 5/5 mutants killed (margin rule, bigram term, `NO_HOST` always forbidden, symlink refusal, SPDX `OR`
  semantics).
* Open: P1–P5 (brainstorm/14 §10); a maintainer review of every catalog license entry; finding L-F1 (annotate or
  replace the two non-commercial 3B models in `deploy/ollama-models.json` and the web seed).

## ADR-057 — Built-In Native Sandbox: Own Helper, Per-OS Backends, No VM

* **Status:** Accepted 2026-12-06. The maintainer answered N1–N5 on 2026-12-06 (all as recommended) and said "go"
  the same day. NB1 (Linux backend), NB2 (runner and gateway wiring), NB3 (Windows MXC backend) and NB4 (desktop
  Built-in engine) built 2026-12-06; NB5 toolchain packs, NB6 macOS, NB7 public opt-in and web tools open.
* **Deciders:** the maintainer; thread "Plan built-in native sandbox for desktop app" (plan doc in the thread).
* **Sources:** OpenAI Codex `codex-rs/linux-sandbox` and `sandboxing` at tag `rust-v0.174.0` (Apache-2.0); Microsoft
  MXC (`mxc-sdk` 1.2.0, MIT); Landlock and seccomp kernel documentation; ADR-028 (isolation levels), ADR-035
  (per-OS copies), ADR-036 (Codex Windows helper and its JSON contract), ADR-037 (desktop sandbox pickers).

### Context

The all-in-one volunteer setup needs Docker or Podman for its sandbox container. Low-end computers often have
neither, and a VM costs memory they do not have. The Go gateway, Go node and `p2psandbox` are already native; what
was missing on a desktop was a way to confine each step (network cut-off, read limits, no escape) without a
container. Codex ships bubblewrap 0.11.2, which has CVE-2026-87766 (fixed in 0.12.0), and bubblewrap is LGPL.

### Decision

1. **N1 — own helper, per-OS backends.** One Rust helper, `p2p-nativebox` (`P2P-AI-Nodes/nativebox/`, own lockfile),
   called by `p2psandbox` for every step. Backends: `linux-native` (Landlock + seccomp-BPF + best-effort
   namespaces + rlimits, `execve` in place; no bubblewrap shipped) and `windows-mxc` (Microsoft MXC
   ProcessContainer, the ADR-036 JSON contract). macOS (Seatbelt) later. MXC is used on evidence: a PC spike passed
   6/6 before it was adopted.
2. **N2 — toolchain packs by default, host tools opt-in.** Steps read only system folders and their workspace; the
   host's own toolchains are not exposed or advertised until packs exist (NB5).
3. **N3 — private by default, public as a gateway opt-in.** The runner reports `isolation: host-os`, so gateways
   send code only with `GATEWAY_ACCEPT_HOST_RUNNERS`, and public-network code only with `GATEWAY_PUBLIC_HOST_CODE`.
4. **N4 — Linux and Windows first**; macOS when a Mac can test it.
5. **N5 — Auto = Docker if installed and the computer meets its minimum, else Built-in** (desktop `builtin.rs`).
6. The runner proves the sandbox at start-up and refuses to serve if any check fails (fail closed). A native
   runner reports its OS and CPU from the Go runtime; the gateway accepts `linux-native` only from Linux runners
   and Windows backends only from Windows runners.
7. Windows builds set `MXC_TELEMETRY_COMPONENT_PATH=""` so Microsoft's telemetry component is not embedded.

### Consequences

* Computers without a container engine can volunteer sandboxed work with the same gateway flow.
* Isolation is weaker than a container or VM: jobs share the desktop user's UID and kernel, `/proc` is visible on
  Linux and there are no cgroups. Operators decide with `GATEWAY_ACCEPT_HOST_RUNNERS`.
* `mxc-sdk` is young; it is pinned, and its `chrono` dependency (RUSTSEC-2026-0543, unmaintained) is an accepted risk.
* Docs: [features/native-sandbox.md](features/native-sandbox.md), [commands/p2p-nativebox.md](commands/p2p-nativebox.md).
  Evidence: `HistoryTest/runs/2026-12-06_124852Z_native-sandbox_f082615` (Linux e2e 10/10) and the runs listed there.

## ADR-058 — Remote Connectors and GitHub: Gateway Holds OAuth Tokens, Per-Key Consent, Approved Calls (Accepted)

* **Status:** Accepted 2026-12-07. The maintainer chose "Design + ADR first, then build", then answered C1–C5 the
  same day (C1, C4, C5 as recommended; C2 and C3 as recommended plus the other options as settings).
* **Deciders:** the maintainer; thread "Build private frontend and routing studio" (PRV-23f part 2).
* **Sources:** MCP authorization specification (latest, 2026-07-28); RFC 9728, 8707, 9207, 7009, 9700; GitHub
  remote MCP server docs; NEXUS Develop tab plan DEV-30 to DEV-32; ADR-033 (model host never holds caller rights).

### Context

The chat frontend and agent runs should reach a person's own services (GitHub first) through remote MCP servers that
need OAuth. The Go gateway has no OAuth client, no token store and no tool kind for a remote service.

### Decision (proposed)

1. Connectors are remote MCP servers listed by the operator (`GATEWAY_CONNECTORS_FILE`), off by default
   (`GATEWAY_CONNECTORS`). Key holders cannot add URLs.
2. The gateway is the OAuth 2.1 client: PKCE S256, RFC 8707 `resource`, RFC 9728 discovery, RFC 9207 `iss` check,
   Client ID Metadata Document or a pre-registered client id; no dynamic client registration.
3. Tokens are per key, encrypted at rest with AES-256-GCM (key file, additional data = key id + connector id), and
   never leave the gateway: not to the browser, the chat app's storage, logs or volunteer nodes.
4. Connector tools are a new toolkit kind `connector`, named `<connector>.<tool>`, limited to the operator's tool
   list; access class from the operator's list (server annotations are hints only).
5. Calls run in agent runs only when the request names the connector, each behind the digest-bound approval flow;
   Auto never approves them; results are fenced as data and mark the run as holding outside content.
6. GitHub is the first connector, read-only, through GitHub's remote MCP server.
7. C2 (answered 2026-12-07): runs holding connector data use trusted or private nodes by default; a per-key and
   per-chat `connector_trust` setting also offers `any` (after a warning) and `own` (private nodes only).
8. C3 (answered 2026-12-07): every write is approved; reads are approved once per connector per run by default; a
   per-key and per-chat `connector_approvals` setting also offers `every_call`.
9. C1, C4, C5 (answered 2026-12-07): GitHub first, then operator-listed registry entries; agent runs first, Ask chats
   later; token key file now, KMS later.

### Consequences

* People can use their own GitHub data in runs without giving tokens to the browser or to volunteers.
* The gateway now holds third-party tokens; a gateway compromise exposes them (mitigated by encryption at rest, a
  separate key file, short-lived tokens, revoke on disconnect, off by default).
* Docs: [features/chat-connectors-design.md](features/chat-connectors-design.md).

## ADR-059 — Scheduled Prompts and Shared Ratings: Sealed Gateway Schedules, Ask-Only Unattended Runs, Opt-In Ratings (Accepted)

* **Status:** Accepted 2026-12-07; the maintainer answered S1–S5 the same day (each as recommended, plus the other
  options as opt-in settings).
* **Deciders:** the maintainer; thread "Build private frontend and routing studio" (PRV-23l part 2).
* **Sources:** the private master's chat plan items H1 and C8; missions engine (ADR-022 X3); connector token store
  (ADR-058 CN1); NIST SP 800-38D, SP 800-57.

### Context

The chat app keeps chats in the browser. Recurring prompts must run while the browser is closed, and operators want
model-quality signals from people who agree to share ratings. The gateway has neither a per-key prompt scheduler
nor a feedback route.

### Decision

1. Schedules are off by default (`GATEWAY_SCHEDULES`) and need their own 32-byte key file
   (`GATEWAY_SCHEDULE_KEY_FILE`); prompts, instructions and answers are sealed with AES-256-GCM per field, with key
   id + schedule id + field as additional data; `GATEWAY_SCHEDULE_PLAIN` is an operator option with a warning (S2 A+B).
2. A schedule runs one Ask prompt by default (no tools, no files); read-only Plan runs and Auto runs are opt-in kinds,
   Auto behind `GATEWAY_SCHEDULE_AUTO`, the owner's per-project opt-in and the Autopilot guard (S1 A+B+C).
3. Repeat rules are hourly, daily, weekdays, weekly or once, in an IANA time zone, plus strict 5-field cron;
   at least 1 hour apart (S3 A+B+C).
4. Unattended prompts use trusted or private nodes by default, with `own`, `key` and `any` (after a warning) as
   options (S4 A+B).
5. Every run re-checks the key, model list, switch and caps; missed runs collapse into one late run; answers wait in
   a per-schedule inbox (50 answers, 2 MiB, 30 days) until the app saves them.
6. Ratings are off by default (`GATEWAY_FEEDBACK`) and opt-in in the app; a rating is up or down plus a reason from
   a closed list, only for the key's own recent jobs, with no key id or node id stored; an optional redacted comment and a guarded
   reputation feed are operator opt-ins (S5 A+B+C).

### Consequences

* Recurring prompts work with the browser closed; the gateway now holds those prompts and answers (sealed, separate
  key file, off by default).
* Operators get per-model up/down counts from people who opted in.
* Docs: [features/chat-schedules-feedback-design.md](features/chat-schedules-feedback-design.md).

## ADR-060 — Time-Boxed Approval Window and Run Trees for Agent Runs (Accepted)

* **Status:** Accepted 2026-12-07. B1–B4 answered: the recommended choice is the default and the others are options (writes-only and any-command windows, 2–4 h windows behind an operator switch, owner-only per project, an opt-in `spawn_agent` tool with at most 4 children one level deep). BW1 + BW2 built on the Go gateway 2026-12-07 (`approval_window.go`, `run_tree.go`; guide `docs/features/approval-window-run-trees.md`).
* **Deciders:** the maintainer; thread "Build private frontend and routing studio" (PRV-23g part 2).
* **Sources:** the private master's chat plan items A4 and A9; Autopilot auto-approve guard (`missions_approve_guard.go`).

### Context

Agent runs stop at every write for a person's approval, and runs started by missions or best-of-N attempts cannot
be shown under their parent.

### Decision (proposed)

1. Off by default (`GATEWAY_APPROVAL_WINDOW`). A project owner or editor opens a window of 15, 30 or 60 minutes for
   their key in one project; during it the gateway approves workspace writes that pass the Autopilot guard and
   check commands from the project's list (argv only, sandbox runner). `net`, connector, person-only and unknown
   calls still ask. The window ends on time, on request, on key or role loss and on restart. Every approval is
   audited.
2. Agent runs get a `parent` link (mission or run); gateway-started runs set it; a person may name a same-key
   `parent_run`; children can be listed and a tree cancelled.

### Consequences

* Long runs can work through a short, visible window without a click per file.
* Docs: [features/chat-bypass-subagents-design.md](features/chat-bypass-subagents-design.md).

## ADR-061 — NEXUS Receipts, Token Savings and Chat Memory (Accepted)

* **Status:** Accepted 2026-12-07. C1–C3 answered: the recommended choice is the default and the others are options (an admin receipts view without text, a NEXUS-only add-to-answer setting, an opt-in sealed gateway memory store).
* **Deciders:** the maintainer; thread "Build private frontend and routing studio" (PRV-23i).
* **Sources:** nexus-proxy exposed headers; node `nexus_backend.go` and `nexus_inject.go`; gateway `routing_inject.go`.

### Context

NEXUS answers carry `x-nexus-*` receipts, but only three token counts reach the gateway, and only as metrics.

### Decision (proposed)

1. The node forwards an allow-listed, bounded `nexus_receipt`; the gateway re-checks it and shows it with the
   token counts on the job record of the job's own key and in the stream comment; `/v1/usage` adds saved tokens.
2. Add to the answer uses the existing injection relay on NEXUS nodes and a stop-and-continue turn on Ollama nodes.
3. Memories live in the browser's encrypted vault, shown and editable, used as labelled notes in later turns.

### Consequences

* People see per-answer savings and receipts without node identities leaking.
* Docs: [features/chat-nexus-inspector-design.md](features/chat-nexus-inspector-design.md).
* Built 2026-12-07: NI1 (node receipt allow-list, job `nexus` field, stream comment, monthly savings), the C1 B admin
  receipts list (`GATEWAY_NEXUS_RECEIPTS_ADMIN`) and the C3 B sealed memory store (`GATEWAY_CHAT_MEMORY`):
  [features/nexus-receipts-chat-memory.md](features/nexus-receipts-chat-memory.md).

## ADR-062 — Media Generation Jobs on NEXUS Nodes with Gateway Safeguards (Accepted)

* **Status:** Accepted 2026-12-07. D1–D4 answered: image and speech first with music and video as operator-enabled kinds; trusted or private nodes by default, `own` as option and public nodes behind `GATEWAY_MEDIA_PUBLIC` with a warning; a node-only gate as an operator option for trusted and private nodes (signatures always required); likeness only on own private nodes with a NEXUS consent record.
* **Deciders:** the maintainer; thread "Build private frontend and routing studio" (PRV-23k).
* **Sources:** nexus-engine `docs/features/real-media-production.md`; the private master's chat plan items V4 and V5.

### Context

NEXUS runtimes can make images and speech with a locked content gate and signed provenance marks; P2P-AI has no
media path.

### Decision (proposed)

1. Off by default (`GATEWAY_MEDIA`). Media jobs (image and speech first) go to trusted or private nodes whose NEXUS
   runtime offers the kind.
2. The gateway runs its own locked child-safety prompt check before routing; the node's NEXUS gate runs again;
   outputs need a provenance mark signed by the node's pinned NEXUS key, a matching digest and valid file magic.
3. Outputs are the key's artifacts for 30 days; voice cloning and likeness are not offered over the network.

### Consequences

* People can create images and speech from the chat with marked, checked outputs.
* Docs: [features/chat-media-jobs-design.md](features/chat-media-jobs-design.md).
* **Built 2026-12-07 (MJ1 + MJ2):** gateway routes, gate, mark checks and artifacts; Go node `media_job` and the
  `media` capability ([features/media-jobs.md](features/media-jobs.md)). Deviations from the design: the node owner
  lists the kinds (`media_kinds`, NEXUS has no route reporting installed backends); the signing key is pinned through
  the authenticated capabilities report rather than the signed advert; video is refused in config; D4 passes a
  consent id only (no reference uploads). MJ3 (chat Create mode) is in the private master repository.

## ADR-063 — Offline Security Lab: Sandbox-Only Pentests of Your Own Code, No Network At All (Accepted)

* **Status:** Accepted 2026-12-08 21:08Z. The maintainer answered L1–L7 with "all three capabilities while retaining
  safety guards": every option is a setting, recommended options are defaults, no option lifts the lab envelope
  (design section 10.1). Nothing built.
* **Deciders:** the maintainer; thread "Plan sandbox-only local pentest runs".
* **Sources:** nexus-engine `docs/roadmap/ARTEX-INTEGRATION-PLAN.md` (ARTEX: AGPL-3.0 autonomous pentesting console;
  the 2026-12-08 owner decision kept it out of P2P-AI), `mcp_nx::engagement`, ADR-035, ADR-036, ADR-057,
  [features/agent-guardrail.md](features/agent-guardrail.md), [features/tool-score-gate.md](features/tool-score-gate.md).

### Context

The maintainer wants security test runs and pentests (with ARTEX or an engine like it) of a person's own code and apps
as a network addition, but only inside sandboxes with no network access at all, so the network can never attack
anyone else. Today's sandboxes already have no network, but `linux-native` and `codex-elevated` also block loopback,
so a target server and its tester cannot meet; there is no per-job egress proof, no attestation, no provably local
target intake and no way for an LLM-driven engine to reach a model offline.

### Decision

1. A new job kind `lab`: target and engine share one fresh network namespace whose only interface is `lo`; container
   backend first. Lab mode only tightens the sandbox (mandatory netns, no capabilities, stricter seccomp).
2. Targets only by upload (`file_id`) or stored project version/draft. No URL, host, IP or registry field exists in
   the API; the gateway never fetches for a lab.
3. Egress canaries before and after every lab and a runner-signed attestation; the gateway publishes no report
   without a verified one.
4. Fixed in-lab tool set; every tool that touches the target runs inside the lab; no internet tools, connectors or
   tool shares. Model calls for engines that need them go through a chat-only Unix-socket broker.
5. Engines are pluggable images; native engine first; ARTEX only arm's-length as an image inside a lab if L1 allows.
6. Off by default on the gateway (`GATEWAY_OFFLINE_LAB`), the runner (`P2P_SANDBOX_OFFLINE_LAB`) and in the desktop
   app ("Offline security lab (experimental)").
7. All L1–L7 options are supported as settings (ARTEX opt-in, placement own/own-only/any-attested, intake
   prebuilt/prepare, single-netns/internal lab network, approvals switch/every/auto, payloads keep/describe), each
   behind the same envelope.

### Consequences

* People can pentest their own code with real tools and an agent, and the worst a lab can attack is itself.
* Residual risks: host-kernel escape from a container, dishonest third-party runners, authorization is an attestation.
* Docs: [features/offline-security-lab-design.md](features/offline-security-lab-design.md).

## ADR-064 — Gateway Tool Executor: The Same Program Again, Confined, One Job Per Process (Accepted)

* **Status:** Accepted and built 2026-12-26 under the owner's rule to go with the recommended option.
* **Deciders:** thread "Finish network distributed runtime rows"; the maintainer can overrule.
* **Sources:** R-023, [features/gateway-tool-executor-design.md](features/gateway-tool-executor-design.md) (proposed this ADR),
  ADR-019, ADR-037, ADR-057.

### Context

The design planned a second service with a socket, signed jobs, a pinned manifest and copies of project files. The
gateway has only one kind of tool that reads foreign data with a third-party parser: the compose tools with their YAML
library. Tools that need a project's files already run in the sandboxes of nodes.

### Decision

1. The gateway starts **its own program** again with one fixed argument, for one job, with pipes only. No socket, so no
   peer check, signature or replay cache is needed, and nothing new has to be deployed.
2. The child takes its rights away before it reads the job: a system call allow-list, `no_new_privs`, resource limits.
3. A start-up test proves the confinement, otherwise the gateway does not start (fail closed).
4. The child only turns YAML into JSON. The policy that decides what is allowed stays in the gateway.
5. Off by default (`GATEWAY_EXEC_GATEWAY=off|readonly`), Linux on amd64 and arm64 only.

### Consequences

* A fault in the YAML library no longer reaches the gateway's keys. Cost: about 3 ms per compose file.
* Tools with file or write access stay on nodes. A later slice would need its own decision.
* Docs: [features/gateway-tool-executor.md](features/gateway-tool-executor.md).
