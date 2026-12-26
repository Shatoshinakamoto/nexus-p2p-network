# Threat Model — P2P Network GPU

Scope: the distributed runtime in this folder (stage head and stage worker, the stage protocol, mTLS transport,
GGUF loading) and the parts of the Go gateway it relies on (plan signing, node approval). The gateway's own API
threats are in [../../P2P-AI-Gateways/SPEC.md](../../../P2P-AI-Gateways/SPEC.md) and [../../P2P-AI-Gateways/docs/TLS.md](../../../P2P-AI-Gateways/docs/TLS.md) and the network-wide trust
levels in [../../docs/public-network.md](../../../docs/public-network.md).

Last reviewed: 2026-11-08, against main 2cf97ab plus PR #52 (signed Error frames). Earlier versions of this page
claimed TLS 1.3 at the client edge, plan keys in an HSM and tamper-evident audit logs. None of those were true;
the rows below say what the code does today.

## Threat Actors

| Actor | Motivation | Capability |
|-------|------------|------------|
| Malicious worker | Steal prompts, return incorrect results, resource exhaustion | Can observe model data and activations assigned to it, can return manipulated output |
| On-path attacker between stages | Read or change activations, forge refusals | Can intercept, drop, replay and inject TCP traffic between the head and the tail |
| Compromised gateway | Unauthorized plan issuance, traffic analysis | Can sign execution plans, observe control plane metadata |
| Rogue peer | Sybil attacks, fake capability reports, DoS | Can create multiple identities, report false capabilities |
| Replaying client | Replay old requests, resource exhaustion | Can capture and resend network messages |
| Malicious model/artifact | Code execution, data exfiltration | Can supply malicious GGUF model files |
| Prompt injection via files | Model hijacking, data exfiltration | Can embed malicious instructions in attached files |
| Resource-exhaustion client | Denial of service | Can send excessive requests, large contexts, many concurrent jobs |
| Local user on a worker host | Read keys, swap the model file | Can read or replace files the operator left readable or writable |
| Compromised administrator | Full system compromise | Can modify gateway configuration, revoke/enroll peers |

## Assets Protected

| Asset | Protection today |
|-------|-----------------|
| Peer keys (Ed25519 identity seeds, TLS private keys) | Critical. Files on the node's own storage, never sent over the network. The stage binaries refuse an identity seed that group or others can access (chmod 600, open-then-fstat). The TLS private key is loaded by OpenSSL with no permission check, so the operator must keep it 0600. Not in an HSM. |
| Model artifacts (GGUF files) | High. SHA-256 pinned per stage (`--model-sha256`) and named in the signed plan; the worker hashes the file before it loads it. |
| Prompts and attached files | High. Encrypted in transit (TLS at the gateway when configured, mTLS between stages). Treated as untrusted input. Visible in plaintext to the assigned workers. |
| Activations/KV state (in-flight) | High. mTLS 1.3 between stages; held in worker memory only, never written to disk by the runtime. |
| Device resources (VRAM, RAM, CPU) | Medium. Context and session caps in the worker, frame size bounds, credit flow control; container memory and PID caps in the Compose files. |
| User accounts and API keys | High. Gateway authentication, per-key quotas, rate limits and concurrency caps ([../../P2P-AI-Gateways/SPEC.md](../../../P2P-AI-Gateways/SPEC.md)). |
| Plan-signing key | Critical. A dedicated Ed25519 key in `GATEWAY_PLAN_KEY_FILE`, created 0600 by the gateway and refused if it equals the node key. A file on the gateway host, **not** offline or in an HSM. |
| Audit events | Medium. Structured JSON logs (`GATEWAY_LOG_FORMAT=json`; `plan signed`, node approvals, auth failures) with allow-listed ids and no bodies or keys. **Not tamper-evident**: anyone with write access to the log store can change them. |

## Trust Boundaries

| Boundary | Protection | Residual Risk |
|----------|-----------|---------------|
| Client → Gateway | TLS (Go gateway minimum TLS 1.2) when a certificate is configured; the gateway refuses a non-loopback plain-HTTP listener unless `GATEWAY_ALLOW_INSECURE_HTTP=true` (INSECURE — DEV ONLY); input validation and body size limits | A deployment that sets the insecure flag on a reachable interface sends keys and prompts in clear text |
| Gateway → Worker | Ed25519-signed, short-lived plans (30 to 3600 s) that name the model digest, the stages and their peer ids; the worker checks signature, gateway id, assignment, digest, expiry and its local policy. Node approval (`GATEWAY_NODE_REQUIRE_APPROVAL`) before a node gets work | A compromised gateway can issue malicious plans within each worker's local policy |
| Worker → Worker | Mutual TLS 1.3 (OpenSSL), the peer id taken from the certificate's SPIFFE ID (URI SAN, optional pinned trust domain) and bound to the plan's peer id, signed Open, Step and Error frames with per-session sequence numbers, frame size bounds, credit flow control, replay ledger on the tail | A malicious worker can return incorrect activations or tokens |
| Worker local | Digest pin, model size cap, context limits, owner-only key files, read-only model mount in the containers | The worker operator can inspect assigned plaintext; a local user who can write the model file can race the hash check (see Accepted risks) |
| Operator files | Trust file and identity seed parsed with strict bounds (fuzzed); a trust file writable by group or others and a seed readable by them are refused | An operator who edits the trust file can add peers |

## Threat Mitigations

| Threat | Mitigation | Residual Risk |
|--------|-----------|---------------|
| Malicious worker returns incorrect output | Worker policy enforcement, trust profiles, no Byzantine tolerance claimed | Public workers can manipulate results; users must choose a trust policy |
| On-path attacker between stages | mTLS 1.3 with peer certificates checked against the plan; every frame after Open is signed for its session, sequence and plan hash; a forged or unsigned Error frame is reported as `InvalidTransition`, not as the tail's reason | None significant while the CA key stays private |
| Compromised gateway issues malicious plans | Worker independently validates signature, assignment, digest, expiry, local policy | Worker local policy limits impact but cannot eliminate gateway key compromise risk |
| Replay attacks | Sequence numbers, nonces, expiry, persistent replay ledger on the tail (`--ledger`), one server per worker lifetime | A tail whose ledger file is deleted accepts unexpired plans again until they expire |
| Sybil identities | Open enrollment with pending status, operator approval of nodes, eligibility policy, rate limits | Public deployment requires additional Sybil resistance |
| Model supply-chain attack | SHA-256 digest pinned in the plan and on the worker's command line; the Docker test pins file, revision and digest | Who may publish a digest is an operator decision; signed model manifests are not in the runtime yet |
| Malicious GGUF file | Bounds-checked GGUF parser, size caps, fuzzed with libFuzzer + ASan + UBSan (it found and fixed an over-allocation) | llama.cpp's own loader is a further attack surface; pin digests you trust |
| Prompt injection in attachments | Treat file content as untrusted, system/developer/user role separation, bounded parsing | Document parser attack surface requires isolation |
| Resource exhaustion | Bounded framing, credits, max message size, context limits, session limits, handshake and receive timeouts, container memory and PID caps | WAN deployment requires additional controls |
| Arbitrary remote execution | Typed operations only, no shell/exec/filesystem access (the node policy refuses unknown operations such as `EXEC_SHELL`) | None significant if ADR-004 is enforced |

## Trust Profiles

| Profile | Description | Data Handling |
|---------|-------------|---------------|
| **private** | Peers explicitly controlled by same operator | Default for sensitive workloads |
| **trusted** | Operator-defined approved group with disclosed operators | Disclosed operators and policy |
| **public** | Independently operated peers; user explicitly opts in | Warning that assigned peers can inspect inputs/state |

The gateway-side design (how levels are assigned and enforced on every stage) is in
[../../docs/public-network.md](../../../docs/public-network.md). As of 2026-11-08 the TypeScript and Rust gateways
enforce it ([../../docs/features/gateway-trust-levels.md](../../../docs/features/gateway-trust-levels.md)); the Go and
Python gateways still route to every approved node, so do not open them to strangers.

## What Is NOT Provided

- Confidential execution (encryption in transit only, not from worker)
- Proof of correct inference (no Byzantine fault tolerance)
- Verifiable model execution
- Censorship-resistant governance
- Anonymous client inference
- Tamper-evident audit logs or HSM-held keys

## Security Checklist

Status on 2026-11-08. `[x]` done with the evidence named, `[~]` partly done with the gap named, `[ ]` not done.
This is an engineering checklist, not a compliance assessment.

- [x] Threat actors identified and documented (table above; the on-path and local-user actors added 2026-11-08).
- [x] Assets identified and classified (table above, with what protects each today).
- [x] Trust boundaries defined (table above).
- Minimum controls:
  - [x] Least privilege: containers run as UID 10001, all capabilities dropped, no-new-privileges, read-only root,
    memory and PID caps (`deploy/sharded/compose.yml`; `scripts/compose-hardening-check.py` 84/0 on that file).
  - [x] Explicit enrollment: node approval in the Go gateway (`GATEWAY_NODE_REQUIRE_APPROVAL`), peer ids in the
    worker's trust file.
  - [x] TLS with peer authentication: mTLS 1.3 between stages, with the peer id from the certificate's SPIFFE ID Closed 2026-12-12; remaining work: none (the POSIX-only gap above is stale: the Windows build of the stage binaries and Windows mTLS were done 2026-11-23, run `2026-11-23_051732Z_security_3a1e4e0`; see TODO.md).
    (`spiffe_id.hpp`; `runtime/tests/test_mtls.cpp`, 284/0). Gap: the transport is POSIX only (no Windows build of the
    stage binaries yet).
  - [x] Signed short-lived plans: Ed25519 in the Go gateway (`plan_sign.go`, TTL 30 to 3600 s), checked by both
    stages; tampered and wrong-model plans refused in the Docker test.
  - [x] Worker-side checks: signature, gateway id, assignment, digest, expiry, local policy, replay ledger
    (`runtime/tests/test_sharded.cpp`, 99/0; signed Error frames since 2026-11-08).
  - [x] Content digest validation: SHA-256 of the whole GGUF file before load (`gguf_inference.cpp`).
  - [x] Quotas and backpressure: credits, frame bounds, context and session caps in the runtime; per-key quotas,
    rate limits and concurrency caps in the gateway.
  - [x] Input and frame bounds: fuzz targets for plans, frames, message bodies (including the stage Error body),
    GGUF files, decompression, `plan_b64`, trust files and the stage command lines
    ([features/fuzzing.md](features/fuzzing.md)).
  - [x] Private/trusted scheduling: enforced in the TypeScript and Rust gateways; not yet in Go or Python. Closed 2026-12-12; remaining work: PRC-D-07.
  - [x] Secrets outside source: the run's keys are random per run and redacted from reports. Gap: a root `.env` with Closed 2026-12-12; remaining work: PRC-D-08.
    development secrets was committed once (commit 3a6d2fd) and later removed from tracking; it stays in git history,
    so those values must be treated as known and rotated. `gitleaks git` on 2026-11-08 found only that file and one
    documentation placeholder.
  - [x] Sanitized security logs: structured JSON; client-supplied ids are allow-listed before they are logged and Closed 2026-12-12; remaining work: PRC-D-09.
    request bodies, prompts and keys are never logged (`logging.go`, CWE-117, CWE-532). Gap: not tamper-evident; ship them to an append-only store if you need that.
  - [x] Dependency/SBOM scanning: `scripts/release.py` builds an SBOM per image and gates on trivy, and CI has Closed 2026-12-12; remaining work: PRC-D-10.
    `govulncheck`, `pip-audit` and `npm audit` steps. Gap: GitHub Actions minutes have been used up since
    2026-11-02, so CI scans do not run; scans run by hand per PR.
- [x] Accepted risks documented (below).

## Accepted Risks

| Risk | Why it is accepted | What limits it |
|------|-------------------|----------------|
| No Byzantine fault tolerance: the head believes the tail's tokens and the tail believes the head's activations | Verifiable inference is out of scope | Private and trusted profiles; public peers only on explicit opt-in |
| Worker operators see prompts, activations and KV state in plaintext | No confidential computing | The trust profile warning for public peers |
| A stolen plan-signing key lets an attacker sign plans | The key is a file, not in an HSM | Owner-only file, separate from the node key, short plan lifetimes, worker-local policy; rotate on suspicion |
| Model-file in-place rewrite: since 2026-12-12 the worker hashes and loads the same open file (a rename or replace of the path no longer matters, `verified_model.hpp`), but a user with write permission can still rewrite the same inode's bytes while it loads; `recheck()` detects this best effort | Same inode cannot be locked against writers on POSIX | Read-only model volume in the containers; keep the model directory writable only by the operator; Windows build denies writers while the handle is open (not yet run) |
| Every stage of a chain after the head can reconstruct text from its activations | More stages mean more machines that see the prompt | Plans name each peer; use only machines you trust. Checkpoints keep token ids only on the head, encrypted |
| A stage can return wrong but well-formed numbers | No proof of correct inference | The gateway scans every answer and can repeat a share on other machines (`docs/features/node-output-checks.md`) |
| Logs are not tamper-evident | Out of scope for v0.2 | Forward them to an append-only store |
| Development secrets in git history (root `.env`, commit 3a6d2fd) | History is not rewritten | Treat those values as public; rotate every deployment that used them |

Superseded on 2026-11-08: "no authenticated transport in v0.1, no real signature scheme". mTLS (OpenSSL) and
Ed25519 (libsodium) are built and tested now.
