# Contributing to P2P Network GPU

Thank you for your interest in contributing! P2P Network GPU is an
open-source distributed AI inference network. This guide explains how to
contribute code, documentation, and improvements.

---

## Table of Contents

1. [Code of Conduct](#code-of-conduct)
2. [Getting Started](#getting-started)
3. [Development Workflow](#development-workflow)
4. [Coding Standards](#coding-standards)
5. [Security Standards](#security-standards)
6. [Documentation Requirements](#documentation-requirements)
7. [Testing Requirements](#testing-requirements)
8. [Submitting a Pull Request](#submitting-a-pull-request)
9. [Architecture Decisions](#architecture-decisions-adrs)

---

## Code of Conduct

We follow a contributor-friendly, security-first code of conduct:
- Be respectful and inclusive
- Security issues are reported privately (see [Security](#security-standards))
- No arbitrary remote execution — typed operations only
- Model identity is always cryptographic digest, never name

---

## Getting Started

### 1. Read the Core Documents

Read these in order:

1. `AI_INSTRUCTIONS.md` — engineering rules and role
2. `PROJECT_MEMORY.md` (each project) — durable facts and status
3. `docs/DECISIONS.md` — architecture decisions (ADRs), one copy for the whole repository
4. `docs/MASTER-TODO.md` — everything still to do, with who is working on what;
   `P2P-AI-Distributed/CPP/docs/ROADMAP.md` — milestones of the sharded runtime
5. `TODO.md` (each project) — implementation progress
6. `STATUS.md` — current status and handoff log

### 2. Set Up Your Environment

See `BUILD.md` for build instructions and [docs/tutorials/contributor-setup.md](docs/tutorials/contributor-setup.md) for a full walk-through (toolchains per OS, first build, workflow); per-language commands are in [docs/tutorials/language-dev-guide.md](docs/tutorials/language-dev-guide.md).

**Project A (C++20 Runtime):**
```bash
cd P2P-AI-Distributed/CPP
make test smoke
```

**Gateways (Go reference gateway):**
```bash
cd P2P-AI-Gateways/Go
go vet ./... && go test ./...
```

To build and test everything at once, run `scripts/test-all.sh` (or `scripts/test-all.ps1` on Windows).

### 3. Pick an Issue

Look at `docs/MASTER-TODO.md` for items marked `[ ]` (not started), or `TODO.md` in a project.
Comment on the issue to claim it before starting work.

---


## Developer Certificate of Origin (DCO)

Decided by the maintainer on 2026-12-12 (roadmap PRC-G-09, requirement R-017): every commit must be signed off
under the [Developer Certificate of Origin 1.1](https://developercertificate.org/). Signing off states that you
wrote the change or otherwise have the right to submit it under the project's licence.

- Add the line with `git commit -s` (or `git commit --amend -s` for the last commit,
  `git rebase --signoff <base>` for several). It reads `Signed-off-by: Your Name <you@example.org>`
  and must use the same email as the commit author.
- The local CI runs `python3 -I scripts/check_dco.py`, which fails on any non-merge commit made on or after
  2026-12-13 without a matching sign-off. Check a branch before pushing with
  `python3 -I scripts/check_dco.py --range origin/main..HEAD`.
- There is no separate CLA to sign.

## Development Workflow

### For Project A (C++20)

1. Make changes to headers in `runtime/include/p2pgpu/`
2. Add tests to `runtime/tests/test_runtime.cpp`
3. Update `Makefile` if new source files are added
4. Run `make test smoke`
5. Update `docs/TODO.md`, `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`

### For the gateways and the Go node

1. Make changes to `P2P-AI-Gateways/Go/internal/gateway/` or `P2P-AI-Nodes/Go/internal/node/`
   (a gateway API change goes into all four gateway languages; see `P2P-AI-Gateways/SPEC.md`)
2. Add `_test.go` files alongside your package
3. Run `gofmt -l .`, `go vet ./...`, `go test ./...`
4. Update `docs/TODO.md`, `docs/CHANGELOG.md`

### For Documentation

1. Follow the structure in `CLAUDE.md` Section 5
2. Every feature needs a page in `docs/features/`
3. Every command needs a page in `docs/commands/`
4. Every config file needs a page in `docs/configuration/`
5. Update `docs/CHANGELOG.md` with the change

---

## Coding Standards

All code must follow `CLAUDE.md` (secure development standards):

### File Headers

Every new file must have a header comment with:
- Purpose of the file and where it fits in the project
- Inputs, outputs, and trust boundaries it touches
- Security controls it implements (with standard references)
- Dependencies it relies on and why they were chosen

### Function Documentation

Use the language's docstring standard. Each function must document:
- What it does, each parameter (type, allowed values), return value, exceptions
- Preconditions and assumptions (e.g., "caller must be authenticated")
- **Security:** what threats it defends against and how

### Inline Comments

- Explain *why*, not just restate the code
- Mark security-relevant lines with `SECURITY:` tag
- Mark insecure-but-required workarounds with `SECURITY-WARNING:`
- Mark follow-ups with `TODO(security):`

### Error Handling

- Use `Result<T>`/`Status` in C++ (no exceptions on trust boundaries)
- Return explicit errors in Go (no panic on trust boundaries)
- Fail securely (closed); no stack traces in user-facing errors
- Never log secrets or PII

### Security Rules (Subset)

- Validate all untrusted input with allow-lists at trust boundaries
- Use parameterized queries — never string-built queries
- Never pass untrusted data to `eval`, `exec`, `system`, `shell=True`
- Password storage: Argon2id, scrypt, bcrypt, or PBKDF2 — never plain hashes
- Approved algorithms: AES-GCM, ChaCha20-Poly1305, RSA ≥ 3072, ECDSA/ECDH P-256+, SHA-256+
- Prohibited: MD5, SHA-1 (for security), DES/3DES, RC4, ECB mode, hard-coded IVs/keys
- Never hard-code credentials; use environment variables or secrets manager
- Fail securely (closed); log security-relevant events with timestamps
- Run as non-root; drop capabilities not needed

---

## Security Standards

P2P Network GPU is a distributed AI system handling potentially sensitive
prompts, files, and model data. Security is **not optional**.

### Threat Model

We consider these threat actors:
- Malicious or compromised gateway
- Malicious worker
- Rogue peer
- Replaying client
- Malicious model/artifact
- Prompt injection in attached files
- Resource-exhaustion client
- Compromised administrator

### Required Controls

| Control | Standard |
|---------|----------|
| Authenticated, encrypted transport | TLS 1.3, NIST SC-13 |
| Signed execution plans | Ed25519, NIST SP 800-57 |
| Worker-side authorization | Deny-by-default, NIST AC-3 |
| Model digest identity | SHA-256, ADR-005 |
| No arbitrary execution | Typed ops only, ADR-004, CWE-78 |
| Input validation | Allow-lists, CWE-20 |
| Resource limits | Caps, credits, CWE-400 |
| Audit logging | Sanitized logs, NIST AU |
| SBOM + dependency scanning | Supply chain, NIST SP 800-161 |

### Reporting Security Issues

**Do not open public issues for security vulnerabilities.**
Email security concerns privately to the project maintainers.

---

## Documentation Requirements

Documentation is part of "done" — not an extra. Every change must include:

### For Code Changes

- [ ] Code comments per CLAUDE.md Section 4
- [ ] `docs/CHANGELOG.md` entry (Keep a Changelog format)
- [ ] `docs/SECURITY-LOG.md` entry (if security-relevant)
- [ ] `docs/TODO.md` updated

### For New Features

- [ ] `docs/features/<feature>.md` — overview, how it works, security, usage, dependencies, limitations, troubleshooting
- [ ] `docs/api-reference.md` updated (if API changed)
- [ ] `docs/network-api.md` updated (if network calls changed)
- [ ] `docs/commands/<command>.md` (if new CLI command)
- [ ] `docs/configuration/<file>.md` (if new config file)
- [ ] `docs/README.md` index updated

### For Bug Fixes

- [ ] `docs/CHANGELOG.md` entry
- [ ] Test added to prevent regression
- [ ] `docs/SECURITY-LOG.md` if security-related

---

## Testing Requirements

### C++ (Project A)

- [ ] Unit tests in `runtime/tests/test_runtime.cpp`
- [ ] Negative/security tests included (not just happy path)
- [ ] `make test` passes
- [ ] `make smoke` passes
- [ ] ASan + UBSan build clean (when available)

### Go (Project B)

- [ ] `_test.go` files alongside each package
- [ ] `go vet ./...` passes
- [ ] `go test ./...` passes
- [ ] `gofmt -l .` shows no formatting issues

### All Contributions

- [ ] No new dependencies without security review
- [ ] All inputs validated at trust boundaries
- [ ] Error states explicit, not silent
- [ ] Security-relevant lines tagged with `SECURITY:`

---

## Submitting a Pull Request

### 1. Create a Branch

```bash
git checkout -b feature/your-descriptive-name
```

### 2. Make Your Changes

Follow the coding and documentation standards above.

### 3. Update STATUS.md (Maintainers Only)

If you're a maintainer, update `STATUS.md` with:
- New files created/modified
- Items completed from `TODO.md`
- Any architecture decisions made

### 4. Open a Pull Request

- Title: `feat: <short description>` or `fix: <short description>`
- Body: Describe what changed, why, and how to test
- Link to any related issues
- Include `Security Notes` section if security-relevant

### 5. Review Process

- Maintainers review for security, correctness, documentation
- CI runs tests (when configured)
- Address review comments
- Maintainer merges after approval

---

## Architecture Decisions (ADRs)

Key decisions you must not silently change:

| ADR | Decision |
|-----|----------|
| ADR-001 | Gateway is control plane only; never relays tensor payloads |
| ADR-002 | Pipeline parallelism first |
| ADR-003 | Backend-neutral runtime |
| ADR-004 | No arbitrary remote execution |
| ADR-005 | Model identity = cryptographic digest |
| ADR-006 | Worker independently enforces policy |
| ADR-007 | Failure recovery = abort + reschedule |
| ADR-008 | Control/data plane separation |
| ADR-014 | Ollama-compatible API facade (no fork initially) |

If your change conflicts with an ADR, document the conflict explicitly before
implementing it (AI_INSTRUCTIONS rule 20).

---

## Questions?

- Open a discussion issue for general questions
- Email maintainers for security concerns
- Read `AI_INSTRUCTIONS.md` for the engineering role and rules
- Read `CLAUDE.md` for security standards
