# Security Policy - P2P Network GPU

## Supported Versions

| Version | Supported | Notes |
|---------|-----------|-------|
| v0.1.0 (current) | Yes | Pre-release; not for production use |
| Unreleased | Yes | Active development |

> **Warning:** This project is in pre-release (v0.1.0). It is **not** suitable for production use, especially on untrusted networks. Attached nodes sign in with their own key and every job is signed, but the gateway speaks plain HTTP until you give it a certificate (`GATEWAY_TLS_CERT` and `GATEWAY_TLS_KEY`) or put a TLS proxy in front. In the C++ runtime `PlainTcpTransport` and `DenyAllVerifier` are labeled **INSECURE — DEV ONLY**.

## Reporting a Vulnerability

### How to Report

**Do not open public GitHub issues for security vulnerabilities.**
Instead, email the project maintainers directly with:
- A description of the vulnerability
- Steps to reproduce
- Affected components and versions
- Potential impact
- Suggested remediation (if any)

### What to Expect

- **Acknowledgment:** Within 5 business days
- **Initial assessment:** Within 10 business days
- **Resolution timeline:** Depends on severity; critical issues prioritized

### Disclosure Policy

We follow coordinated disclosure. We will not disclose vulnerabilities publicly until a fix is available or a reasonable remediation timeline has passed.

## Security Standards

This project follows these security frameworks by default:

| Area | Standard |
|------|----------|
| Secure development lifecycle | NIST SP 800-218 (SSDF) |
| Security controls | NIST SP 800-53 Rev. 5 |
| Cryptography | FIPS 140-3, NIST SP 800-57 |
| Web & API security | OWASP Top 10, OWASP ASVS Level 2 |
| Weakness taxonomy | MITRE CWE Top 25 |
| Supply chain | SLSA, SBOM (SPDX/CycloneDX) |

## Security Features (Current State)

| Feature | Status | Details |
|---------|--------|---------|
| Input validation | Implemented | Allow-lists at trust boundaries (CWE-20) |
| Size limits | Implemented | 16 MiB request body cap (CWE-400) |
| Bounded framing | Implemented | 256 MiB payload cap, length-before-allocation (CWE-119/130) |
| Replay protection | Implemented | Sequence numbers, nonces, expiry, bounded replay cache (CWE-294) |
| Model digest identity | Implemented | SHA-256 digest, not name (ADR-005) |
| Worker-side authorization | Implemented | Deny-by-default, trusted gateways (ADR-006) |
| No arbitrary execution | Implemented | Typed operations only (ADR-004) |
| Fail-closed crypto | Implemented | `DenyAllVerifier` rejects every plan (tested); `Ed25519Verifier` checks real signatures, and the stage worker refuses to start without `--trust` and a valid trust file ([ADR-013](DECISIONS.md)) |
| Error handling | Implemented | Explicit `Result<>`/`Status`, no stack traces leaked |
| Memory safety | Implemented | C++20 with hardened flags; no hand-rolled crypto. Closed 2026-12-12; ASan + UBSan run of the whole C++ ctest suite built and clean 2026-12-12 (PRC-F-39, `-DP2PGPU_SANITIZE=ON`) |
| mTLS/AEAD transport | Implemented | `MtlsTransport` with OpenSSL TLS 1.3 mutual authentication |
| Real signatures | Implemented | `Ed25519Verifier` with libsodium |
| Model digest verification | Implemented | SHA-256 digest verification of model artifacts |
| Rate limiting | Implemented | Per-user rate limiting with configurable limits |
| Usage tracking | Implemented | Per-user and per-project usage statistics |

## Known Accepted Risks (v0.1.0)

1. **WAN tensor parallelism not practical** - Transparent Internet-wide tensor parallelism is not assumed practical without benchmarks
2. **No Byzantine tolerance** - Malicious workers can return incorrect results; users must choose trust policy
3. **Public worker trust** - Public workers can inspect assigned plaintext; users must choose private/trusted peers for sensitive workloads
4. **Single gateway dependency** - One configured gateway per network; not decentralized

## Security Contact

For security concerns, contact the project maintainers directly. Do not disclose vulnerabilities in public issues, pull requests, or discussions.

## Security Checklist for Contributors

Go through this list for every change that touches a trust boundary. It is a list to use again and again, not open work, so it
has no boxes to tick.

- Threat model reviewed
- Input validation at trust boundaries
- Size limits enforced
- Bounded framing with length-before-allocation
- Replay protection (sequence numbers, nonces, expiry)
- Model digest identity (SHA-256, not name)
- Worker-side authorization (deny-by-default)
- No arbitrary execution (typed operations only)
- Fail-closed crypto (reject until verified)
- Error handling without leaking internals
- Memory safety (hardened compiler flags)
- mTLS/AEAD transport for data plane
- Real signatures (Ed25519 via libsodium)
- Model digest verification
- Rate limiting
- Usage tracking
- Dependency/SBOM scanning
- Reproducible releases
