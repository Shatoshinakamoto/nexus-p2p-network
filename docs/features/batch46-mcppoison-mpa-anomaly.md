# Batch 46 — MCP Tool-Poisoning Canary Scanner, MPA Export Gate & Off-Hours Anomaly Audit

Adds Go gateway security controls derived from `VIDEO-RESEARCH-BLOOD-AND-MODEL-SECURITY-2026-12-30.md` (`OWASP Agentic LLM06`, `RAND SL3–SL4`, and the Google Dec 24–25 2026 Form 8-K incident lesson separating `code` vs. `weights` crown jewels):

- **`internal/mcppoison/canary.go`:** scans untrusted MCP tool outputs (`<= 256 KiB`) for caller canary leaks, hidden Unicode bidi/zero-width format runes, indirect prompt-injection directives, IMDS/shell exfiltration cues, and credential prefixes; returns a redacted excerpt without echoing raw secrets (`CWE-532`).
- **`internal/mpagate/approval.go`:** verifies domain-separated (`NEXUS-MPA-EXPORT-V1`) `k-of-n` (`k >= 2`) Ed25519 Multi-Party Authorization export quorums across `weights`, `code`, `adapter`, and `trust_list` asset classes with anti-replay nonces, 24h max windows, and duplicate signer rejection.
- **`internal/anomaly/egress_audit.go`:** scores metadata-only access windows (`<= 1,024` events) for off-hours/holiday UTC activity, unrecognized ASN pivots, admin bursts, missing MPA receipts on sensitive exports, and aggregate DLP egress spikes.
- **`internal/domainpacks/contracts.go`:** static `needs`/`fails`/`provide` capability contract validator (deny-by-default allow-list, `net.none` conflict check, dry-run mock requirement) plus detached Ed25519 manifest signature verification (`NEXUS-PACK-MANIFEST-V1`).
- **`internal/secscanpack/format_gate.go`:** non-executable model container allow-list (`.safetensors`, `.gguf`, `.nexus`, `.nxm`, `.nxu`, `.nxdb`) blocking pickle-capable formats (`.pt`, `.pth`, `.bin`, `.pkl`, `.pickle`, `.ckpt`, `.joblib`) and traversal paths.
- **`docs/security/code-vs-weights-classification.md`:** separates `weights`, `code`, `adapter`, and `trust_list` as Tier-1 protected classes with GPU TEE staging notes.
- **Gateway HTTP routes (`security_audit_api.go`):** `POST /v1/security/mcp-poison-scan`, `POST /v1/security/mpa-verify`, `POST /v1/security/anomaly-eval` (authenticated via `g.auth`, strict JSON `DisallowUnknownFields`, `320 KiB` cap).
