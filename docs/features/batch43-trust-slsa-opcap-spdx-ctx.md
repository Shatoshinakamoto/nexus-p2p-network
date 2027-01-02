# Batch 43: Trust Isolation, Tool Ranking, Replay Filter, SLSA Provenance, Operator Caps, SPDX Aggregator & Context Buckets

Status: Library leaves implemented and unit-tested (not yet wired into live gateway HTTP/RPC routes).

## Scope

1. `internal/trustfilter` (`docs/security-model.md:22`) — minimum-trust pool isolation (`CWE-863`, `NIST AC-4`).
2. `internal/toolrank` (`docs/features/tool-capability-plan.md:170`) — cosine embedding tool shortlister gated strictly on beating lexical baseline (`CWE-20`, `CWE-400`).
3. `internal/replayfilter` (`ENW-28`) — requires `Succeeded`, `Consented`, `Witnessed`, `ValueStripped`, and zero residual secret hints (`CWE-200`, `CWE-359`).
4. `internal/slsaprov` (`docs/MASTER-TODO.md:214`) — SLSA v1.0 provenance statement verifier requiring trusted builder, 40-char commit SHA, 64-char subject digests, and multi-arch coverage (`CWE-345`, `CWE-494`).
5. `internal/opcap` (`NR-17`, `CCR-2`) — per-operator (`3`), per-orchestrator (`1`), and per-IP (`4`) caps with explicit on/off toggle (`CWE-400`).
6. `internal/spdxagg` (`D29`) — 17-licence / 11-flag SPDX registry mapping unmapped IDs to `unknown` and merging `AND` via strictest severity.
7. `internal/ctxbucket` (`D32`) — canonical context bucket selector preventing `8000`/`8192` reload churn without truncating prompt tokens (`CWE-20`, `CWE-400`).
