# Batch 44: Windows CI Deflakes, Exact KV Accounting, Egress Terms, Licence Routing, SJF Queue & Pre-Contact Stage Gate

Status: CI deflakes active; new packages are unit-tested library leaves (not yet wired into live gateway HTTP/RPC routes).

## Scope

1. **Windows CI deflakes:**
   - `scripts/test-all.ps1`: pass `-timeout 15m` to `go test` in `P2P-AI-Gateways\Go` (prevents `panic: test timed out after 10m0s` seen on loaded `windows-latest` runners).
   - `internal/gateway/api_routes_test.go`: raise `TestModelCatalogStaleNodeExpiry` `HeartbeatTimeoutSec` from `0.4` to `1.5` (`time.Sleep(1800ms)`) so slow runners do not expire `n1` before the initial `GET /v1/models` assertion.
2. `internal/kvacct` (`D2`) — overflow-checked exact `kv_bytes_per_token` accounting with conservative fallback (`CWE-190`, `CWE-20`).
3. `internal/egresspolicy` (`D28`) — explicit `allowed` / `disallowed` / `unknown` (ask) / `denied` fetch gate (`CWE-918`, `NIST AC-4`).
4. `internal/licroute` (`D30`) — fail-closed licence routing (`licence_denied`, `licence_conflict`, `licence_unknown`).
5. `internal/sjfqueue` (`D47`, `CCR-1`) — size-ordered node queue with anti-starvation ceiling (`maxWaitMs`).
6. `internal/stagegate` (`D53`/`D55`) — guarantees refused draft/embedding stages are never contacted over the network (`CWE-863`).
