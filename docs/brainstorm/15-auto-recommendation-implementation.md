# 15 · Auto recommendation engine implementation (D02/ADR-040, first slice)

<!--
  Purpose: record the first concrete implementation slice of brainstorm 02 / proposed ADR-040:
  the optional UMD catalog block and the pure, deterministic recommendation engine exposed by the
  gateway admin route. Part of the Brainstormed.md notebook.
  Trust boundaries touched: operator-supplied catalog file (UMD priors, trusted once parsed);
  caller-supplied machine numbers on the admin route (untrusted, bounds-checked); licence gate
  reuses the existing per-unit manifest conjunction (D31). No prompts, tokens, secrets, or node
  identities are read or emitted by this slice.
  Status: implemented 2026-12-05 (gateway Go). Desktop/CLI wiring and measured bench priors remain
  follow-up work.
-->

## 1. What landed

| Piece | File | Role |
|---|---|---|
| UMD block | `P2P-AI-Gateways/Go/internal/gateway/models_umd.go` | Optional per-model descriptor (`params_b`, `active_b`, `kv_heads`, `head_dim`, `native_ctx`, `weights_gb`, `quality`, `quality_source`, `decode_tps`, `prefill_tps`, `slots`). Declared operator priors only, never a trusted measurement. |
| Validation | `models_catalog.go` + `validateCatalogUMD` | Bounded, finite numeric fields; `active_b <= params_b`; bounded `quality_source`; a malformed block fails catalog load (fail closed). |
| Recommendation | `ModelCatalog.Recommend(RecommendInputs)` | Pure, deterministic, O(n log n) ranking. Memory fit uses usable-memory budget (weights + per-slot KV estimate + 0.5 GB overhead), shrinks slots to fit, and drops models that cannot fit one seat. Utility `U = Q × min(1, sqrt(T/T_target))` with use-class targets chat=15, agent=30, batch=5 tok/s. Unknown speed/quality use neutral priors and are labelled `quality_known`/`speed_known=false`. |
| Licence gate | `models_umd.go` | A model is considered only when `licence.EvaluateLaneOne` clears the supplied requirement+accepted policy (same per-unit manifest conjunction as routing, D31). No lower-tier fallback. |
| HTTP route | `P2P-AI-Gateways/Go/internal/gateway/recommend_route.go` | `GET /v1/admin/recommend` (admin-only, behind the shared admin guard). Query params: `memory_gb`, `decode_tps`, `reference_params_b`, `context_tokens`, `max_slots`, `use`, `require`, `accepted`, `allow_unknown`. Bad/unknown values → 400. |
| Tests | `models_umd_test.go` | Determinism/order, memory fit, speed scaling, unknown-use normalisation, licence-gate skip/count, empty catalog, UMD boundary validation, HTTP auth/bounds, HTTP catalogue+policy behaviour. |

## 2. Security properties

- **CWE-20 / NIST SI-10:** every UMD numeric field and every HTTP query number is range-bounded and finite; unknown `use`/`require`/`accepted` tokens are rejected (closed allow-list), never silently ignored.
- **CWE-863 / NIST AC-3/AC-6:** recommendation never surfaces a model the licence policy would refuse; the gate delegates to `EvaluateLaneOne` (D31 per-unit manifest conjunction). Admin route stays behind the existing admin guard (401/403).
- **CWE-770 / CWE-400:** catalog already bounded (≤1024 models); recommendation list bounded by catalog; slot cap `RecMaxSlots=64`; licence token lists bounded (require ≤16, accepted ≤64); O(n log n) work only.
- **CWE-532 / NIST AU-12:** responses carry only catalog model names, formula terms, and bounded echoed policy tokens; bad tokens are rendered with `safeShortToken` (printable, ≤64 chars) so responses/logs cannot be injected. No prompts, secrets, paths, or node identities.
- **Fail closed:** malformed UMD blocks fail catalog load; bad numbers/flags/licence ids return 400; missing catalogue yields `enabled=false` with an explicit empty sentence, never a guessed pick.

## 3. What is not built (follow-ups)

- **`p2pai recommend` CLI:** the `p2p-ai-cli` command surface does not yet expose a local recommend command; add it as a thin client of the same formula/route so the desktop and CLI agree (do not duplicate the math).
- **Measured priors / Auto bench:** `decode_tps`/`prefill_tps`/quality are operator-declared priors today; the real Auto mode must replace them with node-measured benchmarks (page 02 §2/§3) and signed reports.
- **Desktop wiring:** the desktop Setup/Models view should call `/v1/admin/recommend` (or the CLI) and render the sentence + picks; this slice only provides the gateway surface.
- **KV-shape completeness:** the KV estimate uses an approximate layer count when `block_count` is not declared; extend UMD only with bounded, optional fields if/when the catalog carries them.

## 4. Evidence / verification

- `gofmt` clean on `models_umd.go`, `models_umd_test.go`, `recommend_route.go`, `models_catalog.go`, `server.go`.
- `go vet ./internal/gateway/` clean.
- `go test ./internal/gateway/ -run 'TestRecommend|TestValidateCatalogUMD' -count=1` passes (9 tests).
- No new third-party dependency. Live CVE/SCA scan not performed in this session (see SECURITY-LOG entry / Security Notes for commands).
