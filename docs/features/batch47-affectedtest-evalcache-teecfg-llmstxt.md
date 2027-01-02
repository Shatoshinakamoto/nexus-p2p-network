# Batch 47 — Affected-Test DAG, Content-Addressed Eval Cache, GPU TEE Profile & Offline `llms.txt`

Follow-up Go gateway batch derived from `VIDEO-RESEARCH-BLOOD-AND-MODEL-SECURITY-2026-12-30.md`:

- **`internal/affectedtest/planner.go`:** maps changed relative paths (`<= 1,024`) to minimal Go/Rust/TS/docs validation targets without shell exec (`CWE-22`, `CWE-78`).
- **`internal/evalcache/cache.go`:** tenant-isolated, digest-verified, TTL-expiring content-addressed SHA-256 cache (`MaxEntries = 2,048`, `MaxValueBytes = 64 KiB`, `CWE-345`, `CWE-639`).
- **`internal/teecfg/profile.go`:** validates opt-in H100/B200 confidential GPU TEE serving profiles and rejects synchronous H2D encrypted bounce-buffer configs (`30–40%` trap).
- **`internal/domainpacks/llmstxt.go`:** offline version-pinned `llms.txt` cheatsheets covering all 10 curated starter packs (`pack-polyglot-dev` through `pack-ml-finetune`).
- **Gateway HTTP routes (`batch47_api.go`):** `GET /v1/packs/llms-txt`, `POST /v1/packs/validate-contract`, `POST /v1/security/format-check`, `POST /v1/spec2proj/affected-tests`, `POST /v1/tee/validate-profile` (authenticated via `g.auth`, strict `64 KiB` JSON cap).
