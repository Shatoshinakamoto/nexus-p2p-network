# Batch 48 — Phase 1 Opt-In Blood/FTLC Toolchains, Anti-Goodhart Gate & Rattle Contracts

Implements Phase 1 of [BLOOD-FTLC-AGENT-WORKFLOW-AND-INTEGRATION-PLAN.md](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/docs/standards/BLOOD-FTLC-AGENT-WORKFLOW-AND-INTEGRATION-PLAN.md):

- **`internal/toolchains/catalog.go`:** 7 curated deny-by-default (`default_enabled: false`, `silent_download_allowed: false`) toolchain descriptors including `blood-check-exp` (MIT, experimental on Windows, `anomalyco/blood#4980` autofix caveat) and `ftlc-dev-check` (MIT + runtime exception, **`release_compiler_allowed: false`**, `dev-check-only` SLSA label), plus production release compilers (`rust-cargo`, `go-toolchain`, `clang-gcc-msvc`, `node-ts`, `python-uv`).
- **`internal/agent/anti_goodhart.go`:** Anthropic Python→Rust migration (`_ilmo4UVkdU`) 3-loop & Goodhart's Law promotion gate rejecting high synthetic test rates when shadow/real-traffic parity or independent review is absent.
- **`internal/rattlecheck/contract.go`:** Rattle-inspired (`anthropics/rattle`) `requires`/`ensures` pre/post-condition descriptor validator for critical math/security leaves.
- **Gateway HTTP routes (`batch48_api.go`):** `GET /v1/toolchains`, `POST /v1/toolchains/check-release`, `POST /v1/bench/anti-goodhart-gate`, `POST /v1/rattle/validate-contract` (authenticated via `g.auth`, strict `64 KiB` JSON cap).
