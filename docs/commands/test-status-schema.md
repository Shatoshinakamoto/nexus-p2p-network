# `scripts/test_status_schema.py` - same health/status fields on all five nodes and the gateway (static)

**Purpose.** NODE-SPEC section 9 says every node language returns the same `GET /status` keys and `GET /healthz`; the gateway's `GET /health` is in `P2P-AI-Gateways/SPEC.md`. This test fails if one implementation drops or renames a key. PRC-E-10.

**Honest scope: this is a static, source-level test, not a live one.** It starts no node and no gateway. It reads the Go, Python, TypeScript, Rust and C++ node sources and the Go gateway source, finds the status object and the `/healthz` and `/health` handlers, and checks the key names (`peer_id`, `mode`, `registered`, `version`, `loaded`, `hardware` with `cpu_cores`, `ram_gb`, `gpus` and the GPU keys `vendor`, `model`, `vram_gb`, `counters`, `active_jobs`; gateway `status`, `nodes_online`), that NODE-SPEC section 9 and the gateway SPEC list the same keys, and that the status object names no token, secret or key field (CWE-200). It cannot catch a wrong value or a key built at run time. A live five-node run is still open work; the owner's PC or a CI build with all toolchains is needed.

**Run.** `python3 -I scripts/test_status_schema.py` (9 tests, standard library only, no privileges). A moved or renamed source file fails loudly instead of skipping. Archived: [2026-12-12_135512Z_status-schema_9654735](../../HistoryTest/runs/2026-12-12_135512Z_status-schema_9654735/RUN.md).

**If it fails.** The message names the language and the key. Either the implementation lost the key (fix it) or the status function was reshaped so the test's start pattern (`NODE_SRC` in the script) no longer finds it (update the pattern).
