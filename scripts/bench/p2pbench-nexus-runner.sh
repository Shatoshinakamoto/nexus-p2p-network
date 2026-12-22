#!/usr/bin/env bash
# =============================================================================
# File: scripts/bench/p2pbench-nexus-runner.sh
# Purpose: example runner for `p2pbench` (NBS-17, docs/commands/p2pbench.md). Runs one benchmark shard with the
#          NEXUS adapters (nexus-engine scripts/bench/nbs_adapters.py) against an OpenAI-compatible endpoint and
#          writes the signed nexus-bench-result-v1 record to ./result.json in the workspace p2pbench created.
# Inputs: NEXUS_BENCH_* variables set by p2pbench (already validated by pattern there); passed through with
#          --pass-env: NBS_ENGINE (nexus-engine checkout), NBS_PACK_ROOT (verified packs, one folder per suite),
#          NBS_ENDPOINT, NBS_MODEL, NBS_KEY_DIR (provider's result-signing key folder), NBS_LIMIT (items, default 10).
# Security: set -euo pipefail; every variable quoted; no eval; the suite is used as a folder name only after a
#          strict [a-z0-9-] match (CWE-22); runs inside the workspace, which p2pbench deletes afterwards (owner rule:
#          providers keep nothing); signing key stays in NBS_KEY_DIR (owner-only, created by nexus-bench).
# Dependencies: python3, nexus-bench (built in NBS_ENGINE/target/debug).
# =============================================================================
set -euo pipefail
[[ "${NEXUS_BENCH_SUITE:-}" =~ ^[a-z0-9][a-z0-9-]{0,63}$ ]] || { echo "bad suite" >&2; exit 2; }
# SECURITY: a Hugging Face job (NBS-41) must be answered by the model p2pbench verified into NEXUS_BENCH_MODEL_DIR. This
# example benchmarks whatever NBS_ENDPOINT already serves, so it would sign a result for the wrong model (CWE-345):
# refuse. Use p2pbench-nexus-hf-runner.sh for those jobs, or start p2pbench with --hf=false.
if [[ -n "${NEXUS_BENCH_MODEL_DIR:-}" ]]; then echo "this runner cannot serve a downloaded model" >&2; exit 3; fi
: "${NBS_ENGINE:?}" "${NBS_PACK_ROOT:?}" "${NBS_ENDPOINT:?}" "${NBS_MODEL:?}" "${NBS_KEY_DIR:?}"
limit="${NBS_LIMIT:-10}"
[[ "$limit" =~ ^[0-9]{1,6}$ ]] || { echo "bad NBS_LIMIT" >&2; exit 2; }
python3 -I "$NBS_ENGINE/scripts/bench/nbs_adapters.py" run --adapter "$NEXUS_BENCH_SUITE" \
  --pack "$NBS_PACK_ROOT/$NEXUS_BENCH_SUITE" --endpoint "$NBS_ENDPOINT" --model "$NBS_MODEL" \
  --model-cid "$NEXUS_BENCH_MODEL_CID" --out-dir "$NEXUS_BENCH_WORKSPACE/run" --limit "$limit" --seed 1 \
  --shard "${NEXUS_BENCH_SHARD:-0}" --shards "${NEXUS_BENCH_SHARDS:-1}" \
  --hardware cpu-provider --nexus-bench "$NBS_ENGINE/target/debug/nexus-bench" >/dev/null
"$NBS_ENGINE/target/debug/nexus-bench" sign-result "$NEXUS_BENCH_WORKSPACE/run/result.unsigned.json" \
  --key-dir "$NBS_KEY_DIR" --out "$NEXUS_BENCH_WORKSPACE/result.json" --pq >/dev/null
