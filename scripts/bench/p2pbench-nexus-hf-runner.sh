#!/usr/bin/env bash
# =============================================================================
# File: scripts/bench/p2pbench-nexus-hf-runner.sh
# Purpose: runner for `p2pbench` (docs/commands/p2pbench-nexus-hf-runner.md) that benchmarks the Hugging Face model
#          p2pbench has just downloaded and verified (NBS-41). It serves that folder with the native `nexus-runtime`
#          on this machine's CPU, runs one shard with the NEXUS adapters, signs the nexus-bench-result-v1 record and
#          stops the server again.
# Inputs: NEXUS_BENCH_* set by p2pbench (validated by pattern there, checked again here); through --pass-env:
#          NBS_ENGINE (nexus-engine checkout), NBS_PACK_ROOT (one verified pack folder per suite), NBS_KEY_DIR (the
#          provider's result-signing key folder), and optional NBS_RUNTIME (nexus-runtime binary), NBS_LIMIT (items
#          of the whole job; default by tier) and NBS_HARDWARE (hardware class written into the record).
# Trust boundary: the model files are verified bytes from a stranger, so they are still untrusted input for the runtime.
# Security: set -euo pipefail, every variable quoted, no eval; names become paths only after a strict match (CWE-22);
#          the server listens on 127.0.0.1 only and must be our own child process (CWE-290); no GPU setting is passed,
#          so no GPU work starts (owner display rule); everything is written below the workspace, which p2pbench deletes;
#          only the server this script started is stopped, by its process id.
# Exit codes: 0 result.json written; 3 this host will never run this job (no pack for the suite, no usable model file,
#          the runtime refuses the model), so p2pbench tells the gateway not to offer it again; other = may be retried.
# Dependencies: bash, curl, python3 (standard library), nexus-runtime and nexus-bench built from nexus-engine.
# =============================================================================
set -euo pipefail
never() { echo "$1" >&2; exit 3; }
bad() { echo "$1" >&2; exit 2; }

[[ "${NEXUS_BENCH_SUITE:-}" =~ ^[a-z0-9][a-z0-9-]{0,63}$ ]] || bad "bad suite"
[[ "${NEXUS_BENCH_SHARD:-}" =~ ^[0-9]{1,3}$ && "${NEXUS_BENCH_SHARDS:-}" =~ ^[0-9]{1,3}$ ]] || bad "bad shard"
[[ "${NEXUS_BENCH_MODEL_CID:-}" =~ ^[A-Za-z0-9]{20,128}$ ]] || bad "bad model CID"
[[ "${NEXUS_BENCH_HF_REPO:-}" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$ ]] || never "this runner is for Hugging Face jobs"
: "${NBS_ENGINE:?}" "${NBS_PACK_ROOT:?}" "${NBS_KEY_DIR:?}" "${NEXUS_BENCH_WORKSPACE:?}" "${NEXUS_BENCH_MODEL_DIR:?}"
runtime="${NBS_RUNTIME:-$NBS_ENGINE/target/release/nexus-runtime}"
bench="$NBS_ENGINE/target/debug/nexus-bench"
[[ -x "$bench" ]] || bench="$NBS_ENGINE/target/release/nexus-bench"
[[ -x "$runtime" && -x "$bench" ]] || bad "nexus-runtime or nexus-bench is not built"
pack="$NBS_PACK_ROOT/$NEXUS_BENCH_SUITE"
[[ -f "$pack/pack.json" ]] || never "no pack for this suite on this host"
# How many items the WHOLE job has. Every provider must use the same number, or the shards do not add up.
case "${NEXUS_BENCH_TIER:-quick}" in quick) limit=100 ;; standard) limit=400 ;; full) limit=0 ;; *) bad "bad tier" ;; esac
limit="${NBS_LIMIT:-$limit}"
[[ "$limit" =~ ^[0-9]{1,6}$ ]] || bad "bad NBS_LIMIT"
hardware="${NBS_HARDWARE:-cpu-provider}"
[[ "$hardware" =~ ^[a-z0-9-]{1,48}$ ]] || bad "bad NBS_HARDWARE"

# Which file to run. The model CID covers every weight file in the folder, so all providers must choose the same one: a
# safetensors model in the top folder first; else the first GGUF model in the fixed order below; else the only one. Of a
# repo that has only GGUF files the gateway pins one model, in the same order or as the developer asked (benchHFPick).
serve="$NEXUS_BENCH_WORKSPACE/serve"
mkdir -m 0700 "$serve"
model="$(python3 -I - "$NEXUS_BENCH_MODEL_DIR" "$serve" <<'PY'
"""Picks the model and links its files into the empty serve folder. Prints a label for the record, or exits 3."""
import os
import re
import sys

src, dst = sys.argv[1:3]
if os.path.isfile(os.path.join(src, "config.json")) and any(n.endswith(".safetensors") for n in os.listdir(src)):
    # Top folder only: sub folders may hold other models (adapters, other precisions).
    os.mkdir(os.path.join(dst, "model"))
    for n in sorted(os.listdir(src)):
        if os.path.isfile(os.path.join(src, n)) and not n.endswith(".gguf"):
            os.link(os.path.join(src, n), os.path.join(dst, "model", n))
    print("safetensors")
    sys.exit(0)
found = []
for root, _, names in os.walk(src):  # never follows links; p2pbench creates none
    found += [os.path.relpath(os.path.join(root, n), src) for n in names if n.lower().endswith(".gguf")]
# Picture readers of vision models and statistics are not language models. A model that is split over several files counts
# as one, and only with all its parts.
models = {}
for f in sorted(found):
    if "mmproj" in os.path.basename(f).lower() or "imatrix" in os.path.basename(f).lower():
        continue
    part = re.fullmatch(r"(.*)-\d{5}-of-(\d{5})", f[:-5])
    models.setdefault((part[1], part[2]) if part else (f, ""), []).append(f)
whole = [files for (stem, n), files in models.items()
         if not n or [f[:-5] for f in files] == ["%s-%05d-of-%s" % (stem, i + 1, n) for i in range(int(n))]]
pick = whole[0] if len(whole) == 1 else None
for want in ("q8_0", "q6_k", "q5_k_m", "q4_k_m", "q4_0", "f16"):
    hits = [m for m in whole if re.search(r"(^|[^a-z0-9])" + want + r"[.-]", os.path.basename(m[0]).lower())]
    if hits:
        pick = hits[0]
        break
if pick is None:
    sys.exit(3)
for i, f in enumerate(pick):  # the runtime finds the other parts by their names
    name = "model.gguf" if len(pick) == 1 else "model-%05d-of-%05d.gguf" % (i + 1, len(pick))
    os.link(os.path.join(src, f), os.path.join(dst, name))
print(os.path.basename(pick[0]))
PY
)" || never "no model file this runner can serve"

# A free port on this machine. If another program takes it in between, our server stops and the check below fails.
port="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
base="http://127.0.0.1:$port"
"$runtime" serve --models-dir "$serve" --host 127.0.0.1 --port "$port" >"$NEXUS_BENCH_WORKSPACE/runtime.log" 2>&1 &
server=$!
# SECURITY: stop exactly the process started above, on every way out.
stop() { kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; }
trap stop EXIT
trap 'exit 1' HUP INT TERM
name=""
for _ in $(seq 1 120); do
  kill -0 "$server" 2>/dev/null || { echo "the runtime stopped at start" >&2; exit 1; }
  name="$(curl -fsS --noproxy "*" -m 2 "$base/v1/models" 2>/dev/null | python3 -I -c '
import json, sys
ids = [m["id"] for m in json.load(sys.stdin)["data"] if m["id"] in ("model", "model.gguf")]
print(ids[0] if len(ids) == 1 else "")' 2>/dev/null || true)"
  [[ -n "$name" ]] && break
  sleep 0.5
done
[[ -n "$name" ]] || never "the runtime does not list this model"
# One short answer loads the weights. A server that is up but refuses the model will refuse it next time too.
probe="$(curl -sS --noproxy "*" -m 1800 -o "$NEXUS_BENCH_WORKSPACE/probe.json" -w '%{http_code}' "$base/v1/chat/completions" \
  -H 'Content-Type: application/json' \
  -d '{"model":"'"$name"'","messages":[{"role":"user","content":"Hi"}],"max_tokens":1,"temperature":0}')" || probe=000
kill -0 "$server" 2>/dev/null || { echo "the runtime stopped while loading the model" >&2; exit 1; }
if [[ "$probe" != 200 ]]; then
  head -c 400 "$NEXUS_BENCH_WORKSPACE/probe.json" >&2 || true
  never " the runtime cannot run this model (HTTP $probe)"
fi

python3 -I "$NBS_ENGINE/scripts/bench/nbs_adapters.py" run --adapter "$NEXUS_BENCH_SUITE" --pack "$pack" \
  --endpoint "$base" --model "$name" --model-name "$NEXUS_BENCH_HF_REPO ($model)" \
  --model-cid "$NEXUS_BENCH_MODEL_CID" --out-dir "$NEXUS_BENCH_WORKSPACE/run" --limit "$limit" --seed 1 \
  --shard "$NEXUS_BENCH_SHARD" --shards "$NEXUS_BENCH_SHARDS" --hardware "$hardware" --nexus-bench "$bench" >/dev/null
"$bench" sign-result "$NEXUS_BENCH_WORKSPACE/run/result.unsigned.json" --key-dir "$NBS_KEY_DIR" \
  --out "$NEXUS_BENCH_WORKSPACE/result.json" --pq >/dev/null
