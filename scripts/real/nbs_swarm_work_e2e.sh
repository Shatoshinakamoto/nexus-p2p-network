#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_swarm_work_e2e.sh
# Purpose: real check of `p2pbench swarm-work` (NBS-36, docs/features/benchmark-swarm-work.md): a provider takes
#          benchmark jobs straight from a REAL nexus-runtime that shares benchmark records, with no gateway, and
#          the real Rust tools (nexus-bench) agree with every step:
#          1. a job signed by `nexus-bench queue sign-job` for the real model file is in the runtime, and a rival
#             provider that the Rust rule ranks AHEAD of us has claimed it: `swarm-work` witnesses the job, sees that
#             it cannot win, signs no claim and runs nothing;
#          2. a second job is claimed by a rival that the Rust rule ranks BEHIND us: we win, run real GSM8K questions
#             against the model and publish the signed result;
#          3. nexus-bench verifies the witnesses, the claims and the result that p2pbench wrote, orders both jobs by
#             the witnesses and names the same winners;
#          4. another pass does nothing (the new result answers both jobs) and the scratch folder is empty;
#          5. a third job is for another model: skipped.
# Inputs (environment): NEXUS_RUNTIME_BIN (built nexus-runtime with NBS-34), NBS_ENGINE (nexus-engine checkout with
#          built target/debug/nexus-bench and nexus-share), NBS_PACK (verified gsm8k pack), NBS_MODEL_FILE (the GGUF),
#          NBS_MODEL (its tag), NBS_ENDPOINT (http://127.0.0.1:port of a server that has this model loaded, for
#          example `nexus-runtime serve`); optional NBS_LIMIT (questions, default 4), P2PBENCH_BIN (else built here).
# Privileges: normal user (p2pbench refuses root, CWE-250). Network: loopback only. CPU only when the model server is.
# Security: throw-away keys and token from a CSPRNG in an owner-only temporary folder that is removed on exit; the
#          token is never printed (CWE-532); own HOME and settings file for the runtime; set -euo pipefail.
# Exit codes: 0 pass; anything else: the last line names what failed.
# Dependencies: bash, curl, python3, openssl, go (only without P2PBENCH_BIN).
# =============================================================================
set -euo pipefail
: "${NEXUS_RUNTIME_BIN:?}" "${NBS_ENGINE:?}" "${NBS_PACK:?}" "${NBS_MODEL_FILE:?}" "${NBS_MODEL:?}" "${NBS_ENDPOINT:?}"
[[ "$(id -u)" != 0 ]] || { echo "FAILED: run this as a normal user (p2pbench refuses root)"; exit 1; }
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIMIT="${NBS_LIMIT:-4}"; B="$NBS_ENGINE/target/debug/nexus-bench"
W="$(mktemp -d)"; PID=""
cleanup() { [[ -n "$PID" ]] && kill "$PID" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf -- "$W"; }
trap cleanup EXIT
fail() { echo "FAILED: $1"; tail -n 15 "$W/rt.log" "$W/work.log" 2>/dev/null || true; exit 1; }
mkdir "$W/home" "$W/state" "$W/models" "$W/scratch" "$W/packs" "$W/src" "$W/rec" "$W/try"
ln -s "$NBS_PACK" "$W/packs/gsm8k"
P2PBENCH="${P2PBENCH_BIN:-$W/p2pbench}"
[[ -n "${P2PBENCH_BIN:-}" ]] || (cd "$ROOT/P2P-AI-Nodes/Go" && go build -o "$W/p2pbench" ./cmd/p2pbench)

# --- the real runtime, sharing benchmark records (own HOME and settings; no STUN, no LAN listening) ---
run_rt() { HOME="$W/home" NEXUS_SWARM_SETTINGS="$W/state/swarm.json" "$@"; }
run_rt "$NEXUS_RUNTIME_BIN" swarm enable --accept >/dev/null
run_rt "$NEXUS_RUNTIME_BIN" swarm set share_community on >/dev/null
run_rt "$NEXUS_RUNTIME_BIN" swarm set share_bench on >/dev/null
python3 -I - "$W/state/swarm.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); s["stun_servers"] = []; s["lan_listen"] = False
json.dump(s, open(sys.argv[1], "w"))
PY
PORT=$((20000 + RANDOM % 20000)); URL="http://127.0.0.1:$PORT"
openssl rand -hex 24 >"$W/token"
# Started directly, not through run_rt: a function sent to the background runs in a subshell, $! would be that
# subshell, and the runtime itself would outlive this script (cleanup killed only the subshell).
# SECURITY: no server with sharing switched on is left listening after the check (CWE-404).
HOME="$W/home" NEXUS_SWARM_SETTINGS="$W/state/swarm.json" NEXUS_MANAGEMENT_TOKEN="$(cat "$W/token")" \
  "$NEXUS_RUNTIME_BIN" serve --models-dir "$W/models" --port "$PORT" >"$W/rt.log" 2>&1 & PID=$!
auth() { curl -sS --noproxy '*' -m 20 -H "Authorization: Bearer $(cat "$W/token")" "$@"; }
for _ in $(seq 100); do curl -sf --noproxy '*' -m 5 "$URL/health" >/dev/null 2>&1 && break; sleep 0.3; done
for _ in $(seq 60); do auth "$URL/v1/nexus/swarm/bench/status" | grep -q '"running":true' && break; sleep 0.5; done
auth "$URL/v1/nexus/swarm/bench/status" | grep -q '"running":true' || fail "the runtime does not share benchmark records"
post() { R="$(auth -w '\n%{http_code}' --data-binary "@$1" "$URL/v1/nexus/swarm/bench/records")"; [[ "$R" == *200 ]] || fail "the runtime refused $1: ${R:0:200}"; }

# --- keys: nexus-bench makes a key pair on first use; `queue draw` prints the public key ---
ZERO=bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku
pub() { "$B" queue draw --result-cid "$ZERO" --permille 0 --key-dir "$1" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["node_key"])'; }
OWN="$(pub "$W/key")"; SUB="$(pub "$W/sub")"
MODEL_CID="$("$NBS_ENGINE/target/debug/nexus-share" cid "$NBS_MODEL_FILE" | python3 -I -c 'import json,sys;t=sys.stdin.read().strip();print(json.loads(t)["cid"] if t.startswith("{") else t.split()[0])')"
stamp() { date -u -d "@$(($(date +%s) + $1))" +%Y-%m-%dT%H:%M:%SZ; }
job() { # job NAME MODEL_CID AGE_SECONDS -> prints the job id; the signed job is in $W/rec/NAME.json and in the runtime
  printf '{"format":"nexus-bench-job-v1","model_cid":"%s","pack_cid":"%s","benchmark":"gsm8k","tier":"quick","shards":1,"needs":{"disk_mb":100,"ram_mb":1000,"vram_mb":0,"modality":"text"},"verify_permille":0,"posted_at":"%s"}' \
    "$2" "$ZERO" "$(stamp "-$3")" >"$W/src/$1.json"
  "$B" queue sign-job "$W/src/$1.json" --key-dir "$W/sub" --out "$W/rec/$1.json" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["cid"])'
  post "$W/rec/$1.json" >&2
}
claim() { # claim KEYDIR PUBKEY JOB OUT: a claim signed by the real nexus-bench
  printf '{"format":"nexus-bench-claim-v1","job_cid":"%s","shard":0,"role":"primary","node_key":"%s","claimed_at":"%s","expires_at":"%s"}' \
    "$3" "$2" "$(stamp 0)" "$(stamp 1800)" >"$4.src"
  "$B" queue sign-claim "$4.src" --key-dir "$1" --out "$4" >/dev/null
}
rival() { # rival JOB ahead|behind -> prints a rival's public key; its signed claim is in $W/try/rival-JOB.json
  # The Rust rule decides who is ahead: both claims go to `nexus-bench queue winner`, and we keep the first new key
  # that gives the wanted answer.
  local n d k w
  claim "$W/key" "$OWN" "$1" "$W/try/own-$1.json"
  for n in $(seq 40); do
    d="$W/try/r-$1-$n"; k="$(pub "$d")"; claim "$d" "$k" "$1" "$W/try/c-$1-$n.json"
    w="$("$B" queue winner "$W/try/own-$1.json" "$W/try/c-$1-$n.json" --job "$1" --shard 0 --admitted "$OWN,$k" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["winner"])')"
    if { [[ "$2" == ahead && "$w" == "$k" ]] || [[ "$2" == behind && "$w" == "$OWN" ]]; }; then
      cp "$W/try/c-$1-$n.json" "$W/try/rival-$1.json"; echo "$k"; return 0
    fi
  done
  return 1
}
work() { # work ADMITTED_KEYS...: one pass of the real command; prints the report line
  local adm=(); for k in "$@"; do adm+=(--admitted "$k"); done
  NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$W/packs" NBS_ENDPOINT="$NBS_ENDPOINT" NBS_MODEL="$NBS_MODEL" NBS_KEY_DIR="$W/key" NBS_LIMIT="$LIMIT" \
    "$P2PBENCH" swarm-work --once --runtime "$URL" --token-file "$W/token" --model-file "$NBS_MODEL_FILE" --suite gsm8k \
    --key "$W/key/bench-ed25519.pk8" "${adm[@]}" --witnesses 1 --runner "$ROOT/scripts/bench/p2pbench-nexus-runner.sh" \
    --scratch "$W/scratch" --floor-mb 1024 --settle 1s --claim-for 30m --run-timeout 25m \
    --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL --pass-env NBS_KEY_DIR --pass-env NBS_LIMIT \
    2>>"$W/work.log"
}
fetch() { # fetch KIND DIR: every record of one kind from the runtime, as files
  mkdir -p "$2"
  for c in $(auth "$URL/v1/nexus/swarm/bench/records?kind=$1" | python3 -I -c 'import json,sys;print(" ".join(r["cid"] for r in json.load(sys.stdin)["records"]))'); do
    auth -o "$2/$1-$c.json" "$URL/v1/nexus/swarm/bench/record?cid=$c"
  done
}

# --- 1. a rival ranked ahead of us has claimed the first job: we lose and run nothing ---
JL="$(job jl "$MODEL_CID" 40)" || fail "first job"
RA="$(rival "$JL" ahead)" || fail "no rival key ranked ahead of us"
post "$W/try/rival-$JL.json"
REP="$(work "$RA")" || fail "swarm-work (lost job)"
python3 -I - "$REP" "$JL" <<'PY' || fail "lost job: unexpected report $REP"
import json, sys
r = json.loads(sys.argv[1])
assert r["lost"] == [sys.argv[2]] and not r.get("ran") and r["witnessed"] == 1, r
PY
auth "$URL/v1/nexus/swarm/bench/records?kind=result" | grep -q '"records":\[\]' || fail "a result exists for a job we lost"
echo "job 1: a rival ranked ahead by the Rust rule had claimed it; we witnessed it, saw we could not win, signed no claim and ran nothing"

# A witness states whole seconds, and two jobs with the same order time are ordered by their id. So the second job must
# be seen in a later second than the first one, or the queue starts with it in half of those cases and this check
# fails by chance (seen 2026-12-22).
SEEN="$(date +%s)"; while [[ "$(date +%s)" == "$SEEN" ]]; do sleep 0.1; done

# --- 2. we win the second job against a rival that claimed first, run real questions and publish ---
JW="$(job jw "$MODEL_CID" 30)" || fail "second job"
RB="$(rival "$JW" behind)" || fail "no rival key ranked behind us"
post "$W/try/rival-$JW.json"
REP="$(work "$RA" "$RB")" || fail "swarm-work (won job)"
python3 -I - "$REP" "$JL" "$JW" <<'PY' || fail "won job: unexpected report $REP"
import json, sys
r = json.loads(sys.argv[1])
assert r["ran"] == [sys.argv[3]] and r["lost"] == [sys.argv[2]] and r["witnessed"] == 1 and r["jobs"] == 2, r
PY
echo "job 2: witnessed, claimed, won against an earlier rival claim, ran $LIMIT real questions, published"

# --- 3. the Rust tools agree with everything p2pbench wrote ---
for k in witness claim result; do fetch "$k" "$W/got"; done
"$B" queue verify "$W"/got/witness-*.json "$W"/got/claim-*.json >/dev/null || fail "nexus-bench refuses a witness or claim that p2pbench signed"
"$B" verify "$W"/got/result-*.json >/dev/null || fail "nexus-bench refuses the published result"
python3 -I - "$B" "$W" "$JL" "$JW" "$OWN" "$RA" "$RB" "$MODEL_CID" "$LIMIT" <<'PY' || fail "nexus-bench disagrees with p2pbench"
import glob, json, subprocess, sys, time
b, w, lost, won, own, ahead, behind, model, limit = sys.argv[1:]
run = lambda *a: json.loads(subprocess.check_output([b, *a]))
o = run("queue", "order", f"{w}/rec/jl.json", f"{w}/rec/jw.json", *glob.glob(f"{w}/got/witness-*.json"), "--witnesses", "1")["queue"]
assert [x["job"] for x in o] == [lost, won] and all(abs(x["order_at"] - time.time()) < 900 for x in o), o
claims = glob.glob(f"{w}/got/claim-*.json")
assert len(claims) == 3, claims  # two rivals and ours for job 2; we signed none for the job we could not win
adm = f"{own},{ahead},{behind}"
assert run("queue", "winner", *claims, "--job", won, "--shard", "0", "--admitted", adm)["winner"] == own
assert run("queue", "winner", *claims, "--job", lost, "--shard", "0", "--admitted", adm)["winner"] == ahead
res = [json.load(open(f)) for f in glob.glob(f"{w}/got/result-*.json")]
assert len(res) == 1, len(res)
r = res[0]["record"] if "record" in res[0] else res[0]
assert r["model_cid"] == model and r["benchmark"] == "gsm8k" and r["n_items"] == int(limit), r
print(f'nexus-bench agrees: both jobs ordered by our witnesses, the winners are the rival (job 1) and our key (job 2), result {r["value_micro"] / 1e6:.2f} on {limit} questions for the model file')
PY

# --- 4. nothing twice, nothing kept: the new result also answers the first job ---
REP="$(work "$RA" "$RB")" || fail "swarm-work (third pass)"
[[ "$REP" == *'"ran":null'* && "$REP" == *"\"$JL\":\"already_done\""* && "$REP" == *"\"$JW\":\"already_done\""* ]] || fail "third pass: $REP"
[[ -z "$(ls -A "$W/scratch")" ]] || fail "files were left in the scratch folder"
echo "third pass: both jobs already done, nothing run, scratch folder empty"

# --- 5. a job for another model ---
JO="$(job jo "$ZERO" 10)" || fail "third job"
REP="$(work "$RA" "$RB")" || fail "swarm-work (other model)"
[[ "$REP" == *"\"$JO\":\"other_model\""* ]] || fail "job for another model: $REP"
fetch result "$W/got2"; [[ "$(ls "$W/got2" | wc -l)" == 1 ]] || fail "more than one result"
echo "job 3 (another model): skipped; still one result"
echo "p2pbench swarm-work against the real runtime: PASS"
