#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_swarm_offer_e2e.sh
# Purpose: real check of the whole way of a benchmark job from a listed model to one score, with peers that have no
#          server (NBS-35, NBS-36; docs/features/benchmark-swarm-relay.md and benchmark-swarm-work.md): a REAL gateway
#          with the community hub and the benchmark queue, a REAL nexus-runtime that shares benchmark records, the
#          standard runner with a real model, and the real Rust tools as the judge:
#          1. a package around the model file, made and signed by `nexus-share pack`, is listed in the hub. Its
#             automatic Quick jobs belong to the key that listed it: it sees them, withdraws those without a test pack,
#             and gets none of them to run;
#          2. nobody at the gateway takes the GSM8K job, so after a minute the gateway offers it to the peer network. A
#             peer (`p2pbench swarm-work`) leaves it out as long as its runtime doesn't know the package. Once the
#             runtime has the gateway's hub set, the peer makes it look there, sees that the package is its own model
#             file and runs it;
#          3. the gateway is restarted in between. A second peer checks the run, the gateway takes it over as verified,
#             and there is still only one record of the job in the network;
#          4. a job in two shards: a provider of the gateway (`p2pbench once`) runs the first one and says so in the
#             network, the peer runs only the second one. The gateway has both, and nexus-bench makes one score of them.
#             Both programs use the same scratch folder at the same time, and neither may touch the other's workspace;
#          5. nexus-bench accepts every record, and question by question the shards are the same answers as in job 1.
# Inputs (environment): GATEWAY_BIN, P2PBENCH_BIN, NEXUS_RUNTIME_BIN (built programs), NBS_ENGINE (nexus-engine checkout
#          with built target/debug/nexus-bench and nexus-share), NBS_PACK (verified gsm8k pack), NBS_MODEL_FILE (the
#          GGUF), NBS_MODEL (its tag), NBS_ENDPOINT (http://127.0.0.1:port of a server that has this model loaded, for
#          example `nexus-runtime serve`); optional NBS_LIMIT (questions per job, odd, default 5).
# Privileges: normal user (p2pbench refuses root, CWE-250). Network: loopback only. CPU only when the model server is.
#          Needs about twice the size of the model file in $TMPDIR while the package is made.
# Security: throw-away keys and tokens from a CSPRNG in an owner-only temporary folder that is removed on exit; they are
#          never printed (CWE-532); own HOME and settings file for the runtime; set -euo pipefail.
# Exit codes: 0 pass; anything else: the last line names what failed.
# Dependencies: bash, curl, python3, openssl.
# =============================================================================
set -euo pipefail
: "${GATEWAY_BIN:?}" "${P2PBENCH_BIN:?}" "${NEXUS_RUNTIME_BIN:?}" "${NBS_ENGINE:?}" "${NBS_PACK:?}" "${NBS_MODEL_FILE:?}"
: "${NBS_MODEL:?}" "${NBS_ENDPOINT:?}"
[[ "$(id -u)" != 0 ]] || { echo "FAILED: run this as a normal user (p2pbench refuses root)"; exit 1; }
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIMIT="${NBS_LIMIT:-5}"; B="$NBS_ENGINE/target/debug/nexus-bench"; S="$NBS_ENGINE/target/debug/nexus-share"
[[ "$LIMIT" =~ ^[1-9][0-9]{0,2}$ && $((LIMIT % 2)) == 1 ]] || { echo "FAILED: NBS_LIMIT must be an odd number"; exit 1; }
W="$(mktemp -d)"; PIDS=(); GW=""
cleanup() { for p in "${PIDS[@]}" $GW; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf -- "$W"; }
trap cleanup EXIT
fail() { echo "FAILED: $1"; tail -n 12 "$W/gw.log" "$W/rt.log" "$W/work.log" "$W/own.log" "$W/runner.log" 2>/dev/null || true; exit 1; }
mkdir "$W/home" "$W/state" "$W/models" "$W/scratch" "$W/packs" "$W/src" "$W/got"
ln -s "$NBS_PACK" "$W/packs/gsm8k"
# The standard runner. p2pbench deletes its output with the workspace; this check keeps it for the case of a failure.
printf '#!/usr/bin/env bash\nexec "%s" 2>>"%s"\n' "$ROOT/scripts/bench/p2pbench-nexus-runner.sh" "$W/runner.log" >"$W/runner.sh"
RUNNER="$W/runner.sh"; chmod 700 "$RUNNER"
until_ok() { # until_ok SECONDS WHAT COMMAND...: the command every second until it succeeds
  local end=$(($(date +%s) + $1)) what="$2"; shift 2
  until "$@"; do [[ "$(date +%s)" -lt "$end" ]] || fail "$what"; sleep 1; done
}
json() { python3 -I -c "import json,sys;d=json.load(sys.stdin);$1"; } # json CODE: with the JSON text on stdin as d

# --- the package: a signed listing around the model file, made while the servers start ---
cp -- "$NBS_MODEL_FILE" "$W/src/"
"$S" pack "$W/src" --out "$W/package" --kind model --name offer-check --version 1.0.0 --title "Offer check" \
  --summary "The model file of this check." --licence Apache-2.0 --category models/text --key-dir "$W/lister" \
  --pointer-only --source-url https://example.org/model >"$W/pack.json" & PACKING=$!

# --- keys: nexus-bench makes a key pair on first use; `queue draw` prints the public key ---
ANY=bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku
pub() { "$B" queue draw --result-cid "$ANY" --permille 0 --key-dir "$1" | json 'print(d["node_key"])'; }
PEER1="$(pub "$W/peer1")"; PEER2="$(pub "$W/peer2")"; OWN="$(pub "$W/own")"
cid() { "$S" cid "$1" | python3 -I -c 'import json,sys;t=sys.stdin.read().strip();print(json.loads(t)["cid"] if t.startswith("{") else t.split()[0])'; }
PACK="$(cid "$NBS_PACK/pack.json")"

# --- the real runtime, sharing community items and benchmark records (own HOME and settings; no STUN, no LAN) ---
run_rt() { HOME="$W/home" NEXUS_SWARM_SETTINGS="$W/state/swarm.json" "$NEXUS_RUNTIME_BIN" "$@" >/dev/null; }
run_rt swarm enable --accept; run_rt swarm set share_community on; run_rt swarm set share_bench on
python3 -I - "$W/state/swarm.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); s["stun_servers"] = []; s["lan_listen"] = False
json.dump(s, open(sys.argv[1], "w"))
PY
PORT=$((20000 + RANDOM % 20000)); URL="http://127.0.0.1:$PORT/v1/nexus/swarm"
openssl rand -hex 24 >"$W/token"
# Servers are started as plain commands: $! of a function in the background would be the subshell around it, and the
# server would outlive this script. SECURITY: nothing is left listening after the check (CWE-404).
HOME="$W/home" NEXUS_SWARM_SETTINGS="$W/state/swarm.json" NEXUS_MANAGEMENT_TOKEN="$(cat "$W/token")" \
  "$NEXUS_RUNTIME_BIN" serve --models-dir "$W/models" --port "$PORT" >"$W/rt.log" 2>&1 & PIDS+=($!)
rt() { curl -sS --noproxy '*' -m 20 -H "Authorization: Bearer $(cat "$W/token")" -H 'Content-Type: application/json' "$@"; }
shares() { rt "$URL/bench/status" 2>/dev/null | grep '"running":true' >/dev/null; }
until_ok 60 "the runtime does not share benchmark records" shares

# --- the real gateway: hub, durable queue, relay to the runtime, jobs offered after a minute ---
GPORT=$((PORT + 1)); G="http://127.0.0.1:$GPORT"
ADMIN="$(openssl rand -hex 24)"; ENROLL="$(openssl rand -hex 24)"; SIGNING="$(openssl rand -hex 24)"
start_gw() { # start_gw PERMILLE: this share of the shards is checked
  env -i PATH="$PATH" HOME="$W" GATEWAY_LISTEN="127.0.0.1:$GPORT" GATEWAY_ADMIN_KEY="$ADMIN" GATEWAY_ENROLL_TOKEN="$ENROLL" \
    GATEWAY_SIGNING_KEY="$SIGNING" GATEWAY_STATE_FILE="$W/gw-state.json" GATEWAY_ATTACHMENT_DIR="$W/attachments" \
    GATEWAY_WORKSPACE_DIR="$W/workspaces" GATEWAY_HUB=on GATEWAY_HUB_DIR="$W/hub" \
    GATEWAY_BENCH=on GATEWAY_BENCH_QUEUE_FILE="$W/queue.jsonl" GATEWAY_BENCH_KEY_FILE="$W/queue-key.hex" \
    GATEWAY_BENCH_RESULTS_DIR="$W/results" GATEWAY_BENCH_ADVERTS=required GATEWAY_BENCH_VERIFY_PERMILLE="$1" \
    GATEWAY_BENCH_SWARM=both GATEWAY_BENCH_SWARM_URL="http://127.0.0.1:$PORT" GATEWAY_BENCH_SWARM_TOKEN_FILE="$W/token" \
    GATEWAY_BENCH_SWARM_POLL_SEC=10 GATEWAY_BENCH_SWARM_OFFER_MIN=1 GATEWAY_BENCH_SWARM_PROVIDERS="$PEER1,$PEER2" \
    GATEWAY_BENCH_SWARM_PACKS="gsm8k=$PACK" "$GATEWAY_BIN" >>"$W/gw.log" 2>&1 & GW=$!
  until_ok 30 "the gateway did not start" curl -sf --noproxy '*' -m 5 -o "$W/health" "$G/health"
}
gw() { # gw KEY METHOD PATH [JSON]: the answer's text; fails on an HTTP error
  curl -sS --fail-with-body --noproxy '*' -m 20 -X "$2" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
    ${4:+--data-binary "$4"} "$G$3"
}
start_gw 1000
new_key() { gw "$ADMIN" POST /v1/admin/keys '{"name":"'"$1"'"}' | json 'print(d["key"])'; }
LISTER="$(new_key lister)"; USER="$(new_key user)"; new_key provider >"$W/provider.key"

# --- 1. list the model; its automatic jobs belong to the key that listed it ---
wait "$PACKING" || fail "nexus-share pack"
MANIFEST="$W/package/manifest.json"; PKG="$(cid "$MANIFEST")"
rm -rf -- "$W/src" "$W/package/content.car" # only the signed listing is needed from here on
python3 -I -c 'import json,sys;print(json.dumps({"manifest":open(sys.argv[1]).read()}))' "$MANIFEST" >"$W/listing.json"
R="$(gw "$LISTER" POST /v1/hub/listings "@$W/listing.json")" || fail "listing the package: $R"
json 'assert d["cid"]=="'"$PKG"'" and d["bench"]["queued"]==5, d' <<<"$R" || fail "listing: ${R:0:300}"
JOB1="$(gw "$LISTER" GET /v1/bench/jobs | json '
j={x["suite"]:x["id"] for x in d["data"] if x["model_cid"]=="'"$PKG"'"}; assert len(j)==5, j
print(j.pop("gsm8k"), *j.values())')" || fail "the key that listed the model does not see its jobs"
read -r JOB1 OTHERS <<<"$JOB1"
for j in $OTHERS; do gw "$LISTER" DELETE "/v1/bench/jobs/$j" >"$W/out" || fail "withdrawing a job"; done
# A provider with the lister's own key: it may work here, but not on this model.
printf '%s\n' "$LISTER" >"$W/lister.key"
own() { # own KEY_FILE KEY_DIR: one pass of a provider of the gateway
  NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$W/packs" NBS_ENDPOINT="$NBS_ENDPOINT" NBS_MODEL="$NBS_MODEL" NBS_KEY_DIR="$2" NBS_LIMIT="$LIMIT" \
    "$P2PBENCH_BIN" once --gateway "$G" --key-file "$1" --scratch "$W/scratch" --floor-mb 1024 --heartbeat 5s \
    --advert-key "$2/bench-ed25519.pk8" --runner "$RUNNER" --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT \
    --pass-env NBS_ENDPOINT --pass-env NBS_MODEL --pass-env NBS_KEY_DIR --pass-env NBS_LIMIT
}
own "$W/lister.key" "$W/own" 2>"$W/lister.log" || fail "the lister as a provider"
view() { gw "$1" GET "/v1/bench/jobs/$2"; }
json 'assert d["state"]=="queued" and "network_job" not in d, d' <<<"$(view "$LISTER" "$JOB1")" || fail "the lister got its own model to benchmark"
echo "job 1: queued by listing the package; the key that listed it sees and withdraws its jobs, and gets none to run"

# --- 2. the gateway offers it, and a peer runs it once its runtime knows the package ---
offered() { view "$1" "$2" | json 'print(d.get("network_job",""))' >"$W/net" && [[ -s "$W/net" && "$(cat "$W/net")" == b* ]]; }
until_ok 100 "job 1 was not offered to the network" offered "$LISTER" "$JOB1"
NET1="$(cat "$W/net")"
# Restarted while the job is out. Shards of later jobs are not checked, so job 4 below needs no third provider.
kill "$GW"; wait "$GW" 2>/dev/null || true; start_gw 0
JOB2="$(gw "$USER" POST /v1/bench/jobs '{"model_cid":"'"$PKG"'","suite":"gsm8k","tier":"standard","shards":2,"needs":{"disk_mb":100,"ram_mb":1000,"modality":"text"}}' | json 'print(d["id"])')" || fail "the second job"
work() { # work KEY_DIR: one pass of a peer; prints the report line
  NBS_ENGINE="$NBS_ENGINE" NBS_PACK_ROOT="$W/packs" NBS_ENDPOINT="$NBS_ENDPOINT" NBS_MODEL="$NBS_MODEL" NBS_KEY_DIR="$1" NBS_LIMIT="$LIMIT" \
    "$P2PBENCH_BIN" swarm-work --once --runtime "http://127.0.0.1:$PORT" --token-file "$W/token" --model-file "$NBS_MODEL_FILE" \
    --suite gsm8k --pack "gsm8k=$PACK" --key "$1/bench-ed25519.pk8" --admitted "$PEER1" --admitted "$PEER2" --admitted "$OWN" \
    --max-jobs 2 --runner "$RUNNER" --scratch "$W/scratch" --floor-mb 1024 --settle 1s --claim-for 30m --run-timeout 25m \
    --pass-env NBS_ENGINE --pass-env NBS_PACK_ROOT --pass-env NBS_ENDPOINT --pass-env NBS_MODEL --pass-env NBS_KEY_DIR --pass-env NBS_LIMIT \
    2>>"$W/work.log"
}
ran() { # ran REPORT [JOB SHARD ROLE]: exactly these runs, or none
  python3 -I - "$@" <<'PY'
import json, sys
r, want = json.loads(sys.argv[1]), sys.argv[2:]
assert [[x["job"], str(x["shard"]), x["role"]] for x in r.get("runs") or []] == ([want] if want else []), r
PY
}
REP="$(work "$W/peer1")" || fail "swarm-work (unknown package)"
[[ "$REP" == *"\"$NET1\":\"other_model\""* ]] && ran "$REP" || fail "a package that the runtime does not know: $REP"
# A runtime starts in Offline Mode, in which it asks no hub.
rt --fail-with-body --data-binary '{"offline_mode":false}' "http://127.0.0.1:$PORT/v1/nexus/offline" >"$W/out" || fail "Offline Mode: $(cat "$W/out")"
printf '{"url":"%s","access_key":"%s"}' "$G" "$USER" >"$W/hub.json"
rt --fail-with-body --data-binary "@$W/hub.json" "$URL/share/hub/settings" >"$W/out" || fail "hub settings: $(cat "$W/out")"
REP="$(work "$W/peer1")" || fail "swarm-work (looks at the hub)"
ran "$REP" || fail "a pass that only makes the runtime look at its hub: $REP"
knows() { [[ "$(rt -o "$W/out" -w '%{http_code}' "$URL/share/manifest?cid=$PKG")" == 200 ]]; }
until_ok 30 "the peer's program did not make the runtime learn the package from the hub" knows
REP="$(work "$W/peer1")" || fail "swarm-work (job 1)"
ran "$REP" "$NET1" 0 primary || fail "job 1: $REP"
echo "job 1: offered after a minute; left out while the runtime did not know the package, then run by a peer that recognized its own model file in it"

# --- 3. checked by a second peer, taken over by the gateway ---
REP="$(work "$W/peer2")" || fail "swarm-work (check)"
ran "$REP" "$NET1" 0 verify || fail "check of job 1: $REP"
finished() { view "$1" "$2" | json 'sys.exit(d["state"]!="'"$3"'")'; }
until_ok 40 "the gateway did not take job 1 over" finished "$LISTER" "$JOB1" done
json 'assert d["verification"]["verdicts"]=={"verified":1} and d["verification"]["reruns"]==0, d' <<<"$(view "$LISTER" "$JOB1")" || fail "verdict of job 1"
echo "job 1: checked by a second peer, taken over by the restarted gateway as verified"

# --- 4. two shards, one by the gateway's own provider, one by a peer ---
until_ok 100 "job 2 was not offered to the network" offered "$USER" "$JOB2"
NET2="$(cat "$W/net")"
own "$W/provider.key" "$W/own" 2>"$W/own.log" & RUNNING=$!
claimed() { rt "$URL/bench/records?kind=claim" | json 'sys.exit(all(r["signer"]!="'"$OWN"'" for r in d["records"]))'; }
until_ok 60 "the claim of the gateway's provider did not reach the network" claimed
REP="$(work "$W/peer1")" || fail "swarm-work (job 2)"
ran "$REP" "$NET2" 1 primary || fail "job 2: $REP"
wait "$RUNNING" || fail "the gateway's own provider"
until_ok 40 "the gateway does not have both shards" finished "$USER" "$JOB2" submitted
standing() { rt "$URL/bench/records?kind=result" | json 'sys.exit(all(r["signer"]!="'"$OWN"'" for r in d["records"]))'; }
until_ok 30 "the shard of the gateway's provider did not reach the network" standing
REP="$(work "$W/peer2")" || fail "swarm-work (nothing left)"
ran "$REP" || fail "a pass after the end ran something: $REP"
[[ -z "$(ls -A "$W/scratch")" ]] || fail "files were left in the scratch folder"
echo "job 2 (two shards): the gateway's provider ran the first and said so in the network, the peer ran only the second"

# --- 5. nexus-bench judges the records, and the gateway's copies are the same ---
for kind in job witness claim part result; do
  for c in $(rt "$URL/bench/records?kind=$kind" | json 'print(" ".join(r["cid"] for r in d["records"]))'); do
    rt -o "$W/got/$kind-$c.json" "$URL/bench/record?cid=$c"
  done
done
"$B" queue verify "$W"/got/job-*.json "$W"/got/witness-*.json "$W"/got/claim-*.json "$W"/got/part-*.json >"$W/out" || fail "nexus-bench refuses a record"
"$B" verify "$W"/got/result-*.json --require-pq >"$W/out" || fail "nexus-bench refuses a result"
gw "$LISTER" GET "/v1/bench/jobs/$JOB1/shards/0/result" >"$W/dl0" && gw "$USER" GET "/v1/bench/jobs/$JOB2/shards/0/result" >"$W/dl1" &&
  gw "$USER" GET "/v1/bench/jobs/$JOB2/shards/1/result" >"$W/dl2" || fail "downloading the results"
python3 -I - "$B" "$W" "$NET1" "$NET2" "$PKG" "$PACK" "$PEER1" "$PEER2" "$OWN" "$LIMIT" <<'PY' || fail "nexus-bench disagrees"
import glob, hashlib, json, subprocess, sys
b, w, net1, net2, pkg, pack, peer1, peer2, own, limit = sys.argv[1:]
limit = int(limit)
run = lambda *a: json.loads(subprocess.check_output([b, *a]))
load = lambda kind: {f.rsplit("-", 1)[1][:-5]: json.load(open(f)) for f in glob.glob(f"{w}/got/{kind}-*.json")}
jobs, parts, results = load("job"), load("part"), load("result")
# One record for each job, also after the restart, and both name the package and the operator's test pack.
assert sorted(jobs) == sorted([net1, net2]) and all((j["model_cid"], j["pack_cid"]) == (pkg, pack) for j in jobs.values()), jobs.keys()
assert (jobs[net1]["verify_permille"], jobs[net2]["verify_permille"]) == (1000, 0)
who = {(p["job_cid"], p["shard"], p["role"]): (p["sig"]["public_key"], results[p["result_cid"]]) for p in parts.values()}
assert {k: v[0] for k, v in who.items()} == {(net1, 0, "primary"): peer1, (net1, 0, "verify"): peer2,
                                            (net2, 0, "primary"): own, (net2, 1, "primary"): peer1}, sorted(who)
assert len(results) == 4 and all(r["model_cid"] == pkg and r["sig"]["public_key"] == k for k, r in who.values())
# Question by question: the check gave the same answers, and the two shards are every second answer of job 1.
points = {k: v[1]["item_scores_micro"] for k, v in who.items()}
one = points[net1, 0, "primary"]
assert len(one) == limit and points[net1, 0, "verify"] == one, points
assert [points[net2, s, "primary"] for s in (0, 1)] == [one[0::2], one[1::2]], points
# The gateway's owners download the same bytes that are in the network.
have = {hashlib.sha256(open(f, "rb").read()).hexdigest() for f in glob.glob(f"{w}/got/result-*.json")}
assert all(hashlib.sha256(open(f"{w}/dl{i}", "rb").read()).hexdigest() in have for i in range(3))
adm = ["--admitted", f"{peer1},{peer2},{own}"]
got = run("queue", "parts", f"{w}/got", *adm)
(j,) = got["jobs"]
assert (j["job_cid"], j["complete"], j["n_items"]) == (net2, True, limit) and sorted(j["producers"]) == sorted([own, peer1]), j
assert (got["unused_parts"], got["skipped_unverified"]) == (0, 0), got
tally = run("queue", "tally", f"{w}/got", *adm)["keys"]
assert tally[peer1]["confirmed"] == 1 and all(k["strikes"] == 0 for k in tally.values()), tally
(rep,) = run("score", f"{w}/got", "--model", pkg, "--rounds", "50", *adm)["reports"]
(row,) = rep["benchmarks"]
assert row["benchmark"] == "gsm8k" and abs(row["value"] - sum(one) / limit / 1e6) < 1e-6, row
print(f"nexus-bench agrees: one record for each job, no strikes; job 2 is one run of {limit} questions by two providers, "
      f"score {j['value_micro'] / 1e6:.2f}, the same as job 1; one score for the package: {row['value']:.2f}")
PY
echo "a listed model, offered to peers without a server and scored: PASS"
