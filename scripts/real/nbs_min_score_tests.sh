#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_min_score_tests.sh
# Purpose: all checks for minimum-score routing and own-model scoring (NBS-45/46; docs/commands/nbs-min-score-tests.md):
#          every Go test of the gateway and the node, then the new tests with the race detector and a short fuzz run.
#          The big gateway package is split over three processes, so the whole script needs about two minutes, not four.
# Inputs: none. Output: one line per package or part, every failing test, exit 0 only when all passed.
# Security: ordinary user, local test servers only, no secrets; temporary folder removed on exit (CWE-377, CWE-459).
# Dependencies: bash, Go (toolchain from go.mod).
# =============================================================================
set -euo pipefail
export GOTOOLCHAIN=auto
root="$(git rev-parse --show-toplevel)"
t="$(mktemp -d)"
trap 'rm -rf -- "$t"' EXIT
gw="$root/P2P-AI-Gateways/Go" node="$root/P2P-AI-Nodes/Go" parts=3 rc=0 pids=()

(cd "$gw" && go test -c -o "$t/gateway.test" ./internal/gateway && go vet ./internal/gateway)
# Every top-level test goes to exactly one part, in turn; the counts are checked below so that none is lost.
(cd "$gw/internal/gateway" && "$t/gateway.test" -test.list '.*') | grep -E '^(Test|Fuzz|Example)' >"$t/all"
for ((i = 0; i < parts; i++)); do
  awk -v n="$parts" -v i="$i" 'NR % n == i' "$t/all" >"$t/list$i"
  (cd "$gw/internal/gateway" && "$t/gateway.test" -test.timeout 10m -test.v \
    -test.run "^($(paste -sd'|' "$t/list$i"))\$") >"$t/gateway part $i" 2>&1 & pids+=($!)
done
(cd "$gw" && go list ./... | grep -v '/internal/gateway$' | xargs go test) >"$t/gateway other packages" 2>&1 & pids+=($!)
(cd "$node" && go vet ./... && go test ./...) >"$t/node" 2>&1 & pids+=($!)
for p in "${pids[@]}"; do wait "$p" || rc=1; done

ran="$(cat "$t"/gateway\ part\ * | grep -aEc '^--- (PASS|FAIL|SKIP): ' || true)"
echo "gateway package: $(wc -l <"$t/all") tests listed, $ran ran in $parts parts, $(cat "$t"/gateway\ part\ * | grep -aEc '^--- SKIP: ' || true) skipped"
[[ "$ran" == "$(wc -l <"$t/all")" ]] || { echo "some tests did not run"; rc=1; }
for f in "$t"/gateway\ * "$t/node"; do
  # Messages of single tests are only worth reading when something failed.
  want='^(ok|FAIL|--- FAIL|panic)'
  if grep -aqE '^(--- FAIL|FAIL|panic)' "$f"; then want="$want|_test\.go:[0-9]+:"; fi
  grep -aE "$want" "$f" | sed "s#^#$(basename "$f"): #" | head -60 || true
done
echo "== race detector"
(cd "$gw" && go test -race -count=1 -run 'TestBenchHost' ./internal/gateway) >"$t/r1" 2>&1 & a=$!
(cd "$node" && go test -race -count=1 -run 'Host|Own|FileCID|Bundle' ./sharepkg ./sharestore ./internal/node ./internal/benchprov ./cmd/p2pbench) >"$t/r2" 2>&1 & b=$!
wait "$a" || rc=1
wait "$b" || rc=1
grep -ahE '^(ok|FAIL|--- FAIL)|DATA RACE' "$t/r1" "$t/r2" || true
echo "== fuzz"
(cd "$node" && go test -run '^$' -fuzz FuzzHostBundle -fuzztime 10s ./sharepkg) | tail -3 || rc=1
exit "$rc"
