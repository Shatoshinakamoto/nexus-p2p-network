#!/usr/bin/env bash
# Checks the rule for steps that nobody may automate (ENW-12) after the change of 2026-12-22: embodiedpack/irreversible.go and
# the embodied commons of the gateway. Usage: irr_check.sh <P2P-AI checkout> <nexus-database checkout> <folder of this script>
# Needs Go 1.27.5 and rustc. Exit 1 when any part fails.
set -uo pipefail
ROOT="$1"; NXDB="$2"; HERE="$3"
W="$(mktemp -d /tmp/irr.XXXXXX)"; trap 'rm -rf "$W"' EXIT
export GOTOOLCHAIN=go1.27.5
part_rule() { # format, vet, the package's tests with the race detector, the shared list is the current one of nexus-database
  cd "$ROOT/P2P-AI-Nodes/Go" && test -z "$("$(go env GOROOT)/bin/gofmt" -l embodiedpack)" && echo "gofmt ok" && go vet ./embodiedpack && echo "vet ok" \
  && cmp embodiedpack/testdata/enw12-irreversible-vectors.json "$NXDB/crates/nxdb/tests/data/enw12-irreversible-vectors.json" \
  && echo "shared list: same file as nexus-database $(git -C "$NXDB" rev-parse --short HEAD), $(python3 -Ic 'import json,sys;print(len(json.load(open(sys.argv[1]))["targets"]))' embodiedpack/testdata/enw12-irreversible-vectors.json) targets" \
  && go test -race -count=1 -v ./embodiedpack; }
part_commons_race() { cd "$ROOT/P2P-AI-Gateways/Go" && test -z "$("$(go env GOROOT)/bin/gofmt" -l internal/gateway/embodied_commons.go internal/gateway/embodied_commons_test.go)" \
  && echo "gofmt ok" && go vet ./internal/gateway && echo "vet ok" && go test -race -count=1 -v -run 'Commons|Embodied' ./internal/gateway 2>&1 | grep -E '^(---|ok|FAIL|PASS|panic|WARNING: DATA RACE)|^ *--- FAIL'; }
part_gateway() { cd "$ROOT" && python3 scripts/go_test_parts.py; }
part_same_answers() { python3 -I "$HERE/irr_same_answers.py" "$ROOT" "$NXDB" "$W"; }
part_faults() { python3 -I "$HERE/irr_faults.py" "$ROOT"; }
bad=0
run() { local n="$1"; shift; ( ( "$@" ) > "$W/$n.log" 2>&1; echo $? > "$W/$n.rc" ) & }
show() { local rc; rc="$(cat "$W/$1.rc")"; echo "===== $1 (exit $rc)"; cat "$W/$1.log"; [[ "$rc" == 0 ]] || bad=1; }
run rule part_rule; run same_answers part_same_answers; wait
run commons_race part_commons_race; run faults part_faults; wait
run gateway part_gateway; wait
for n in rule same_answers commons_race faults gateway; do show "$n"; done
echo "===== summary"
for n in rule commons_race; do echo "$n: passed $(grep -cE '^--- PASS' "$W/$n.log"), failed $(grep -cE '^--- FAIL' "$W/$n.log"), skipped $(grep -cE '^--- SKIP' "$W/$n.log")"; done
grep -h "deliberate changes" "$W/faults.log"; grep -h "same answer" "$W/same_answers.log"; tail -1 "$W/gateway.log"
[[ $bad == 0 ]] && echo "RESULT: pass" || echo "RESULT: fail"; exit $bad
