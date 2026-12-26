#!/usr/bin/env bash
# Checks of the branch claude/shp-net-views (SHP-N11, SHP-N12), run from the repository's top folder: Go build, vet (Linux
# and Windows), gofmt, tests with the race detector of the changed packages and of the two they build on, the hostile
# tests ten times, gosec with the repository's gate, route docs, setup file list.
# Security: read-only checks; temporary files go to a private folder that is removed at the end (CWE-377).
set -uo pipefail
export GOTOOLCHAIN=go1.27.5
GOSEC="${GOSEC:-/tmp/netviews/gosec}" # v2.31.0, as in .github/workflows/ci-cd.yml
R="$PWD"; bad=0; T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
GOFMT="$(go env GOMODCACHE)/golang.org/[REDACTED:email]-amd64/bin/gofmt"
step() { local n="$1"; shift; if "$@"; then echo "STEP OK   $n"; else echo "STEP FAIL $n"; bad=1; fi; }
nofmt() { local o; o="$("$GOFMT" -l internal/fleetview internal/node cmd/p2pnode)"; echo "$o"; test -z "$o"; }
sec() { GOOS="$1" "$GOSEC" -quiet -fmt json -out "$T/$1.json" ./internal/fleetview ./internal/node ./cmd/p2pnode >/dev/null 2>&1; test -s "$T/$1.json"; }
cd "$R/P2P-AI-Nodes/Go" || exit 1
step build go build -p 2 ./...
step vet go vet ./internal/fleetview ./internal/node ./cmd/p2pnode
step vet-windows env GOOS=windows go vet ./internal/fleetview ./internal/node ./cmd/p2pnode
step gofmt nofmt
go test -race -count=1 -p 2 -v ./internal/fleetview ./internal/node ./cmd/p2pnode ./internal/teleport ./internal/fleet > "$T/t.log" 2>&1; rc=$?
grep -E "^(ok|FAIL|panic)|^--- (FAIL|SKIP)|^    --- FAIL" "$T/t.log"
echo "tests: passed $(grep -c '^--- PASS' "$T/t.log"), failed $(grep -c '^--- FAIL' "$T/t.log"), skipped $(grep -c '^--- SKIP' "$T/t.log")"
if [ "$rc" != 0 ]; then grep -A30 -E "^--- FAIL|DATA RACE|^panic" "$T/t.log" | head -150; fi
step go-test-race test "$rc" = 0
step repeat-10 go test -race -count=10 -p 2 ./internal/fleetview
step gosec-linux sec linux
step gosec-windows sec windows
cd "$R" || exit 1
gate() { python3 -I scripts/sast_gate.py check --gosec "$T/linux.json" --gosec "$T/windows.json" --out "$T/gate.json" | grep -v "^FIXED"; test "${PIPESTATUS[0]}" = 0; }; step sast-gate gate
step api-docs python3 scripts/check_api_docs.py
step setup-list python3 -I scripts/setup_bundle.py check
[ "$bad" = 0 ] && echo ALL-OK
exit "$bad"
