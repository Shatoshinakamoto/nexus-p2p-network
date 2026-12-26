#!/usr/bin/env bash
# The checks of net-RULES-NOW for the changed Go packages of SHP-N6 (client) and SHP-N14: build, vet for three systems,
# the pinned gofmt, go test -race, gosec (the version CI pins) for three systems with the baseline gate.
# Usage: check.sh REPOSITORY GOSEC NATIVEBOX. No network, no privileges beyond the account's own.
set -euo pipefail
repo=$1 gosec=$2 box=$3
export GOTOOLCHAIN=go1.27.5
cd "$repo/P2P-AI-Nodes/Go"
pk="./cmd/p2pnode ./internal/fleet ./internal/fleetci ./internal/node ./internal/sandbox ./internal/teleport"
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
echo "== build"; go build -o "$out/" ./cmd/p2pnode
for s in linux windows darwin; do echo "== vet $s"; GOOS=$s go vet $pk; done
echo "== gofmt"; f=$("$(go env GOMODCACHE)/golang.org/[REDACTED:email]-amd64/bin/gofmt" -l cmd/p2pnode internal/fleet internal/fleetci internal/node internal/sandbox internal/teleport); test -z "$f" || { echo "$f"; exit 1; }
echo "== test -race"; FLEETCI_TEST_NATIVEBOX=$box go test -race -count=1 -p 2 -v $pk > "$out/test.log" 2>&1 || { grep -E '^(--- FAIL|FAIL|panic| +[a-z_]+_test.go)' "$out/test.log" | head -60; echo "tests failed"; exit 1; }
grep -E '^(ok|FAIL)|^--- SKIP' "$out/test.log"
echo "passed: $(grep -cE '^ *--- PASS' "$out/test.log") (with subtests), top level: $(grep -cE '^--- PASS' "$out/test.log"), failed: $(grep -cE '^ *--- FAIL' "$out/test.log" || true), skipped: $(grep -cE '^ *--- SKIP' "$out/test.log" || true)"
echo "== tests of the new parts"; grep -E '^--- (PASS|FAIL|SKIP): Test(CI|Dispatch|Config|Store|OnlyMembers|MemberIsAsked|OnlyTheOwners|PackMust|TwoAskers|Queue|TooLittle|CutConn|ResultIs|LyingRunner|JobIs|JobEnv|Limits|Nothing|LogTail|Sandbox|StopAnd|PrepareFails|CommitOnly|RedactAnd|NodeCopy)' "$out/test.log"
echo "== gosec"; r=()
for s in linux windows darwin; do GOOS=$s "$gosec" -fmt json -out "$out/$s.json" -exclude-generated ./... >/dev/null 2>&1 || true; r+=(--gosec "$out/$s.json"); done
cd "$repo"; python3 -I scripts/sast_gate.py check "${r[@]}" | grep -v '^FIXED or moved'
