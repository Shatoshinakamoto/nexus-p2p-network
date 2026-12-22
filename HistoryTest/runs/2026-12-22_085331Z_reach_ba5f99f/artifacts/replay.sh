#!/usr/bin/env bash
# SHP-N4 replay of the CI go job (Go 1.27.5) for both Go modules, API docs, DCO, govulncheck, then the real-binary check.
set -euo pipefail
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2
GOFMT="$(go env GOMODCACHE)/golang.org/toolchain"; GOFMT="$[REDACTED:email]-amd64/bin/gofmt"
R="$PWD"; bad=0; T=/tmp/shpn4
for m in P2P-AI-Nodes/Go P2P-AI-Gateways/Go; do cd "$R/$m"; echo "== $m gofmt, vet"
 out="$("$GOFMT" -l .)"; echo "$out"; test -z "$out"; go vet ./...
 echo "== $m go test -race"; rc=0; go test -race -count=1 ./... > $T/t.log 2>&1 || rc=$?
 grep -E "^(ok|FAIL|---|panic|\?)" $T/t.log; [ $rc = 0 ] || { bad=1; tail -80 $T/t.log; }
 echo "== $m build"; go build ./...
 echo "== $m govulncheck v1.9.0"; go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./... | tail -5 || bad=1
done; cd "$R"
echo "== api docs, dco"; python3 scripts/check_api_docs.py | tail -1; python3 scripts/check_dco.py --range origin/main..HEAD
[ $bad = 0 ] && echo ALL-OK
