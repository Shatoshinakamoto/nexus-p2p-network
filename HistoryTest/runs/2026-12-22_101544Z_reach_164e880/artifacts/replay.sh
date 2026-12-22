#!/usr/bin/env bash
# SHP-N15 replay of the CI go job (Go 1.27.5) for both Go modules, API docs, DCO, govulncheck, then the real-binary
# port-forward check (portfwd_e2e.sh, as an unprivileged user because p2preach refuses root).
set -euo pipefail
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2
GOFMT="$(go env GOMODCACHE)/golang.org/[REDACTED:email]-amd64/bin/gofmt"
R="$PWD"; bad=0; T=/tmp/shpn15
for m in P2P-AI-Nodes/Go P2P-AI-Gateways/Go; do cd "$R/$m"; echo "== $m gofmt, vet"
 out="$("$GOFMT" -l .)"; echo "$out"; test -z "$out"; go vet ./...
 echo "== $m go test -race"; rc=0; go test -race -count=1 ./... > $T/t.log 2>&1 || rc=$?
 grep -E "^(ok|FAIL|---|panic|\?)" $T/t.log; [ $rc = 0 ] || { bad=1; tail -80 $T/t.log; }
 echo "== $m build"; go build ./...
 echo "== $m govulncheck v1.9.0"; go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./... | tail -5 || bad=1
done; cd "$R"
echo "== api docs, dco"; python3 scripts/check_api_docs.py | tail -1; python3 scripts/check_dco.py --range origin/main..HEAD
echo "== real binaries: relay, serve, forward, forwards (three processes and a tiny HTTP server)"
(cd "$R/P2P-AI-Nodes/Go" && go build -o $T/bin/p2preach ./cmd/p2preach); chmod -R a+rX $T
setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp TMPDIR=/tmp bash $T/portfwd_e2e.sh $T/bin/p2preach || bad=1
[ $bad = 0 ] && echo ALL-OK
