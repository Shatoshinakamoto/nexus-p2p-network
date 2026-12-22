#!/usr/bin/env bash
# SHP-N6 replay of the CI go job (Go 1.27.5) for both Go modules: gofmt, vet, test -race, build, govulncheck, then
# API docs and DCO. The C++ and Docker jobs are not replayed: the change is Go and docs only.
set -euo pipefail
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2
GOFMT="$(go env GOMODCACHE)/golang.org/[REDACTED:email]-amd64/bin/gofmt"
R="$PWD"; bad=0; T=/tmp/shpn6
for m in P2P-AI-Nodes/Go P2P-AI-Gateways/Go; do cd "$R/$m"; echo "== $m gofmt, vet"
 out="$("$GOFMT" -l .)"; echo "$out"; test -z "$out"; go vet ./...
 echo "== $m go test -race"; rc=0; go test -race -count=1 ./... > $T/t.log 2>&1 || rc=$?
 grep -E "^(ok|FAIL|---|panic|\?)" $T/t.log; [ $rc = 0 ] || { bad=1; tail -80 $T/t.log; }
 echo "== $m build"; go build ./...
 echo "== $m govulncheck v1.9.0"; go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./... | tail -5 || bad=1
done; cd "$R"
echo "== api docs, dco"; python3 scripts/check_api_docs.py | tail -1; python3 scripts/check_dco.py --range origin/main..HEAD
echo "== sast job: bandit 1.9.4, gosec v2.30.0, semgrep 1.184.0, then the gate"
export PATH="$T/venv/bin:$PATH"; S=$T/sast; rm -rf $S; mkdir -p $S
python3 -I scripts/test_sast_gate.py 2>&1 | tail -2
bandit -r P2P-AI-Nodes/Python P2P-AI-Clients/Python P2P-AI-Gateways/conformance scripts deploy -x '*/tests/*,*/test_*.py,*/node_modules/*' -f json -o $S/bandit.json -q 2>/dev/null || true
for m in P2P-AI-Gateways/Go P2P-AI-Nodes/Go P2P-AI-Clients/Go; do n="${m%%/*}"
 (cd "$m" && "$(go env GOPATH)/bin/gosec" -quiet -fmt json -out "$S/gosec-$n.json" -exclude-generated ./... >/dev/null 2>&1) || true; done
semgrep scan --config p/default --metrics off --json -o $S/semgrep.json --exclude HistoryTest --exclude node_modules --exclude '*_test.go' --exclude 'test_*.py' --exclude tests --timeout 30 --quiet >/dev/null 2>&1 || true
python3 -I scripts/sast_gate.py check --bandit $S/bandit.json --gosec $S/gosec-P2P-AI-Gateways.json --gosec $S/gosec-P2P-AI-Nodes.json --gosec $S/gosec-P2P-AI-Clients.json --semgrep $S/semgrep.json --out $S/gate.json | tail -6 || bad=1
echo "== real binaries: port forward through relay, serve, forward, forwards (SHP-N15 check, after the TLS change)"
(cd "$R/P2P-AI-Nodes/Go" && go build -o $T/bin/p2preach ./cmd/p2preach); chmod -R a+rX $T/bin /tmp/shpn15
setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp TMPDIR=/tmp bash /tmp/shpn15/portfwd_e2e.sh $T/bin/p2preach || bad=1
[ $bad = 0 ] && echo ALL-OK
