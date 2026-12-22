set -euo pipefail
export GOTOOLCHAIN=go1.27.5; GOFMT="$(go env GOMODCACHE)/golang.org/[REDACTED:email]-amd64/bin/gofmt"
R="$PWD"; bad=0
for m in P2P-AI-Nodes/Go P2P-AI-Gateways/Go; do cd "$R/$m"; echo "== $m gofmt, vet, build"
 out="$("$GOFMT" -l .)"; echo "$out"; test -z "$out"; go vet ./...; go build ./...
 echo "== $m go test -race"; set +e; go test -race -count=1 ./... > /tmp/fl/t.log 2>&1; rc=$?; set -e; grep -E "^(ok|FAIL|---|panic|\?)" /tmp/fl/t.log; [ $rc = 0 ] || { bad=1; tail -80 /tmp/fl/t.log; }
done; cd "$R"
echo "== api docs, dco"; python3 scripts/check_api_docs.py | tail -1; python3 scripts/check_dco.py --range origin/main..HEAD
[ $bad = 0 ] && echo ALL-OK
