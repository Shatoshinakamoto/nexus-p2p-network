#!/usr/bin/env bash
# Tests of the Go gateway module on Linux with the race detector: every other package first, then internal/gateway in
# four parts at the same time. Prints one line per test, and the whole log of a part only when something in it failed.
set -uo pipefail
cd P2P-AI-Gateways/Go || exit 9
export GOTOOLCHAIN=go1.27.5
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
code=0
go test -race -v $(go list ./... | grep -v 'internal/gateway$') > "$out/0" 2>&1 || code=1
go test -race -c -o "$out/gw.test" ./internal/gateway || exit 9
i=0
for part in '^Test[A-D]' '^Test[E-J]' '^Test[K-P]' '^(Test[Q-Z]|Fuzz|Example)'; do
  i=$((i + 1))
  ( cd internal/gateway && "$out/gw.test" -test.v -test.timeout 20m -test.run "$part"; echo "part $part exit $?" ) > "$out/$i" 2>&1 &
done
wait
for i in 0 1 2 3 4; do
  if grep -qE '^(--- FAIL|FAIL|panic:|WARNING: DATA RACE|part .* exit [1-9])' "$out/$i"; then code=1; cat "$out/$i"
  else grep -E '^(--- (PASS|SKIP|FAIL)|ok |part )' "$out/$i"; fi
done
echo "data races: $(cat "$out"/[0-4] | grep -c 'DATA RACE')"
exit $code
