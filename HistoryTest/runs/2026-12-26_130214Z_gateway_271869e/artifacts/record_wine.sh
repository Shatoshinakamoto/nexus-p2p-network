#!/usr/bin/env bash
# Tests of the Go gateway's Windows build, run under Wine from the repository root: internal/gateway in four parts at
# the same time, then the other packages that this change touches. Prints one line per test and the output of every
# failed one, and says for each test in ci-failed-tests.txt (red on windows-latest before the change) how it ended here.
# Wine is not Windows: it reports every file as readable by Everyone, has no symbolic links (os.Symlink reports success
# and makes nothing) and no WSAIoctl for UDP sockets, so tests that need those fail here for that reason alone.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export GOTOOLCHAIN=go1.27.5 GOOS=windows GOARCH=amd64 CGO_ENABLED=0 P2P_NODE_GPU_PROBE=0
export WINEPREFIX="${WINEPREFIX:-/tmp/wingw/prefix}" WINEDEBUG=-all DISPLAY= XDG_RUNTIME_DIR=/run/user/0
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
gw=P2P-AI-Gateways/Go node=P2P-AI-Nodes/Go
# run <test program> <package folder> <log name> [flags of the test program]
run() { ( cd "$2" && /usr/lib/wine/wine64 "$out/$1.exe" -test.v -test.timeout 15m "${@:4}"; echo "$2 ${*:4} exit $?" ) 2>&1 | sed 's/\r//' > "$out/$3.log"; }
for p in internal/gateway internal/filelock internal/replacefile internal/contextpool internal/uploads gatewayrun; do
  ( cd "$gw" && go test -c -o "$out/$(basename "$p").exe" "./$p" ) || exit 9
done
( cd "$node" && go test -c -o "$out/benchprov.exe" ./internal/benchprov ) || exit 9
i=0
for part in '^Test[A-D]' '^Test[E-J]' '^Test[K-P]' '^(Test[Q-Z]|Fuzz|Example)'; do
  i=$((i + 1)); run gateway "$gw/internal/gateway" "g$i" -test.run "$part" &
done
wait
for p in filelock replacefile contextpool uploads; do run "$p" "$gw/internal/$p" "$p" & done
run gatewayrun "$gw/gatewayrun" gatewayrun & run benchprov "$node/internal/benchprov" benchprov & wait
cat "$out"/*.log > "$out/all"
awk '/^=== RUN/ {buf=""; next} /^--- (PASS|SKIP)/ {print; buf=""; next} /^--- FAIL/ {printf "%s", buf; print; buf=""; next}
     / exit [0-9]+$/ {print; next} {if (length(buf) < 6000) buf = buf $0 "\n"}' "$out/all"
echo "--- the tests that were red on windows-latest before the change"
while read -r t; do grep -oE "^--- (PASS|FAIL|SKIP): $t " "$out/all" | sed 's/^--- /  /' || echo "  not run: $t"; done < "$here/ci-failed-tests.txt"
! grep -qE '^(--- FAIL|panic:)' "$out/all"
