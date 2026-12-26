#!/usr/bin/env bash
# The device list file: Go tests with the race detector, vet for both systems, and the Windows tests that Wine can judge.
# Wine is not Windows: it does not close a file that is already open to others (the older key file test
# TestWindowsKeyFileTightenedWhenInheritedACL, green on Windows, fails there in the same way), so that part is GitHub's Windows job's.
set -euo pipefail
cd P2P-AI-Nodes/Go
go vet ./internal/fleet ./cmd/p2phands; GOOS=windows go vet ./internal/fleet ./cmd/p2phands ./cmd/p2pnode; echo "vet: ok for linux and windows"
go test -race -count=1 -v ./internal/fleet ./cmd/p2phands ./cmd/p2pnode | grep -E '^(--- |ok|FAIL|PASS)'
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
GOOS=windows go test -c -o "$t/fleet.test.exe" ./internal/fleet; GOOS=windows go test -c -o "$t/hands.test.exe" ./cmd/p2phands
wine() { env -i HOME="$t" PATH=/usr/bin:/bin WINEPREFIX="$WINEPREFIX" WINEDEBUG=-all timeout 100 /usr/lib/wine/wine64 "$@"; }
echo "Wine, not Windows:"
(cd internal/fleet && wine "$t/fleet.test.exe" -test.v -test.skip TestLogFileIsClosedToOtherAccounts)
(cd cmd/p2phands && wine "$t/hands.test.exe" -test.v)
cd ../..; bash scripts/embodied_signals_smoke.sh
