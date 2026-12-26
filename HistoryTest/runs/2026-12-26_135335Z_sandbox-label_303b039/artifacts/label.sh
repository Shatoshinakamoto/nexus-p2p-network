#!/usr/bin/env bash
# The sandbox package of the Go node: its tests on Linux, vet for both systems, and the new Windows test under Wine (not Windows).
# Needs go on PATH and Wine; WINEPREFIX is a throwaway folder.
set -euo pipefail
cd P2P-AI-Nodes/Go
go vet ./internal/sandbox ./cmd/p2psandbox; GOOS=windows go vet ./internal/sandbox ./cmd/p2psandbox; echo "vet: ok for linux and windows"
go test -count=1 ./internal/sandbox ./cmd/p2psandbox
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
GOOS=windows go test -c -o "$t/sandbox.test.exe" ./internal/sandbox
cd internal/sandbox
env -i HOME="$t" PATH=/usr/bin:/bin WINEPREFIX="$WINEPREFIX" WINEDEBUG=-all timeout 100 /usr/lib/wine/wine64 "$t/sandbox.test.exe" -test.v -test.run TestLabelRefusedSaysWhatToDo
