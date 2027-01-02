#!/usr/bin/env bash
# Usage: check.sh REPO GOSEC NATIVEBOX -- tests of SHP-N8, run from anywhere; writes only below /tmp/n8run.
set -euo pipefail
repo=$1 gosec=$2
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2 FLEETCI_TEST_NATIVEBOX=$3
cd "$repo/P2P-AI-Nodes/Go"
echo "== go test -race"
go test -race -count=1 -v ./internal/fleetci/ ./internal/fleetway/ ./cmd/p2pnode/ ./internal/hostapi/ ./internal/sandbox/ ./internal/reach/
for os in linux windows darwin; do echo "== go vet $os"; GOOS=$os go vet ./internal/fleetci/ ./internal/fleetway/ ./cmd/p2pnode/; done
echo "== gosec + sast gate"
"$gosec" -quiet -no-fail -fmt json -out /tmp/n8run/gosec.json ./internal/fleetci/ ./internal/fleetway/ ./cmd/p2pnode/
cd "$repo"
python3 -I scripts/sast_gate.py check --gosec /tmp/n8run/gosec.json
python3 -I scripts/setup_bundle.py check
