#!/usr/bin/env bash
# ENW-37: tests of the two Go packages with the race detector, vet for both systems, then the real programs with a real gateway.
set -euo pipefail
(cd P2P-AI-Nodes/Go
 go vet ./embodiedhands ./cmd/p2phands; GOOS=windows go vet ./embodiedhands ./cmd/p2phands; echo "vet: ok for linux and windows"
 go test -race -count=1 -v ./embodiedhands ./cmd/p2phands | grep -E '^(--- |ok|FAIL|PASS)')
(cd P2P-AI-Gateways/Go && go test -race -count=1 -run 'Embodied|Hands' ./internal/gateway)
bash scripts/embodied_signals_smoke.sh
