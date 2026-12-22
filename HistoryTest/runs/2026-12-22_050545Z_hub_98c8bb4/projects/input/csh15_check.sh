#!/usr/bin/env bash
# CSH-15 checks: hub federation tests plus the CSH-14 hub and ENW-1 federation tests (shared code paths), -race.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
(cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 go test -race -count=1 -v ./internal/gateway/ -run 'TestHubFed|TestHub(OffAndConfig|ListSearch|Refusals|Mature|Model)|TestEmbodiedFed')
python3 -I scripts/check_api_docs.py
