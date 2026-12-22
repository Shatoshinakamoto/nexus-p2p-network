#!/usr/bin/env bash
# CSH-14 checks: Go nexus-share reader (Rust vectors) and the gateway hub routes; API docs coverage.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
(cd P2P-AI-Nodes/Go && GOTOOLCHAIN=go1.27.5 go test -race -count=1 -v ./sharepkg/)
(cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 go test -race -count=1 -v ./internal/gateway/ -run 'TestHub(OffAndConfig|ListSearch|Refusals|Mature|Model)')
python3 -I scripts/check_api_docs.py
