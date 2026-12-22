#!/usr/bin/env bash
# CSH-17 checks: verified publisher badge tests, contributor account tests and all hub tests (shared code), -race;
# p2pshare publisher-proof message test; API docs coverage.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
(cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 go test -race -count=1 -v ./internal/gateway/ -run 'TestHubPublisher|TestContributor|TestHub')
(cd P2P-AI-Nodes/Go && GOTOOLCHAIN=go1.27.5 go test -race -count=1 -v ./cmd/p2pshare/)
python3 -I scripts/check_api_docs.py
