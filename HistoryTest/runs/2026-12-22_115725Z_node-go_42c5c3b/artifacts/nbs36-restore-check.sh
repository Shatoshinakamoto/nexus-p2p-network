#!/usr/bin/env bash
# Checks named by the benchmark thread for the restored NBS-36 code, with the Go version CI uses (1.27.x = 1.27.5).
# SECURITY: fixed commands, no input from outside; nothing is downloaded except Go modules through the Go proxy.
set -euo pipefail
cd P2P-AI-Nodes/Go
export GOTOOLCHAIN=go1.27.5
go version
go test ./sharepkg/ ./internal/benchprov/ ./cmd/p2pbench/
GOOS=windows go vet ./sharepkg/ ./internal/benchprov/ ./cmd/p2pbench/
echo "windows vet: ok"
