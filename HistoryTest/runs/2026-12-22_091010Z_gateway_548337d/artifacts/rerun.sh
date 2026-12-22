#!/usr/bin/env bash
# Re-run of the one package that failed in the full replay, after its fix: gofmt, vet and build of the module, then the package under -race.
set -euo pipefail
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2
G="$(go env GOMODCACHE)/golang.org/toolchain"; G="$[REDACTED:email]-amd64/bin/gofmt"
cd P2P-AI-Gateways/Go
test -z "$("$G" -l .)"; go vet ./...; go build ./...
go test -race -count=20 -run TestAgentGuard ./internal/gateway
go test -race -count=1 ./internal/gateway 2>&1 | grep -E '^(ok|FAIL|---|panic)|DATA RACE'
