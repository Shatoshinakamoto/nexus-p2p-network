#!/usr/bin/env bash
# Replays the CI job "Go (P2P-AI-Nodes/Go)" of .github/workflows/ci-cd.yml with the Go version CI resolves (1.27.5):
# gofmt, vet, race tests and build of the whole node module.
# SECURITY: fixed commands, no input from outside; nothing is downloaded except Go modules through the Go proxy.
set -euo pipefail
cd P2P-AI-Nodes/Go
export GOTOOLCHAIN=go1.27.5
go version
GOFMT="$(go env GOROOT)/bin/gofmt"
unformatted="$("$GOFMT" -l .)"
test -z "$unformatted" || { echo "gofmt: these files need formatting:"; echo "$unformatted"; exit 1; }
echo "gofmt: clean"
go vet ./...
echo "vet: ok"
go test -race ./...
go build ./...
echo "build: ok"
