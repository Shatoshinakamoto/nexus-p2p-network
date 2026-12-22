#!/usr/bin/env bash
# SHP-N1 keeper after the rebase: the node module's tests again, without a gitleaks binary on PATH (the failed
# replay had one on PATH and the untouched internal/lab test picked it up).
set -euo pipefail
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2
if command -v gitleaks >/dev/null; then echo "gitleaks is on PATH: remove it for this run"; exit 2; fi
cd P2P-AI-Nodes/Go
go test -race -count=1 ./... 2>&1 | grep -E "^(ok|FAIL|---|panic|\?)"
echo NODE-MODULE-OK
