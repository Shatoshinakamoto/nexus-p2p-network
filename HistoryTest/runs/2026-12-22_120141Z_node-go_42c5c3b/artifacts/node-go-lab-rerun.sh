#!/usr/bin/env bash
# Re-run of the one package that failed in run 2026-12-22_115858Z_node-go_42c5c3b (internal/lab), in the same
# conditions as the CI job "Go (P2P-AI-Nodes/Go)": Go 1.27.5 and no gitleaks program installed.
# SECURITY: fixed commands, no input from outside.
set -euo pipefail
cd P2P-AI-Nodes/Go
export GOTOOLCHAIN=go1.27.5
# The recorder keeps a scanner folder on PATH for its own gate. internal/lab behaves differently when it finds a
# gitleaks program, so that folder is taken off PATH for the test itself.
PATH="$(printf '%s' "$PATH" | tr ':' '\n' | grep -v -x '/tmp/scanners' | paste -sd: -)"
export PATH
if command -v gitleaks >/dev/null 2>&1; then echo "gitleaks is still on PATH"; exit 1; fi
go version
go test -race -count=1 ./internal/lab/
