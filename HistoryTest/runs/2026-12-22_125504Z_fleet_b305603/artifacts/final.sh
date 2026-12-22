#!/usr/bin/env bash
# SHP-N1 keeper: short check on the final commits after the second rebase. Main had only gained site, docs and
# HistoryTest changes since the full replay (no Go file), so this run repeats formatting, vet, build, the packages the
# change touches, the API docs check and the DCO check, not the whole workflow.
set -euo pipefail
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2
GOFMT="$(go env GOMODCACHE)/golang.org/[REDACTED:email]-amd64/bin/gofmt"
R="$PWD"
echo "== Go files changed on main since the replayed base 5404cf268 (expected: none besides this change)"
git diff --stat 5404cf268 origin/main -- P2P-AI-Gateways P2P-AI-Nodes P2P-AI-Clients | tail -1 || true
for m in P2P-AI-Nodes/Go P2P-AI-Gateways/Go; do cd "$R/$m"; echo "== $m gofmt, vet, build"
 out="$("$GOFMT" -l .)"; test -z "$out"; go vet ./...; go build ./...; done
cd "$R/P2P-AI-Nodes/Go"; go test -race -count=1 ./internal/fleet/ ./internal/node/ ./cmd/p2pnode/ ./cmd/p2preach/
cd "$R/P2P-AI-Gateways/Go"; go test -race -count=1 ./internal/fleet/ ./internal/gateway/
cd "$R"; python3 scripts/check_api_docs.py | tail -1; python3 scripts/check_dco.py --range origin/main..HEAD
echo FINAL-OK
