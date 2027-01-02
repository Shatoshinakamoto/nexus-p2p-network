#!/usr/bin/env bash
# SHP-N9 browser check: gateway harness + p2pai CLI + headless Chrome.
set -euo pipefail
cd /tmp/wt/n9/P2P-AI-Gateways/Go
rm -f /tmp/n9e2e/env /tmp/n9e2e/done /tmp/n9e2e/ran
GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2 N9_E2E=/tmp/n9e2e go test ./internal/gateway -run ZZRemoteE2E -count=1 -v >/tmp/n9e2e/go.log 2>&1 &
server=$!
for _ in $(seq 600); do [ -s /tmp/n9e2e/env ] && break; sleep 0.2; done
/tmp/n9e2e/venv/bin/python /tmp/n9e2e/e2e.py
wait "$server"
grep -E "^(--- |ok|FAIL)" /tmp/n9e2e/go.log
