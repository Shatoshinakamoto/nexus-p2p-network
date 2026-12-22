# Notes for 2026-12-22_062459Z_hub_af35c00

## 2026-12-22 06:25 UTC

Script text (/tmp/csh14v.sh):
#!/usr/bin/env bash
# CSH-14/25 hub votes: sharepkg (Rust vote vectors) + gateway hub tests under -race, gofmt, API docs coverage.
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
GF="$(GOTOOLCHAIN=go1.27.5 go env GOMODCACHE)/golang.org/[REDACTED:email]-amd64/bin/gofmt"
test -z "$("$GF" -l "$root/P2P-AI-Gateways/Go/internal/gateway" "$root/P2P-AI-Nodes/Go/sharepkg")"
(cd "$root/P2P-AI-Nodes/Go" && GOTOOLCHAIN=go1.27.5 go test -race -count=1 -v ./sharepkg/ 2>&1 | grep -E "^(--- |ok|FAIL)")
(cd "$root/P2P-AI-Gateways/Go" && GOTOOLCHAIN=go1.27.5 go test -race -count=1 -v -run 'TestHub' ./internal/gateway/ 2>&1 | grep -E "^(--- |ok|FAIL)")
python3 -I "$root/scripts/check_api_docs.py" | tail -1
