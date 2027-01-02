#!/usr/bin/env bash
# replay.sh: the parts of the CI workflow that the token count limits and the TypeScript cap rule can affect, in a clean
# checkout of the current commit.
# Needs: TOOLS (folder with replay_ci.py), GOBIN127, SCANNERS, SCAN_GOPATH, OUT (folder for logs).
# SECURITY: nothing here needs a secret. The checkout and the Redis data live in one temporary folder, removed at the end.
set -uo pipefail
REPO=$PWD
work=$(mktemp -d /tmp/replay.XXXXXX); src=$work/src; redis_pid=
finish() {
  [ -n "$redis_pid" ] && kill "$redis_pid" 2>/dev/null
  git -C "$REPO" worktree remove --force "$src" 2>/dev/null
  rm -rf "$work"
}
trap finish EXIT
git worktree add --quiet --detach "$src" HEAD || exit 2
export PATH="$GOBIN127:$SCANNERS:$PATH" GOTOOLCHAIN=local RUNNER_TEMP=$work P2P_NODE_GPU_PROBE=0
echo "commit $(git -C "$src" rev-parse HEAD), $(go version | cut -d' ' -f3), node $(node --version), $(nproc) processors"
bad=0
replay() { python3 -I "$TOOLS/replay_ci.py" --root "$src" --logs "$OUT" "$@"; }

echo "== 1. gateway with the race detector; scripts and Compose files"
replay scripts >"$work/scripts.txt" 2>&1 & s=$!
replay go:P2P-AI-Gateways/Go || bad=1
replay go:P2P-AI-Nodes/Go || bad=1
wait "$s" || bad=1
cat "$work/scripts.txt"
echo "== 2. TypeScript: the job of gateway-core, and the TypeScript and shared API lines of scripts/test-all.sh"
replay typescript:decentralized/gateway-core || bad=1
{ echo 'set -euo pipefail; step() { echo "==> $1"; }'; sed -n '/^step "Gateway core TS/,/^done$/p' "$src/scripts/test-all.sh"; } >"$work/part.sh"
(cd "$src" && bash "$work/part.sh") >"$OUT/test_all_part.log" 2>&1 || bad=1
grep -E "^(==>|# (tests|pass|fail|skipped) |ℹ (tests|pass|fail|skipped) |Ran |OK|FAIL|not ok)|passed|conformance:" "$OUT/test_all_part.log"
echo "== 3. code scan (Bandit, gosec for three systems, Semgrep) and its gate"
GOMODCACHE=$(go env GOMODCACHE) GOPATH=$SCAN_GOPATH replay --skip "sast/Install scanners (exact versions)=the same versions are here already" sast || bad=1
echo "== 4. gateway tests with a real Redis server"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
mkdir -p "$work/redis"
redis-server --bind 127.0.0.1 --port "$port" --save "" --appendonly no --dir "$work/redis" >"$OUT/redis.log" 2>&1 & redis_pid=$!
sleep 1
(cd "$src/P2P-AI-Gateways/Go" && P2P_TEST_REDIS_URL="redis://127.0.0.1:$port/0" go test -count=1 -v -run 'RealRedis' ./internal/gateway/) >"$OUT/redis_tests.log" 2>&1 || bad=1
grep -E "^(--- |ok|FAIL)" "$OUT/redis_tests.log"
echo "== 5. the other jobs that can run here: Go clients, TypeScript nodes and clients, Python, dependency and secret scans"
replay go:P2P-AI-Clients/Go typescript:P2P-AI-Nodes/TypeScript typescript:P2P-AI-Clients/TypeScript || bad=1
replay --skip "python/Install project and test dependencies=installed here already" python || bad=1
GOMODCACHE=$(go env GOMODCACHE) GOPATH=$SCAN_GOPATH replay --skip "security-scans/Install scanners (exact versions)=govulncheck 1.9.0 is here; no Cargo or requirement file differs from main" --skip "security-scans/Install trivy (pinned, SHA-256 verified)=github.com is not reachable from here" --skip "security-scans/trivy config (Dockerfile and IaC misconfigurations, high and above)=no trivy; no Dockerfile differs from main" --skip "security-scans/cargo audit=no Cargo file differs from main" --skip "security-scans/pip-audit=no requirement file differs from main" security-scans || bad=1
(cd "$src" && "$HOME/go/bin/gitleaks" git --log-opts="origin/main..HEAD" --no-banner -l error --redact .) && echo "gitleaks over origin/main..HEAD: clean" || bad=1
[ "$bad" -eq 0 ] && echo "RESULT: everything above passed" || echo "RESULT: something above failed"
exit "$bad"
