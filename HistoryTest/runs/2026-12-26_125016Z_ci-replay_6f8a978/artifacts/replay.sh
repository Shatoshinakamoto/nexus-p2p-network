#!/usr/bin/env bash
# replay.sh: run the parts of .github/workflows/ci-cd.yml that a change to Go code, scripts, Dockerfiles or documents can
# affect, in a clean checkout of the current commit, before the pull request is opened.
#
# Phases: (1) job go for the gateway, next to job scripts; (2) job go for nodes and clients; (3) job sast; (4) the Dockerfile
# rules of job security-scans; (5) the offline lab with its real tools; (6) the gateway tests that need a Redis server, on a
# server of their own that listens on this machine only and is stopped at the end.
# Needs: TOOLS (folder with replay_ci.py), GOBIN127 (Go 1.27.5 bin folder), LAB_TOOLS (folder with the six lab tools), GOVULN.
# SECURITY: nothing here needs a secret. The checkout and the Redis data live in one temporary folder, removed at the end.
set -uo pipefail
REPO=$PWD
work=$(mktemp -d /tmp/replay.XXXXXX)
src=$work/src
redis_pid=
finish() {
  [ -n "$redis_pid" ] && kill "$redis_pid" 2>/dev/null
  git -C "$REPO" worktree remove --force "$src" 2>/dev/null
  rm -rf "$work"
}
trap finish EXIT
git worktree add --quiet --detach "$src" HEAD || exit 2
echo "commit $(git -C "$src" rev-parse HEAD), $(go version | cut -d' ' -f3), $(nproc) processors"
export PATH="$GOBIN127:$SCANNERS:$PATH" GOTOOLCHAIN=local RUNNER_TEMP=$work P2P_NODE_GPU_PROBE=0
bad=0
replay() { python3 -I "$TOOLS/replay_ci.py" --root "$src" --logs "$OUT" "$@"; }

echo "== 1. gateway with the race detector; scripts and Compose files"
replay scripts >"$work/scripts.txt" 2>&1 & s=$!
replay go:P2P-AI-Gateways/Go || bad=1
wait "$s" || bad=1
cat "$work/scripts.txt"
echo "== 2. nodes and clients with the race detector"
replay go:P2P-AI-Nodes/Go go:P2P-AI-Clients/Go || bad=1
echo "== 3. code scan (Bandit, gosec for three systems, Semgrep) and its gate"
GOMODCACHE=$(go env GOMODCACHE) GOPATH=$SCAN_GOPATH replay --skip "sast/Install scanners (exact versions)=the same versions are here already" sast || bad=1
echo "== 4. Dockerfile rules"
(cd "$src" && python3 -I scripts/test_check_dockerfile_pins.py && python3 -I scripts/check-dockerfile-pins.py) 2>&1 | tail -n 6
[ "${PIPESTATUS[0]}" -eq 0 ] || bad=1
echo "== 5. offline lab: both Go tools built as the image does it, their known vulnerabilities, and the lab with six real tools"
mkdir -p "$work/labtools"
(cd "$src/deploy/lab/gotools" &&
  CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w -X=main.Version=v2.31.0" -o "$work/labtools/gosec" github.com/securego/gosec/v2/cmd/gosec &&
  CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w -X=github.com/zricethezav/gitleaks/v8/version.Version=v8.30.1" -o "$work/labtools/gitleaks" github.com/zricethezav/gitleaks/v8) || bad=1
for t in gosec gitleaks; do echo "govulncheck $t:"; "$GOVULN" -mode=binary "$work/labtools/$t" || bad=1; done
for t in semgrep pysemgrep bandit; do ln -s "$LAB_TOOLS/$t" "$work/labtools/$t"; done
(cd "$src/P2P-AI-Nodes/Go" && PATH="$work/labtools:$PATH" go test -count=1 -v ./internal/lab/) >"$OUT/lab.log" 2>&1 || bad=1
grep -E "^(--- FAIL|ok|FAIL)|_test.go:[0-9]+: (semgrep|bandit|gosec|gitleaks|flawfinder|shellcheck): |real tools run" "$OUT/lab.log"
echo "lab tests: $(grep -c '^--- PASS' "$OUT/lab.log") passed, $(grep -c '^--- FAIL' "$OUT/lab.log") failed, $(grep -c '^--- SKIP' "$OUT/lab.log") skipped"
(cd "$src" && PATH="$work/labtools:$PATH" python3 -I scripts/offline_lab_e2e.py --offline --require-tools semgrep,bandit,gosec,gitleaks,flawfinder,shellcheck) || bad=1
echo "== 6. gateway tests with a real Redis server"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
mkdir -p "$work/redis"
redis-server --bind 127.0.0.1 --port "$port" --save "" --appendonly no --dir "$work/redis" >"$OUT/redis.log" 2>&1 & redis_pid=$!
sleep 1
(cd "$src/P2P-AI-Gateways/Go" && P2P_TEST_REDIS_URL="redis://127.0.0.1:$port/0" go test -count=1 -v -run 'RealRedis' ./internal/gateway/) >"$OUT/redis_tests.log" 2>&1 || bad=1
grep -E "^(--- |ok|FAIL)" "$OUT/redis_tests.log"
[ "$bad" -eq 0 ] && echo "RESULT: everything above passed" || echo "RESULT: something above failed"
exit "$bad"
