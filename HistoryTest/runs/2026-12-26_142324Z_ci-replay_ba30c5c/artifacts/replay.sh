#!/usr/bin/env bash
# replay.sh: the parts of the CI workflow that ENW-37 (node) and the last merge of main can affect, in a clean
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

echo "== 1. node with the race detector; scripts and Compose files"
replay scripts >"$work/scripts.txt" 2>&1 & s=$!
replay go:P2P-AI-Nodes/Go || bad=1
wait "$s" || bad=1
cat "$work/scripts.txt"
echo "== 3. code scan (Bandit, gosec for three systems, Semgrep) and its gate"
GOMODCACHE=$(go env GOMODCACHE) GOPATH=$SCAN_GOPATH replay --skip "sast/Install scanners (exact versions)=the same versions are here already" sast || bad=1
[ "$bad" -eq 0 ] && echo "RESULT: everything above passed" || echo "RESULT: something above failed"
exit "$bad"
