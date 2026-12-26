#!/usr/bin/env bash
# Runs the real test command of every maintained component (Linux/macOS).
# Usage: scripts/test-all.sh [--e2e]
# SECURITY: strict mode; no listeners opened unless --e2e (needs e2e-matrix.ps1 / PowerShell); --e2e binds 127.0.0.1 only.
# The legacy p2p-ai-model-network gateway (never compiled) was removed on 2026-11-08; P2P-AI-Gateways/Go replaces it.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

step() { echo "==> $1"; }

# Three required tests draw the tray and app icons and are skipped without Pillow; the gate at the end then refuses the
# whole run. Say so now, not after an hour (an outdated machine lost whole runs to this until 2026-12-26).
# SECURITY: nothing is installed here; the command names the hash-pinned file (CWE-494).
if ! python3 -c 'import PIL.Image' >/dev/null 2>&1; then
  echo "test-all needs Pillow in the Python it uses ($(command -v python3 || echo 'python3 not found')). Install it with:" >&2
  echo "  python3 -m pip install --require-hashes -r P2P-AI-Nodes/Python/requirements-gui.txt" >&2
  exit 1
fi

# PRC-H-01: skip-gate (PRC-E-09). A run that "passes" because a required test was skipped or never ran is a
# false green. Each suite that can emit a machine-readable report writes one from the SAME test invocation
# (not a second run), and after every suite passes this script runs scripts/check_required_tests.py over those
# reports and scripts/required-tests.txt: a required test that was skipped, missing or failed stops the run
# with exit 1 even though every suite exited 0. GitHub gating stays PRC-A-25 (this is the local gate).
report_dir="$(mktemp -d)"
cleanup() { rm -rf "$report_dir"; }
trap cleanup EXIT

# go_json <report-file> <dir>: run `go test -json ./...` once in <dir>, writing the full JSON stream to
# <report-file>. Exits non-zero if any test fails (go test -json still exits 1 on failure). On success the
# console prints one summary line per package; on failure the console gets the failed tests with the last 30 lines
# of each (at most 20 tests), and the step fails, so set -e stops the run.
go_json() {
  local report="$1" dir="$2"
  local rc=0
  # SECURITY/robustness: stderr (e.g. "go: downloading ..." toolchain/module notices) goes to its own file, never
  # into the JSON stream, so the skip gate can parse the report (a mixed stream failed the gate on 2026-12-18).
  ( cd "$dir" && go test -json ./... > "$report" 2> "$report.stderr" ) || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "    go test failed in $dir (see $report)" >&2
    tail -n 40 "$report.stderr" >&2 || true
    grep -E '"Action":"fail"|FAIL:|panic:' "$report" | tail -n 60 >&2 || true
    # Then the last lines of each failed test, so that the log says why it failed and not only that it did.
    # SECURITY: they stay JSON, so text that a test prints cannot give the CI runner a command (CWE-117).
    local name
    while IFS= read -r name; do
      echo "=== FAIL OUTPUT: $name ===" >&2
      grep -F "\"Test\":\"$name\"" "$report" | tail -n 30 >&2 || true
    done < <(grep -F '"Action":"fail"' "$report" | sed -nE 's/.*"Test":"([^"]+)".*/\1/p' | sort -u | head -n 20)
    return "$rc"
  fi
  echo "    ($(grep -c '"Action":"pass"' "$report") test actions passed, 0 failures)"
}

# pytest_junit <report-file> <dir>: run pytest once in <dir> with a JUnit report; exits non-zero on failure.
pytest_junit() {
  local report="$1" dir="$2"
  ( cd "$dir" && python3 -m pytest -q --junitxml "$report" )
}

# Go modules that feed the gate. Their exit codes still gate the run (set -e).
go_json "$report_dir/gateways-go.json" P2P-AI-Gateways/Go
step "Gateway core TS (decentralized)"; (cd decentralized/gateway-core && npm ci && npm test)
# Both gateways answer the same shared cases. Until 2026-12-26 only the Go gateway was checked, and two cases failed on
# the TypeScript one unnoticed. Two commands, because a failure in front of && does not stop a script under set -e.
step "Gateway conformance"
python3 -m unittest P2P-AI-Gateways/conformance/test_run.py
python3 P2P-AI-Gateways/conformance/run.py --gateway go,dts
# The decentralized gateway's own tests and those of the packages around it; it links protocol and gateway-core, which
# the line above has built.
for p in protocol gateway directory; do
  step "Decentralized TS ($p)"; (cd "decentralized/$p" && npm ci && npm test)
done
# Deterministic node tests: no host GPU probing; mocked nvidia-smi/rocm-smi/WMI output is tested.
export P2P_NODE_GPU_PROBE=0
go_json "$report_dir/node-go.json" P2P-AI-Nodes/Go
go_json "$report_dir/clients-go.json" P2P-AI-Clients/Go
step "Clients TS";     (cd P2P-AI-Clients/TypeScript && npm ci && npm test)
step "Clients Python"; (cd P2P-AI-Clients/Python && python3 -m unittest discover -s tests)
step "Node Rust";      (cd P2P-AI-Nodes/Rust && cargo test)
pytest_junit "$report_dir/node-python.xml" P2P-AI-Nodes/Python
step "Node TS";        (cd P2P-AI-Nodes/TypeScript && npm ci && npm test)
step "Node C++";       (cd P2P-AI-Nodes/CPP && cmake -S . -B build -G Ninja && cmake --build build && ctest --test-dir build --output-on-failure)
step "Runtime C++";    (cd P2P-AI-Distributed/CPP && cmake -S . -B build-ci -G Ninja && cmake --build build-ci && ctest --test-dir build-ci --output-on-failure)
step "Web";            (cd P2P-AI-Web/TypeScript && npm ci && npm run typecheck && npm run lint && npm test && npm run build)

# PRC-H-01: the skip gate. Every report captured above is fed to the checker with the required list; a required
# test that was skipped, missing or failed -> exit 1 -> this run fails. Suites with no parseable report
# (npm, cargo, C++, unittest clients) are covered by their own exit codes above.
step "Required-tests gate (skip gate, PRC-E-09)"
gate_args=()
for f in "$report_dir"/*.json "$report_dir"/*.xml; do
  [ -f "$f" ] && gate_args+=( --report "$f" )
done
python3 -I scripts/check_required_tests.py --required scripts/required-tests.txt "${gate_args[@]}" || {
  echo "Gate failed: a required test was skipped, missing or failed (PRC-E-09)." >&2
  exit 1
}

if [[ "${1:-}" == "--e2e" ]]; then
  step "E2E matrix"
  pwsh -NoProfile -File scripts/e2e-matrix.ps1
  # TODO: the tier + web live run (e2e-tiers.ps1) needed NodeBridge's fake hardware profiles and was removed
  # with it (ADR-031); a Go node-port version is a follow-up (docs/MASTER-TODO.md).
fi
echo "All component tests passed."