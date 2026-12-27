#!/usr/bin/env bash
# quick.sh -- the parts that this change touches: three Go packages with -race, vet for three systems, bundle, DCO, secrets, SAST gate.
# Security: read-only checks; temporary files go to a mktemp folder.
set -uo pipefail; cd "$(git rev-parse --show-toplevel)"; bad=0; fail() { echo "STEP-FAILED: $1"; bad=1; }; export GOTOOLCHAIN=go1.27.5; T="$(mktemp -d)"
(cd P2P-AI-Nodes/Go && for o in linux windows darwin; do GOOS=$o go vet ./cmd/p2pnode ./internal/... || exit 1; done; go test -race -count=1 ./cmd/p2pnode ./internal/hostapi ./internal/fleetci ./internal/fleet) || fail "go packages"; python3 scripts/check_dco.py --range origin/main..HEAD || fail dco; "$GITLEAKS" git --config .gitleaks.toml --redact --no-banner --exit-code 1 --log-opts origin/main..HEAD . || fail gitleaks
python3 -I scripts/setup_bundle.py check || fail bundle
echo "== sast job: bandit 1.9.4, gosec $(go version -m "$GOSEC" | awk '$1=="mod"{print $3}'), semgrep 1.184.0, then the gate (gosec for Linux, Windows and macOS)"
export PATH="$SAST_VENV/bin:$PATH"; S="$T/sast"; mkdir -p "$S"
python3 -I scripts/test_sast_gate.py 2>&1 | tail -1
bandit -r P2P-AI-Nodes/Python P2P-AI-Clients/Python P2P-AI-Gateways/conformance scripts deploy -x '*/tests/*,*/test_*.py,*/node_modules/*' -f json -o "$S/bandit.json" -q 2>/dev/null || true
reports=()
for m in P2P-AI-Gateways P2P-AI-Nodes P2P-AI-Clients; do for system in linux windows darwin; do
  (cd "$m/Go" && GOOS="$system" "$GOSEC" -fmt json -out "$S/gosec-$m-$system.json" -exclude-generated ./... >/dev/null 2>&1) || true
  reports+=(--gosec "$S/gosec-$m-$system.json")
done; done
semgrep scan --config p/default --metrics off --json -o "$S/semgrep.json" --exclude HistoryTest --exclude node_modules --exclude '*_test.go' --exclude 'test_*.py' --exclude tests --timeout 30 --quiet >/dev/null 2>&1 || true
python3 -I scripts/sast_gate.py check --bandit "$S/bandit.json" "${reports[@]}" --semgrep "$S/semgrep.json" --out "$S/gate.json" | tail -6 || fail "sast gate"
rm -rf "$T"; [ "$bad" = 0 ] && echo ALL-OK; exit "$bad"
