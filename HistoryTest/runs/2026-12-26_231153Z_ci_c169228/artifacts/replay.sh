#!/usr/bin/env bash
# Replay of the parts of .github/workflows/ci-cd.yml that the change touches: the go job (gofmt, vet, test -race,
# build) for its three modules, the python job for both projects, the steps of the scripts job that need no Docker
# daemon and no PowerShell, govulncheck v1.9.0, DCO, gitleaks over the new commits, and the sast job with its gate.
# Then the row's own checks (block "own", chosen by OWN). The C++, Rust, TypeScript, web and image jobs are not
# replayed: the change touches Go (SHP-N3: and one Python file) and docs.
#
# Inputs: the repository folder as the working directory. Tools installed before, versions as in the workflow:
#   SAST_VENV (bandit 1.9.4, semgrep 1.184.0), gosec v2.31.0 (GOSEC), CI_PY (a Python 3.12 environment with
#   requirements.txt), GITLEAKS (8.30.1, installed with scripts/ci-install-scanners.sh).
# Security: read-only checks; nothing is installed. Go tools look modules and advisories up themselves, semgrep fetches
# its rules. Temporary files go to a private folder that is removed at the end (CWE-377). Long hex and base64 values are
# cut before they are printed, so no key id reaches the archived log (CWE-532).
set -euo pipefail
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2
: "${SAST_VENV:?}" "${CI_PY:?}" "${GITLEAKS:?}" "${GOSEC:?}"
# GO_MODULES and PY_PROJECTS choose a part, for a second run after a rebase that changed only that part.
GO_MODULES="${GO_MODULES-P2P-AI-Nodes/Go P2P-AI-Gateways/Go P2P-AI-Clients/Go}"; PY_PROJECTS="${PY_PROJECTS-P2P-AI-Nodes/Python P2P-AI-Clients/Python}"
# The recorder needs gitleaks on the PATH; the workflow's go job has none there, and the lab's tests run every tool they
# find. So the scanners' folder is taken off the PATH and gitleaks is called by its full path.
PATH="$(printf '%s' "$PATH" | tr ':' '\n' | grep -vxF "$(dirname "$GITLEAKS")" | paste -sd: -)"; export PATH
GOFMT="$(go env GOROOT)/bin/gofmt"
R="$PWD"; bad=0
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail() { bad=1; echo "STEP-FAILED: $*"; }
short() { sed -E 's/([0-9a-fA-F]{8})[0-9a-fA-F]{24,}/\1.../g; s#[A-Za-z0-9+/]{43}=#<key>#g'; }
echo "commit $(git rev-parse --short=12 HEAD), base $(git rev-parse --short=12 origin/main), $(go version)"
git status --porcelain | grep -v '^??' && fail "uncommitted changes" || true

for m in $GO_MODULES; do
  cd "$R/$m"; echo "== go job: $m: gofmt, vet"
  out="$("$GOFMT" -l .)"; [ -z "$out" ] || { echo "$out"; fail "gofmt $m"; }
  go vet ./... || fail "vet $m"
  echo "== go job: $m: go test -race"; rc=0; go test -race -count=1 ./... > "$T/t.log" 2>&1 || rc=$?
  { grep -E "^(ok|FAIL|---|panic|\?)" "$T/t.log" || true; } | short
  [ "$rc" = 0 ] || { fail "tests $m"; tail -80 "$T/t.log" | short; }
  echo "== go job: $m: build"; go build ./... || fail "build $m"
  echo "== $m: govulncheck v1.9.0"; { go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./... | tail -4; } || fail "govulncheck $m"
done
cd "$R/P2P-AI-Nodes/Go"
echo "== node module also builds and vets for Windows and macOS (cross-compiled, nothing is run there)"
for os in windows darwin; do GOOS=$os GOARCH=amd64 go build ./... && GOOS=$os GOARCH=amd64 go vet ./... && echo "$os ok" || fail "$os"; done

for m in $PY_PROJECTS; do
  cd "$R/$m"; echo "== python job: $m with $("$CI_PY/bin/python" --version)"
  PYTHONDONTWRITEBYTECODE=1 "$CI_PY/bin/python" -c 'import ast,pathlib,sys; [ast.parse(p.read_text(encoding="utf-8"), str(p)) for p in pathlib.Path(".").rglob("*.py")]' || fail "syntax $m"
  rc=0; PYTHONDONTWRITEBYTECODE=1 "$CI_PY/bin/python" -m pytest -q -p no:cacheprovider > "$T/p.log" 2>&1 || rc=$?
  tail -3 "$T/p.log" | short; [ "$rc" = 0 ] || { fail "pytest $m"; tail -60 "$T/p.log" | short; }
done

cd "$R"; echo "== scripts job (steps without Docker and PowerShell)"
bash -n scripts/*.sh || fail "bash syntax"
for t in test_ci_concurrency test_check_api_docs check_api_docs test_build_docs_bundle test_licence_mirror_sync_check \
         licence_mirror_sync_check test_p2p_network_check test_p2p_runner test_mock_ollama test_volunteer_ollama_pick \
         test_volunteer_roles test_volunteer_hardware test_volunteer_options; do
  rc=0; "$CI_PY/bin/python" -I "scripts/$t.py" > "$T/s.log" 2>&1 || rc=$?
  echo "$t: $(tail -1 "$T/s.log")"; [ "$rc" = 0 ] || { fail "$t"; tail -30 "$T/s.log"; }
done
"$CI_PY/bin/python" -I -m unittest discover -s scripts -p test_nexus_profile_contract.py 2>&1 | tail -1 || fail "profile contract test"
"$CI_PY/bin/python" -I scripts/nexus_profile_contract.py check | tail -1 || fail "profile contract"
"$CI_PY/bin/python" -I scripts/volunteer_options.py check || fail "volunteer options"
"$CI_PY/bin/python" -I scripts/volunteer_options.py render --check || fail "volunteer options render"
"$CI_PY/bin/python" -I -c "import ast, sys; [ast.parse(open(f, encoding='utf-8').read(), f) for f in sys.argv[1:]]" scripts/*.py && echo "script syntax ok" || fail "script syntax"

echo "== dco"; python3 scripts/check_dco.py --range origin/main..HEAD || fail "dco"
echo "== secret scan of the new commits: gitleaks $("$GITLEAKS" version)"
"$GITLEAKS" git --config .gitleaks.toml --redact --no-banner --exit-code 1 --log-opts "origin/main..HEAD" . 2>&1 | tail -2 || fail "gitleaks"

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

if [ -n "${OWN:-}" ]; then
  echo "== own checks of the row: $(basename "$OWN")"
  # shellcheck source=/dev/null
  . "$OWN"
fi

cd "$R"
[ "$bad" = 0 ] && echo ALL-OK || { echo "NOT OK: see the STEP-FAILED lines"; exit 1; }
