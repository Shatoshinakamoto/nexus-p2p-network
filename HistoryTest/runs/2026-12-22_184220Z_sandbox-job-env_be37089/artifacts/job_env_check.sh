#!/usr/bin/env bash
# Checks the separation of a job's variables from the settings of the programs that start its command
# (P2P-AI-Nodes/Go/internal/sandbox/jobenv.go, P2P-AI-Nodes/winbox-codex). Everything here runs on Linux. The Windows
# programs are built with mingw-w64 and run under Wine 9.0, which is NOT Windows: Wine cannot give a folder the low
# integrity label and treats junctions differently, so the nine tests named in WINE_SKIP are left for a Windows computer.
# Usage: job_env_check.sh <P2P-AI checkout> <folder with this script's helpers> . Exit 1 when any part fails.
set -uo pipefail
ROOT="$1"; HERE="$2"
W="$(mktemp -d /tmp/jobenv.XXXXXX)"; trap 'rm -rf "$W"' EXIT
export GOTOOLCHAIN=go1.27.5 CARGO_NET_GIT_FETCH_WITH_CLI=true CARGO_TERM_COLOR=never
WINE_SKIP='TestConfineCheckPasses|TestConfinedStepRunsAtLowIntegrityAndWritesOnlyItsWorkspace|TestConfinedStepCannotOpenTheRunnerOrTheHelper|TestHelperEndsWhatTheStepLeftBehind|TestJobLimitsHold|TestJunctionsAreNeverFollowed|TestGatewayProbeOSCommand|TestGatewayOSToolScripts|TestJobEnvironmentIsTheRunners'
cat > "$W/wine.sh" <<'EOS'
#!/usr/bin/env bash
# a Windows program under Wine with an empty environment
exec env -i HOME=/tmp/whome PATH=/usr/bin:/bin WINEPREFIX=/tmp/wineprefix WINEDEBUG=-all timeout "${T:-100}" /usr/lib/wine/wine64 "$@"
EOS
chmod +x "$W/wine.sh"
wincargo() { # cargo for the Windows target, built with mingw-w64
  CARGO_TARGET_DIR=/tmp/winchk/target CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
  CXX_x86_64_pc_windows_gnu=x86_64-w64-mingw32-g++ AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
  CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc cargo "$@" --locked --target x86_64-pc-windows-gnu --bin p2p-winbox-codex
}
part_go_linux() { cd "$ROOT/P2P-AI-Nodes/Go" && test -z "$("$(go env GOROOT)/bin/gofmt" -l internal/sandbox cmd/p2psandbox)" && echo "gofmt ok" \
  && go vet ./internal/sandbox ./cmd/p2psandbox && GOOS=windows go vet ./internal/sandbox ./cmd/p2psandbox && echo "vet linux, windows ok" \
  && go test -race -count=1 -v ./internal/sandbox ./cmd/p2psandbox; }
part_go_windows() { cd "$ROOT/P2P-AI-Nodes/Go/internal/sandbox" && GOOS=windows CGO_ENABLED=0 go test -c -o "$W/sandbox.exe" . && echo "left out under Wine: $WINE_SKIP" \
  && "$W/wine.sh" "$W/sandbox.exe" -test.v -test.timeout 90s -test.skip "$WINE_SKIP"; }
part_rust_linux() { cd "$ROOT/P2P-AI-Nodes/winbox-codex" && cargo fmt --check && echo "rustfmt ok" && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked; }
part_rust_windows() { cd "$ROOT/P2P-AI-Nodes/winbox-codex" && wincargo test --no-run 2>"$W/rb.log"; tail -2 "$W/rb.log"
  local exe; exe="$(sed -n 's/.*(\(.*\.exe\)).*/\1/p' "$W/rb.log" | tail -1)"; test -n "$exe" && "$W/wine.sh" "$exe"; }
part_both_programs() { # both real Windows programs, built from this checkout, with names a job must not be able to use
  cd "$ROOT/P2P-AI-Nodes/winbox-codex" && wincargo build 2>&1 | tail -1 && cp /tmp/winchk/target/x86_64-pc-windows-gnu/debug/p2p-winbox-codex.exe "$W/" || return 1
  (cd "$ROOT/P2P-AI-Nodes/Go" && GOOS=windows CGO_ENABLED=0 go build -o "$W/p2psandbox.exe" ./cmd/p2psandbox) || return 1
  (cd "$HERE/launch" && GOOS=windows CGO_ENABLED=0 go build -o "$W/launch.exe" main.go) || return 1
  mkdir -p "$W/local" "$W/profile" "$W/ws"; : > "$W/runner.log"
  z() { printf 'Z:%s' "${1//\//\\}"; }
  wine() { env -i HOME=/tmp/whome PATH=/usr/bin:/bin WINEPREFIX=/tmp/wineprefix WINEDEBUG=-all LOCALAPPDATA="$(z "$W/local")" "$@"; }
  local bad=0 out rc
  out="$(wine CODEX_ANYTHING=1 HTTP_PROXY=http://127.0.0.1:9 timeout 60 /usr/lib/wine/wine64 "$W/p2p-winbox-codex.exe" --check 2>&1)"; rc=$?
  echo "--check: exit $rc: $out"; [[ $rc == 0 && "$out" == *'"setup_complete":false'* ]] || bad=1
  out="$(cd "$W/ws" && wine P2PJOB_HTTP_PROXY=http://127.0.0.1:9 P2PJOB_CODEX_ANYTHING=1 P2PJOB_MY_SETTING=x timeout 60 /usr/lib/wine/wine64 "$W/launch.exe" \
    "$(z "$W/p2psandbox.exe")" p2psandbox-codex "$(z "$W/p2p-winbox-codex.exe")" 65536 30 "$(z "$W/local")" "$(z "$W/profile")" "$(z "$W/runner.log")" "$(z "$W/ws")" 'C:\windows\system32\whoami.exe' whoami 2>&1)"; rc=$?
  echo "a step through the runner: exit $rc: $out"; [[ $rc == 126 && "$out" == *setup_required* && "$out" != *left\ out* ]] || bad=1
  echo "runner's own log: $(cat "$W/runner.log")"; [[ "$(cat "$W/runner.log")" != *whoami* ]] || bad=1
  out="$(printf '%s' '{"version":1,"backend":"codex-elevated","origin":"model","program":"C:\\windows\\system32\\whoami.exe","cwd":"C:\\p2p\\work","writable_roots":["C:\\p2p\\work"],"wall_s":5,"env":{"HTTP_PROXY":"http://127.0.0.1:9","codex_anything":"1","MY_SETTING":"x"}}' |
    wine timeout 60 /usr/lib/wine/wine64 "$W/p2p-winbox-codex.exe" 2>&1)"; rc=$?
  echo "a request straight to the helper: exit $rc: $out"; [[ $rc == 2 && "$out" == *setup_required* && "$out" == *"2 variables of the request"* && "$out" != *anything* ]] || bad=1
  return $bad
}
part_node_module() { cd "$ROOT/P2P-AI-Nodes/Go" && go vet ./... && go test -race ./...; }  # what CI runs for this module
part_faults_go() { python3 -I "$HERE/job_env_faults_go.py" "$ROOT/P2P-AI-Nodes" "$W/wine.sh"; }
part_faults_rust() { python3 -I "$HERE/job_env_faults_rust.py" "$ROOT/P2P-AI-Nodes/winbox-codex" "$1" "$W"; }
bad=0
run() { # run <name> <function> [args]: in the background, output kept apart
  local n="$1"; shift; ( ( "$@" ) > "$W/$n.log" 2>&1; echo $? > "$W/$n.rc" ) & }
show() { local rc; rc="$(cat "$W/$1.rc")"; echo "===== $1 (exit $rc)"; cat "$W/$1.log"; [[ "$rc" == 0 ]] || bad=1; }
run go_linux part_go_linux; run go_windows part_go_windows; run rust_linux part_rust_linux; wait
run rust_windows part_rust_windows; wait; run both_programs part_both_programs; run faults_go part_faults_go; run faults_rust_linux part_faults_rust linux; wait
run faults_rust_windows part_faults_rust windows; wait
run node_module part_node_module; wait
for n in go_linux go_windows rust_linux rust_windows both_programs faults_go faults_rust_linux faults_rust_windows node_module; do show "$n"; done
echo "===== summary"
for n in go_linux go_windows rust_linux rust_windows; do echo "$n: passed $(grep -cE '^ *--- PASS|^test .* \.\.\. ok$' "$W/$n.log"), failed $(grep -cE '^ *--- FAIL|^test .* \.\.\. FAILED$' "$W/$n.log"), skipped $(grep -cE '^ *--- SKIP' "$W/$n.log")"; done
grep -h "deliberate changes" "$W"/faults_*.log
echo "node module: $(grep -c "^ok" "$W/node_module.log") packages ok, $(grep -c "^FAIL" "$W/node_module.log") failed"
[[ $bad == 0 ]] && echo "RESULT: pass" || echo "RESULT: fail"; exit $bad
