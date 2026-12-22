# Own checks of SHP-N7 (sourced by replay.sh): the row's tests repeated with the race detector, the way through a relay with
# the real programs, forty seconds of fuzzing for each reader of foreign data, the speed of the secret scan, and the real
# program with a word that belongs to no argument.
cd "$R/P2P-AI-Nodes/Go"
echo "git $(git --version | cut -d' ' -f3)"
{ go test -race -count=2 -timeout 30m ./internal/teleport | short; } || fail "row tests, teleport twice"
{ go test -race -count=3 -timeout 20m -v -run 'Teleport|Stray' ./cmd/p2pnode | { grep -E '^(ok|FAIL|--- |panic)' || true; } | sed -E 's/ \([0-9.]+s\)//' | sort | uniq -c | short; } || fail "row tests, the commands and the way through a relay, three times"
{ go test -race -count=5 -timeout 10m -run 'TestDevice' ./internal/reach | short; } || fail "row tests, the session between two devices"
{ go test -race -count=10 -timeout 20m -run 'TestReplay|TestRunsLeave|TestKilledRun|TestLogTwoProcesses|TestLogTurns|TestSettleAtOnce' ./internal/teleport | short; } || fail "programs side by side, ten times"
for g in ${OTHER_GITS:-}; do
  echo "== the row's tests with $("$g/git" --version)"
  { PATH="$g:$PATH" go test -count=1 -timeout 15m ./internal/teleport | short; } || fail "teleport with the git in $(basename "$(dirname "$g")")"
  { PATH="$g:$PATH" go test -count=1 -timeout 15m -run Teleport ./cmd/p2pnode | short; } || fail "commands with the git in $(basename "$(dirname "$g")")"
done
for f in FuzzReadHead FuzzBundleHeader FuzzReceiptAndMessage; do
  { go test -run '^$' -fuzz "^$f\$" -fuzztime 40s -fuzzminimizetime 10x -parallel 2 ./internal/teleport | tail -3 | sed "s/^/$f: /"; } || fail "fuzz $f"
done
echo "== speed of the secret scan"; { go test -run '^$' -bench Scan -benchtime 3x ./internal/teleport | grep -E '^(Benchmark|ok|FAIL)'; } || fail "benchmark"
echo "== a word that belongs to no argument (the real program, throw-away key)"
go build -o "$T/p2pnode" ./cmd/p2pnode
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$T/identity.key"; echo >> "$T/identity.key"; chmod 600 "$T/identity.key"
rc=0; "$T/p2pnode" --fleet-op genesis --fleet-key "$T/identity.key" --fleet-log "$T/fleet.json" --fleet-yes no > "$T/o.log" 2>&1 || rc=$?
short < "$T/o.log"; echo "exit $rc, fleet log written: $([ -e "$T/fleet.json" ] && echo yes || echo no)"
{ [ "$rc" = 2 ] && [ ! -e "$T/fleet.json" ]; } || fail "--fleet-yes no"
rc=0; "$T/p2pnode" --fleet-op genesis --fleet-key "$T/identity.key" --fleet-log "$T/fleet.json" --fleet-yes > "$T/o.log" 2>&1 || rc=$?
echo "the same line without the word: exit $rc, fleet log written: $([ -e "$T/fleet.json" ] && echo yes || echo no)"
{ [ "$rc" = 0 ] && [ -e "$T/fleet.json" ]; } || fail "--fleet-yes"
