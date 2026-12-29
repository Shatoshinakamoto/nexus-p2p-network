# Own checks of the joined fleet rows (SHP-N6, N7, N11, N12, N14): one command at a time, and the new packages again.
cd "$R/P2P-AI-Nodes/Go"; go build -o "$T/p2pnode" ./cmd/p2pnode
for two in "--view-op layout-show --ci-op list" "--view-op layout-show --teleport-op status" "--ci-op list --teleport-op status"; do
  # shellcheck disable=SC2086 -- fixed words
  rc=0; msg="$("$T/p2pnode" $two 2>&1)" || rc=$?
  { [ "$rc" = 2 ] && [[ "$msg" == *"one at a time"* ]]; } && echo "refused: $two" || fail "two commands: $two ($rc: $msg)"
done
rc=0; "$T/p2pnode" --fleet-label x >/dev/null 2>&1 || rc=$?; [ "$rc" = 2 ] && echo "refused: --fleet-label alone" || fail "fleet flags alone"
go test -race -count=3 ./internal/fleetview ./internal/fleetci ./internal/teleport ./internal/fleet 2>&1 | grep -E '^(ok|FAIL|---|panic)' || fail "repeat"
cd "$R"; python3 -I scripts/setup_bundle.py check | tail -1 || fail "setup bundle"
