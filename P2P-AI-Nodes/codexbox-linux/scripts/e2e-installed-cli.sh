#!/bin/bash
# End-to-end test of p2p-codexbox-linux --codex-cli (ADR-039 O10 B) as a non-root user.
# Args: $1 = helper binary, $2 = installed codex binary (vendor/.../bin/codex).
set -euo pipefail
HELPER_SRC="$1"; CLI_SRC="$2"
R=/opt/cbxcli-e2e; rm -rf "$R"; mkdir -p "$R/bin" "$R/cli/bin" "$R/cli-bundled/bin" "$R/cli-bundled/codex-resources" "$R/cli-new/bin"
install -m 0755 "$HELPER_SRC" "$R/bin/p2p-codexbox-linux"
install -m 0755 "$CLI_SRC" "$R/cli/bin/codex"
install -m 0755 "$CLI_SRC" "$R/cli-bundled/bin/codex"
printf '#!/bin/sh\necho fake > "$0.bwrap"\n' > "$R/cli-bundled/codex-resources/bwrap"; chmod 0755 "$R/cli-bundled/codex-resources/bwrap"
printf '#!/bin/sh\necho "codex-cli 0.178.0"\n' > "$R/cli-new/bin/codex"; chmod 0755 "$R/cli-new/bin/codex"
W=/tmp/cbxwork-e2e; rm -rf "$W"; mkdir -p "$W/ws"; chown -R nbtest "$W"
H="$R/bin/p2p-codexbox-linux"; pass=0; fail=0
check() { if [ "$2" = "ok" ]; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
asuser() { su nbtest -s /bin/bash -c "$1"; }
echo "codex: $("$R/cli/bin/codex" --version)"
# 1. probe with the installed CLI accepted: all checks must pass through the installed stage.
out=$(asuser "$H probe --accept-unfixed-bwrap --codex-cli $R/cli/bin/codex --work $W" || true); echo "$out"
echo "$out" | python3 -c 'import json,sys;r=json.load(sys.stdin);s=r["confinement"]["stage"];sys.exit(0 if r["ok"] and s["source"]=="installed" and len(r["checks"])==9 else 1)' && check probe_installed_ok ok || check probe_installed_ok no
# 2. exec through the installed stage: workspace write works, outside write and network blocked.
out=$(asuser "cd $W/ws && $H exec --accept-unfixed-bwrap --codex-cli $R/cli/bin/codex --workspace $W/ws -- /bin/sh sh -c 'echo hi > $W/ws/o.txt && cat $W/ws/o.txt; echo x > /home/nbtest/esc.txt 2>/dev/null && echo ESCAPED || echo blocked-write; (exec 3<>/dev/tcp/1.1.1.1/80) 2>/dev/null && echo NET || echo blocked-net'" 2>/dev/null || true); echo "$out"
[ "$(echo "$out" | tr '\n' ' ')" = "hi blocked-write blocked-net " ] && [ ! -e /home/nbtest/esc.txt ] && check exec_installed_confined ok || check exec_installed_confined no
# 3. a bundled bwrap beside the CLI: refused, helper stage used, still confined.
out=$(asuser "$H probe --accept-unfixed-bwrap --codex-cli $R/cli-bundled/bin/codex --work $W" || true)
echo "$out" | python3 -c 'import json,sys;r=json.load(sys.stdin);s=r["confinement"]["stage"];print(s);sys.exit(0 if r["ok"] and s["source"]=="helper" and "bundled" in s["installed_cli_refused"] else 1)' && check bundled_bwrap_falls_back ok || check bundled_bwrap_falls_back no
[ ! -e "$R/cli-bundled/codex-resources/bwrap.bwrap" ] && check bundled_bwrap_never_ran ok || check bundled_bwrap_never_ran no
# 4. an untested version: refused, helper stage used.
out=$(asuser "$H probe --accept-unfixed-bwrap --codex-cli $R/cli-new/bin/codex --work $W" || true)
echo "$out" | python3 -c 'import json,sys;r=json.load(sys.stdin);s=r["confinement"]["stage"];print(s);sys.exit(0 if r["ok"] and s["source"]=="helper" and "tested range" in s["installed_cli_refused"] else 1)' && check untested_version_falls_back ok || check untested_version_falls_back no
# 5. group-writable CLI: refused.
chmod 0775 "$R/cli/bin/codex"
out=$(asuser "$H probe --accept-unfixed-bwrap --codex-cli $R/cli/bin/codex --work $W" || true); chmod 0755 "$R/cli/bin/codex"
echo "$out" | python3 -c 'import json,sys;r=json.load(sys.stdin);s=r["confinement"]["stage"];print(s);sys.exit(0 if s["source"]=="helper" and "writable" in s["installed_cli_refused"] else 1)' && check group_writable_refused ok || check group_writable_refused no
# 6. the option after the job part is not an owner option.
out=$(asuser "cd $W/ws && $H exec --accept-unfixed-bwrap --workspace $W/ws --codex-cli $R/cli/bin/codex -- /bin/true true" 2>&1; echo "rc=$?")
echo "$out" | grep -q "rc=2" && check late_option_refused ok || check late_option_refused no
echo "passed=$pass failed=$fail"; [ "$fail" = 0 ]
