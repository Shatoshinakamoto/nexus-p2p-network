#!/usr/bin/env bash
# Web app checks after a lock file change, from the repository root: a clean install without install scripts, then
# lint, type check, unit tests and the production build. The three read-only checks run at the same time.
set -uo pipefail
cd P2P-AI-Web/TypeScript
npm ci --ignore-scripts --no-audit --no-fund 2>&1 | tail -2
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
npm run -s lint > "$out/lint" 2>&1 & l=$!
npm run -s typecheck > "$out/typecheck" 2>&1 & t=$!
npm test > "$out/test" 2>&1 & u=$!
rc=0
wait "$l" || rc=1; echo "### lint"; tail -4 "$out/lint"
wait "$t" || rc=1; echo "### typecheck"; tail -4 "$out/typecheck"; echo "(no output means no type error)"
wait "$u" || rc=1; echo "### unit tests"; tail -8 "$out/test"
echo "### production build"; NEXT_TELEMETRY_DISABLED=1 npm run -s build > "$out/build" 2>&1 || rc=1; tail -3 "$out/build"
echo "### installed versions"; npm ls vite rolldown cross-spawn 2>&1 | grep -E 'vite@|rolldown@|cross-spawn@' | sort -u
rm -f AGENTS.md; echo "exit $rc"; exit "$rc"
