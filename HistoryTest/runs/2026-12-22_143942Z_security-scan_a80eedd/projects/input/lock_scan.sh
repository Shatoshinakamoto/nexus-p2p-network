#!/usr/bin/env bash
# Scan every dependency lock file of this repository (HistoryTest left out) at the checked-out commit.
# 1. the text of the CI step "npm audit (every lock file, development tools included, critical)", taken from ci-cd.yml;
# 2. osv-scanner 2.8.1 against a downloaded copy of the OSV database (matching happens here, no package list is sent);
# 3. every CVE found is compared with the CISA catalog of known exploited vulnerabilities (file $2).
# Usage: lock_scan.sh <folder for the OSV database> <catalog json>, from the repository root. Exit 1 when step 1 fails
# or a catalog match is found.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); db=$1; kev=$2
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
python3 -I "$here/ci_step.py" .github/workflows/ci-cd.yml > "$work/step.sh"
echo "### 1. npm audit, the text of the CI step"
rc=0; bash --noprofile --norc -eo pipefail "$work/step.sh" > "$work/step.log" 2>&1 || rc=$?
grep -E '^==|vulnerabilit|lock files checked' "$work/step.log"; echo "step exit $rc"
echo "### 2. osv-scanner"
mkdir "$work/tree"
git ls-files -z -- ':(glob)**/package-lock.json' ':(glob)**/Cargo.lock' ':(glob)**/go.mod' ':(glob)**/go.sum' ':(glob)**/requirements*.txt' ':!HistoryTest' |
  while IFS= read -r -d '' f; do mkdir -p "$work/tree/$(dirname "$f")"; cp "$f" "$work/tree/$f"; done
# osv-scanner knows Python locks by the name requirements.txt, so the image locks get a folder each.
for f in deploy/requirements/*.txt; do mkdir -p "$work/tree/${f%.txt}"; cp "$f" "$work/tree/${f%.txt}/requirements.txt"; done
(cd "$work" && OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$db" osv-scanner scan source -r --no-ignore --all-vulns --all-packages \
  --offline-vulnerabilities --download-offline-databases --no-resolve --no-call-analysis=all --format json --output-file osv.json tree > osv.log 2>&1) || true
echo "### 3. findings and the CISA catalog"
python3 -I "$here/findings.py" "$work/osv.json" "$kev" || rc=1
exit "$rc"
