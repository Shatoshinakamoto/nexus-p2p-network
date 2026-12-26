#!/bin/bash
# The release workflow, checked outside GitHub: the shape of the workflow files, then the scripts of the two jobs that make and
# attach the program files, run as they stand in release.yml. Run from the repository root; needs Go 1.27.5 and PyYAML.
set -uo pipefail
bad=0
echo "== rules for release.yml and for the runs on main"
for t in test_release_workflow test_ci_concurrency; do python3 -I "scripts/$t.py" -v 2>&1 | grep -vE '^$|^-+$' || true; [ "${PIPESTATUS[0]}" -eq 0 ] || bad=1; done
echo "== the scripts of the jobs binaries-multi-os and binaries-upload"
w=$(mktemp -d); python3 "$(dirname "$0")/release_step_check.py" . "$w" || bad=1; rm -rf "$w"
echo "== $([ $bad -eq 0 ] && echo 'RESULT pass' || echo 'RESULT fail')"; exit $bad
