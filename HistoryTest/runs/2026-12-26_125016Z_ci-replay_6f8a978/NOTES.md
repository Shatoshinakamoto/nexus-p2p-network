# Notes for 2026-12-26_125016Z_ci-replay_6f8a978

## 2026-12-26 13:06 UTC

The number 'passed 12' above counts only the last group, the tests with a real Redis server. All groups together: 33 workflow steps passed, 0 failed, 2 not run (PowerShell is not installed here; the scanners were already installed in the workflow's versions). Go tests with the race detector: 67 packages ok (gateway 25, nodes 40, clients 2), 0 failed. Python tests of the jobs scripts and sast: 266 passed. Code scan gate: 221 known high-severity findings, all in the baseline, 0 new. Dockerfile rules: 45 files, 0 violations. Known vulnerabilities in the two Go tools of the lab image (govulncheck): none. Lab: 38 tests passed with 6 real tools, 14 findings in the end-to-end script, 0 tool errors. go1.24.7 in the first line is the system's Go, printed before the PATH was set; every step used Go 1.27.5. The token count limits that were added to the branch later (node_counts.go) are not in this commit; their own run follows.

## 2026-12-26 13:22 UTC

Correction (2026-12-26): the note above says 33 workflow steps passed. The log's four sums give 4 (gateway) + 20 (scripts) + 8 (nodes, clients) + 3 (code scan) = 35 passed, 0 failed, 2 not run. Nothing else in the note changes.
