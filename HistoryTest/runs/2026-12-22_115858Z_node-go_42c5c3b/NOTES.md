# Notes for 2026-12-22_115858Z_node-go_42c5c3b

## 2026-12-22 12:01 UTC

36 of 37 packages passed. The one failure, internal/lab TestRunScanWithHARAndApprovedWhatWeb, comes from this recording environment and not from the restored code: the recorder had the real gitleaks 8.30.1 on PATH for its own gate, the lab test then tries to drive that program and reports that it produced no readable output. The CI job has no gitleaks installed. The package passes when the program is not on PATH; see the next node-go run. The restore does not touch internal/lab.
