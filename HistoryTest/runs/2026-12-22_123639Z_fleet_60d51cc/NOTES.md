# Notes for 2026-12-22_123639Z_fleet_60d51cc

## 2026-12-22 12:50 UTC

Analysis (2026-12-22): the one failure is internal/lab TestRunScanWithHARAndApprovedWhatWeb, 'gitleaks: produced no readable output (exit status 1)'. For this run the recorder was started with the pinned gitleaks 8.x binary on PATH (so that the recorder's own secret scan would run); the lab test picks up a gitleaks it finds on PATH. In the two earlier runs, without gitleaks on PATH, internal/lab passed. The SHP-N1 keeper change does not touch internal/lab. Everything else passed: node module 36 packages ok and 1 failed, gateway module all ok, govulncheck no vulnerabilities in both modules, API docs 548 routes 0 missing, DCO 2 commits 0 unsigned, SAST gate 0 new findings, Windows cross-build and vet, real-binary check E2E-OK. The next run repeats the node module without gitleaks on PATH. Whether internal/lab fails wherever a real gitleaks is installed was not looked into here.
