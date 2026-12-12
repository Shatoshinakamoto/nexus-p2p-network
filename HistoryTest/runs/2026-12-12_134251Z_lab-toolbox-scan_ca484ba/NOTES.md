# Notes for 2026-12-12_134251Z_lab-toolbox-scan_ca484ba

## 2026-12-12 13:48 UTC

Correction (2026-12-12): the 'Failures and analysis' text above was written before the scan finished and is wrong about Go. The log shows govulncheck found GO-2025-4020 in github.com/nwaples/rardecode/v2 v2.1.0 inside the gitleaks build (exit 3); gosec was clean. Fixed in commit 25eb6723 (rardecode v2.2.0, mholt/archives v0.1.5); the re-scan on that commit is a separate run.
