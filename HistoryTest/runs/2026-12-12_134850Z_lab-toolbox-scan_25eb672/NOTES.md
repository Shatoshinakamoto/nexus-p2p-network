# Notes for 2026-12-12_134850Z_lab-toolbox-scan_25eb672

## 2026-12-12 13:49 UTC

Analysis (2026-12-12): exit code 1 comes only from pip-audit. govulncheck finds no vulnerabilities in gosec or gitleaks at this commit (GO-2025-4020 from the previous scan is fixed by rardecode/v2 v2.2.0). pip-audit's 6 advisories are mcp 1.29.0 (5, fixed in 1.30.0) and wcmatch 8.5.2 (1, fixed in 11.2); semgrep 1.189.0 pins mcp==1.29.0 and needs wcmatch~=8.3, so both stay as accepted risk in docs/SECURITY-LOG.md (2026-12-12). Read this run as partial: Go side clean, Python side has known accepted advisories.
