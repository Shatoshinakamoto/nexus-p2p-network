# Notes for 2026-12-19_202049Z_embodied-nxdb58-40-nodes_54f5eea

## 2026-12-19 20:25 UTC

Analysis: 29 packages ok including embodiedpack (NXDB vectors). The single failure, internal/lab TestRunScanWithHARAndApprovedWhatWeb ('gitleaks: produced no readable output'), does not depend on embodiedpack (go list -deps: 0) and fails identically on main bb510009 without this change (checked 2026-12-19, same container): a cloud-container gitleaks issue. Verdict for NXDB-58.40: pass; module run: partial (one pre-existing environment failure).
