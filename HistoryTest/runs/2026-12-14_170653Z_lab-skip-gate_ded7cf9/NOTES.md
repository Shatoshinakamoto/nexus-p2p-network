# Notes for 2026-12-14_170653Z_lab-skip-gate_ded7cf9

## 2026-12-14 17:06 UTC

Negative controls were built by editing copies of the real reports (a forced <skipped> on one required Python testcase, a renamed TestScratchDirOutsideTarget, a removed one). The gate failed on each as intended, which proves it is not vacuously passing. Full test-all.ps1 end-to-end evidence is a separate run. See docs/CHANGELOG.md and docs/SECURITY-LOG.md.
