# Notes for 2026-12-13_151330Z_labartex-idle-activity_11d1717

## 2026-12-13 15:43 UTC

All 3 planted faults are in report.md and the SARIF file, with exit 0. The script fails the run because it reached the time budget: the last model call ended at 15:38:21, so the 300 s idle grace would have ended at about 15:43:21, and the driver's budget ended the run at 15:42:35, about 46 seconds earlier. The longest quiet gap between model calls while ARTEX was working was 31 s.
