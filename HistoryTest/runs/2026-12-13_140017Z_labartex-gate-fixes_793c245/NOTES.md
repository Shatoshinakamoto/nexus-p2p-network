# Notes for 2026-12-13_140017Z_labartex-gate-fixes_793c245

## 2026-12-13 14:30 UTC

Branch unchanged, hints stripped. All 3 planted faults reported by 14:02:49, about 2.5 minutes in, with no false positives. The script fails the run because the outcome is partial: ARTEX refused three times to close its goal, the last time because the finding has no bound traffic_ref, and the planner made no model call after 14:08:45. Exit -1: the driver exited cleanly but never stops Postgres, which keeps the job's output open.
