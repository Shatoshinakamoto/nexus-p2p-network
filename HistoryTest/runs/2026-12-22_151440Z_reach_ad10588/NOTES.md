# Notes for 2026-12-22_151440Z_reach_ad10588

## 2026-12-22 15:36 UTC

Two steps failed. (1) TestRunScanWithHARAndApprovedWhatWeb in internal/lab: the replay had put the folder with gitleaks 8.30.1 on the PATH for the recorder, and the lab's test runs every tool it finds, so it ran a real gitleaks and reported a tool error. Without gitleaks on the PATH, as in the workflow's go job, the test passes (checked alone, with and without). The replay script now takes that folder off the PATH. (2) The SAST gate: two new gosec G115 findings (integer conversion) in internal/reach/tlshello.go. Fixed in the code: the group is read as a 16-bit number. Everything else in the run passed. The replay is run again in full.
