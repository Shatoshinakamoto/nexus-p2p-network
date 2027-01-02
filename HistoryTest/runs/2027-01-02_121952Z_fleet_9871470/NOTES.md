# Notes for 2027-01-02_121952Z_fleet_9871470

## 2027-01-02 12:26 UTC

Development runs before this one were not recorded: targeted go test of the new tests (all passed), and one run of BoxNative and SandboxNative that failed because the path of a p2p-nativebox named there did not exist (test setup; the helper was then built from this tree and both passed). The 7 skips need other helpers or a non-root user. gitleaks 8.30.1 on this folder and on the diff: no leaks found. history_test.py verify also reports problems in older runs that this change does not touch.
