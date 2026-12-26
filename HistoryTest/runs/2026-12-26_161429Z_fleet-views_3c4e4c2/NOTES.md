# Notes for 2026-12-26_161429Z_fleet-views_3c4e4c2

## 2026-12-26 16:19 UTC

Not the full CI replay: that runs once for the joined branch. An earlier try of this script the same day, not archived, stopped at the gate only: gosec v2.30.0 reports two older lines of internal/node/crypto.go (also on the base commit 26505c91e), CI's version v2.31.0 does not. Windows: go vet only, nothing ran there.

## 2026-12-26 16:20 UTC

The count in RUN.md is wrong: the recorder did not read the summary line of the script. From logs/output.log: 553 top-level tests passed, 0 failed, 4 skipped (one is the helper process of the two-process test, three need a live model server).
