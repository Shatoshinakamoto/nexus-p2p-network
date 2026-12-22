# Notes for 2026-12-22_113747Z_security-scan_3efa68c

## 2026-12-22 11:39 UTC

The 2 findings are lines 93 and 94 of scripts/test_history_test.py in commit a37cd7023e, the first push of this change on a branch that is not merged: made-up hex sample values in the recorder's test. The scan reads every branch. Two exact fingerprints were added afterwards; see the next security-scan run.
