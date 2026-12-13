# Notes for 2026-12-13_081412Z_labartex_f2b96ed

## 2026-12-13 08:39 UTC

Decisive run, branch unchanged, 1142 s. No finding, no worker started, and the target file app.py was never read: its last-read time on tmpfs stayed at creation (logs of the overall run; readtime-check.txt shows that a read does change it). files_scanned is not evidence: the ARTEX driver never sets it, so it is always 0.
