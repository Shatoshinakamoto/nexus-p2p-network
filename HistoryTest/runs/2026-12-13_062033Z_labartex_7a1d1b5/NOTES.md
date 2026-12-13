# Notes for 2026-12-13_062033Z_labartex_7a1d1b5

## 2026-12-13 06:44 UTC

CORRECTION: read this run as FAIL. The script printed PASS and exit 0, but the lab status was failed after 3 seconds: ARTEX never started. Its temp folder is 0777 without the sticky bit, because Go's os.Chmod(dir, 0o1777) drops that bit (it needs os.ModeSticky), and ARTEX refuses such a folder. The report is the empty incomplete one written on that failure. What did work on the unmodified branch: runner start as remapped container root, node to runner, canaries, signed attestation, report download.
