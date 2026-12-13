# Notes for 2026-12-13_063501Z_labartex_7a1d1b5

## 2026-12-13 06:44 UTC

CORRECTION: read this run as PARTIAL, and not as a result for the unmodified branch (see logs/local-fixes.patch). The path worked end to end: ARTEX ran for 540 s, canaries passed before and after, the gateway accepted the signature, and an incomplete report with 0 findings came back. But the target was not reviewed. ARTEX's agents run as uid 10001 and cannot list the job folder (0711) or read the target file (0600), as a separate probe shows; the planner also hit the broker's rate limit and its 64-message limit.
