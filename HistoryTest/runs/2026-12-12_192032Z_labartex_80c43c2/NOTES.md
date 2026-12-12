# Notes for 2026-12-12_192032Z_labartex_80c43c2

## 2026-12-12 19:20 UTC

The harness sets /work/artex-pg to 0700 before p2plab. The unchanged image fails the self-test: see 2026-12-12_192009Z_labartex_80c43c2.

## 2026-12-12 19:21 UTC

CORRECTION: read this run as PARTIAL, not pass. The recorded verdict only follows p2plab's exit code 0. With the socket folder tightened the self-test passed, ARTEX listened, login, task and scope worked, but the ARTEX task FAILED (goal decomposition) and p2plab still exited 0 with an empty report. A diagnostic harness change was in effect, so this is not evidence that the unchanged image passes.

## 2026-12-12 19:24 UTC

Other faults seen: (1) initdb uses SQL_ASCII, so ARTEX could not seed its record_fact tool; UTF-8 fixes it (2026-12-12_192120Z_labartex_80c43c2). (2) A failed ARTEX task ends with exit 0 and a report that says 0 findings, which can be read as clean. (3) The model's first set_goals call reached ARTEX but was refused for task_id null; it then copied the bridge's history text '[called tool ...]', which the bridge does not parse as a call.
