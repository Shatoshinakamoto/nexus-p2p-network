# Notes for 2026-12-22_133119Z_bench_db2b6cc

## 2026-12-22 13:32 UTC

The process lists in the log show two ids before and after. The first is this thread's own model server (not started by the check). The second is the test recorder itself: its command line holds the words 'nexus-runtime serve' inside the description text, so the process search matched it. It is the same id before and after and is not a runtime. A runtime left behind by the check would have appeared as an extra id after the run and failed the wrapper. After the run, a fresh search shows only the model server.
