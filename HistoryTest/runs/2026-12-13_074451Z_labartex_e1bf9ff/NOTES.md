# Notes for 2026-12-13_074451Z_labartex_e1bf9ff

## 2026-12-13 08:04 UTC

Not the unmodified branch: the lab image has bridge-trim.patch (in logs/). The message limit no longer blocks, but the planner looped: 274 of 311 calls had 64 messages and no work was handed out. capMessages keeps the bridge's instruction and the newest messages, so ARTEX's system prompt and the task text are dropped; that is the likely cause, not tested.
