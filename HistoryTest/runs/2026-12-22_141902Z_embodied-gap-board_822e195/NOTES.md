# Notes for 2026-12-22_141902Z_embodied-gap-board_822e195

## 2026-12-22 14:31 UTC

The recorded command kept only the last 40 lines of the gateway output, so this run does not show which test failed, and the later parts of the command did not run. A static scan and a Windows vet were using the CPU at the same time. The same commit was then run again as three parts of the same test binary side by side: all 1,715 gateway tests passed. With four busy loops beside it two older tests failed, neither about the commons: TestInjectRelayRestartNeedsOwnerOptIn (it waits 3 s for a node that waits 3 s) and TestRelayTraceJoin (it flushed the spans once, before the other gateway had ended them). Both are fixed after this run. It is not proven that one of them was the failure here.
