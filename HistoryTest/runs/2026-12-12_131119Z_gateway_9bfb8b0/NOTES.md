# Notes for 2026-12-12_131119Z_gateway_9bfb8b0

## 2026-12-12 13:15 UTC

Re-checks 2026-12-12_130429Z_gateway_032ccd4 (TestPlacementFiltersByTrust, 20/20 fail) after PR 723.

## 2026-12-12 13:20 UTC

TestPlacementFiltersByTrust passes (PR 723). One other test failed: TestWorkspaceToolsNodeAnswers, case 'never answers', got 409 copy_stale instead of 504 timeout. Intermittent: 20/20 pass alone (2026-12-12_131547Z_gateway_9bfb8b0) and a second full run is green (2026-12-12_131712Z_gateway_9bfb8b0). Likely cause: the call should end after 2.2 s (1 s call + 1 s heartbeat limit + 200 ms margin) but took 3.9 s, so the process had stalled and the fake node also passed its 1 s heartbeat limit; waitResultUntil then reported it offline. Tight test timing on a busy PC; no product fault shown.
