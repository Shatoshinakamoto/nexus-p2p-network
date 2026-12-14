# Gateway settings: running-job failover

Environment variables read at start (`config.go`, `ConfigFromEnv`); change them and restart the gateway. Feature page: [features/job-failover.md](../features/job-failover.md).

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `GATEWAY_JOB_FAILOVER` | string | `off` | `on`/`true`/`yes`/`1`, `off`/`false`/`no`/`0` | no | Move a job whose node was lost while it ran to another eligible node; end a stream that already sent text with `job_moved_restart_required`. Any other value fails the start. |
| `GATEWAY_JOB_FAILOVER_MAX_MOVES` | integer | `1` | 0..2 | no | Moves per request. 0 = a lost job is never moved (503 `job_failover_exhausted`). |
| `GATEWAY_JOB_FAILOVER_STALL_SEC` | number | `0` | 0 (off) or 1..3600 | no | A job whose node sent no event for this long is lost. Only with failover on. Set above the model's slowest first-token time. |

Security impact: all three keys only narrow or enable the move (CWE-400 caps; trust and digest rules are not configurable and cannot be disabled). Recommended: `on`, `MAX_MOVES=1`, a catalog with pinned digests. No value is a secret.

Example:
```
GATEWAY_JOB_FAILOVER=on
GATEWAY_JOB_FAILOVER_MAX_MOVES=1
GATEWAY_JOB_FAILOVER_STALL_SEC=90
```
