# Fair Queueing & WAN-Aware Stage Placement (`NEXT_TODO.md:398, 400`)

## Status

- **`internal/fairsched/fairqueue.go`** (`NEXT_TODO.md:398`): deterministic two-priority (`PriorityInteractive` > `PriorityBackground`, `CCR-1`) tenant-isolated Deficit Round-Robin queue with global and per-tenant caps.
- **`internal/wanplace/planner.go`** (`NEXT_TODO.md:400`): empirical link viability evaluator (bandwidth, RTT, jitter, packet loss) that fails closed on unmeasured or non-finite telemetry and ranks viable peers by estimated step transfer latency.
- **`internal/federation/hub_audit.go`** (`PRC-F-28d`): pure leaf extraction of `SortedAuditAttrs` from `internal/gateway/federation_hub.go`.

## Security Controls

- **Bounded resources (`CWE-400`, `NIST SC-5`)**: per-tenant and global queue caps prevent one batch tenant from starving or exhausting workers.
- **Fail closed (`CWE-20`)**: unmeasured links, non-finite metrics, negative costs, and invalid priorities are rejected.
- **Data minimization (`CWE-532`)**: `SortedAuditAttrs` accepts IDs and counts only; callers never pass prompts, answers, or secrets.

## Wiring Status

`fairsched` and `wanplace` are standalone tested packages ready for scheduler/pipeline wiring without altering default runtime behavior. `federation_hub.go` delegates directly to `federation.SortedAuditAttrs`.
