# Gateway extensions (ADR-051 RS-1) and the registry restructure (R-1, R-2)

## 1. Overview

Three ADR-051 steps, built 2026-12-08 (owner choice that day: "Registry restructure (ADR-051)"):

- **R-1 registry facade (done):** no code outside the registry takes `Reg.mu` or reads `Reg.Nodes` any more. Readers
  use `Registry` methods (`registry_facade.go`) or `Reg.View(func(v RegView))`, one locked and consistent read.
  `TestRegistryMutexRatchet` is now the hard grep guard of brainstorm 17: any new direct site fails (41 sites -> 0).
- **R-2 copy-on-write routing snapshot (opt-in, `GATEWAY_ROUTE_SNAPSHOT=on`):** requests rank a frozen copy of the
  routing state without the registry lock, so they rank in parallel (`route_snapshot.go`).
- **RS-1 extension package (public `ext` + `gatewayrun`):** a private build (the private master repository, `cmd/master-gateway`,
  RS-2) imports the public gateway module at a pinned commit, registers extra routes and read-only hooks, and runs the
  same gateway. The public binary registers nothing.

R-3 (moving the gateway into sub-packages) is started (leaf packages `sched`, `federation`, `master`, see [architecture.md](../architecture.md)); R-4 is not built.

## 2. How it works

### 2.1 R-2 snapshot

```mermaid
flowchart LR
  HB[heartbeats, leases, releases] -->|Reg.mu| LIVE[live registry]
  LIVE -->|at most every GATEWAY_ROUTE_SNAPSHOT_MS, one rebuilder| SNAP[frozen copy\natomic.Pointer]
  REQ[requests] -->|no lock| SNAP
  SNAP -->|ranked live nodes| ACQ[AcquireKV: re-check the live node under Reg.mu]
```

- `CandidatesHint` (the per-request planner) ranks the snapshot when the switch is on. The snapshot is a separate
  `Registry` value with `frozen = true` holding deep copies of every node's routing fields (slices, maps and
  resident records copied). A frozen registry never writes while ranking (the job-token refill and the device
  correction are computed, not stored), so concurrent rankers only read.
- One request rebuilds a stale snapshot (`TryLock`); others keep using the previous copy meanwhile.
- The ranked copies map back to the live nodes. `AcquireKV` re-checks each one under the lock: still registered (new
  check), in service, under its job, rate and slot limits, and the model fits. A request that loses the race takes its
  next candidate, as before. So the order can be up to `GATEWAY_ROUTE_SNAPSHOT_MS` stale but capacity is exact.
- The explain view, failover's `Saturated`, `Distributed` and every admin read use the live registry.

### 2.2 RS-1 extensions

- `ext.RegisterRoute(ext.Route{Method, Path, Auth, Handler})`: `AuthUser` routes under `/v1/ext/` (any valid key),
  `AuthAdmin` routes under `/v1/admin/ext/` (admin key). Exact paths, allow-listed characters, at most 64 routes.
- `ext.OnAttach(func(ext.NodeEvent))` and `ext.OnJobDone(func(ext.JobEvent))`: value copies (node name, kind, cluster,
  trust, models; job id, model, state, trust level, engine). At most 16 of each.
- `gatewayrun.Main(name)` is the old body of `cmd/gateway` (configuration, logging, listeners, SIGTERM).
- `gatewayrun.Serve(gw)` is its last part, for a program that builds the gateway itself (`cmd/federation-hub`): it
  serves until SIGTERM or Ctrl+C, lets the requests in flight finish, saves the state files and closes the logs, and
  only then returns. A program must not leave before that, because `http.Server` stops serving as soon as the stop
  begins. That usually takes a few seconds, and up to 45 while a payment is being settled
  ([paid-jobs.md](paid-jobs.md)). A second Ctrl+C ends the program at once.
- The gateway calls `ext.Freeze()` in `gateway.New`; registration after that returns `ext.ErrFrozen`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Ranking reads a node half-written by a heartbeat | Deep copies; a frozen copy is never written; `go test -race` with 8 rankers, rebuilds every 1 ms and a writer | CWE-362 |
| A stale plan over-promises a node | `AcquireKV` re-checks the live node, including that it is still the registered one | CWE-367, CWE-770 |
| Credentials copied around | `TokenHash` and `MediaKey` are left out of the snapshot | CWE-200 |
| Unbounded staleness | `GATEWAY_ROUTE_SNAPSHOT_MS` 1-1000, a bad value stops start-up | CWE-20 |
| A new Node field silently not copied | `TestCloneNodeCoversEveryField` fails until the field is decided | NIST SA-11 |
| An extension shadows a core route | Fixed prefixes, exact matches, checked at registration | CWE-284 |
| An extension route without auth | No unauthenticated level exists; the gateway authenticates before the handler; admin routes need `Role == admin` | NIST AC-3, CWE-862 |
| A slow or crashing hook stalls requests | One dispatcher goroutine, queue of 1,024 (drops counted), panics recovered | CWE-400, CWE-248 |
| Hooks leak prompts or keys | Events carry no prompt, answer or credential | CWE-200, CWE-532 |
| Run-time code loading | None: compile-time registration only, no `plugin` package | CWE-829 |

## 4. How to use it

Snapshot ranking (gateway environment):

```sh
GATEWAY_ROUTE_SNAPSHOT=on
GATEWAY_ROUTE_SNAPSHOT_MS=50   # 1-1000, default 50
```

A private build:

```go
package main

import (
	"net/http"
	"os"

	"github.com/p2p-network-gpu/p2p-ai-gateway/ext"
	"github.com/p2p-network-gpu/p2p-ai-gateway/gatewayrun"
)

func main() {
	_ = ext.RegisterRoute(ext.Route{Method: "GET", Path: "/v1/admin/ext/master/summary", Auth: ext.AuthAdmin,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })})
	os.Exit(gatewayrun.Main("p2p-master-gateway"))
}
```

## 5. Dependencies

None added (Go standard library: `sync/atomic.Pointer`, `regexp`).

## 6. Limitations and known risks

- With the snapshot on, the ranking order can lag the live state by up to `GATEWAY_ROUTE_SNAPSHOT_MS`; under heavy
  load more acquires lose the race and fall to the next candidate (each costs one short locked check).
- Snapshot rebuild is O(nodes + residents) under the lock, at most once per interval.
- Extension handlers run with the gateway's privileges in the same process: only compile in code you trust.
- R-3 is only partly built (three leaf packages), so `ext` still cannot reach gateway internals beyond the events and the caller.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Start-up error `GATEWAY_ROUTE_SNAPSHOT_MS must be 1-1000` | Set a value in range or remove it |
| `ext: registration is closed` | Register before `gatewayrun.Main` |
| `ext: invalid registration` | Check the prefix for the auth level, the path characters, duplicates and the 64-route cap |
| 404 on `/v1/ext/...` | The public build has no extensions; a private build must register the exact path |

## 8. Test evidence

[HistoryTest/runs/2026-12-08_045915Z_gateway_b7c5a42](../../HistoryTest/runs/2026-12-08_045915Z_gateway_b7c5a42) (pass): gateway race tests
for the snapshot, `BenchmarkRank1024Parallel` (4 cores: 1.60 ms -> 0.61 ms per rank of 1,024 nodes, 2.6x) and the
`ext` package tests.
