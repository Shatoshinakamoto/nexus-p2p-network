package registry

// resident.go -- per-device resident model state and per-node scheduler state (moved from package gateway
// scheduler.go by ADR-051 R-3, PRC-F-28a, 2026-12-25; no behaviour change).
//
// Purpose: moves Resident and NodeSched into the leaf internal/registry package as the next step toward
// moving Node, Registry, and routeSnapshot out of package gateway while respecting import boundaries.
// Security controls: pure value/state structs with deep Clone() so snapshot readers never alias live slices
// or maps (CWE-362 race isolation, ADR-051 R-2).
// Dependencies: standard library only.

// Resident is one model held in a device's memory, as far as the gateway knows.
type Resident struct {
	Name     string  // display name (a tag); identity is Digest when known
	Digest   string  // sha256 hex reported by the node, "" for HTTP nodes
	GB       float64 // memory it holds on its device
	Device   int     // index into Node.Devices (always valid: set by placement)
	Refs     int     // requests using it right now
	KVGB     float64 // extra context memory (KV cache) its running long-context requests hold
	LastUsed float64 // registry clock; idle time is measured from here
	Reported bool    // the node itself reports it loaded (attached nodes)
	// Ctx is the context the node loaded it with and KVBPT its KV-cache bytes per token, as the node reports them
	// (0 = not reported). Used only by the opt-in runtime routing (runtime_routing.go, ADR-048 D2 / D32).
	Ctx   int
	KVBPT int64
	// UnloadingUntil is set when the gateway asked the node to unload the model; until then
	// it is neither routable nor re-added from a stale heartbeat report.
	UnloadingUntil float64
}

// NodeSched is the scheduler's per-node state. It lives in Node and is guarded by Registry.mu.
type NodeSched struct {
	Residents        []*Resident
	QuarantinedUntil float64
	Provisioning     int     // model loads in progress (set by provisioning code)
	TPS              float64 // EWMA of generated tokens per second; 0 = not measured yet
	Beff             float64 // EWMA of tokens/s x model GB (ADR-049 B_eff, GB/s); 0 = not measured yet
	StartS           float64 // EWMA of seconds from sending a job to its first answer; 0 = not measured yet
	StartAt          float64 // registry clock of the newest start sample (startHalfLife)
	// JobTokens mirrors the node's own token bucket for jobs (Node.RatePerMin; refilled at RatePerMin/60 a second
	// up to RatePerMin, as NODE-SPEC 7 defines it). JobTokensAt is when it was last refilled; 0 = full, not used yet.
	JobTokens, JobTokensAt float64
	FailRate               float64 // EWMA of request outcomes, 1 = failure
	JobS                   float64 // EWMA of a completed job's wall time in seconds (tier spill, runtime_routing.go)
	Served                 int     // requests completed (for the explain output)
	// LaneInflight counts requests in flight per engine bucket (NR-7, engine_ledger.go).
	LaneInflight map[string]int
}

// Clone returns a deep copy of s so a routing snapshot never shares Resident pointers or LaneInflight maps
// with the live registry (ADR-051 R-2).
func (s NodeSched) Clone() NodeSched {
	cp := s
	cp.Residents = make([]*Resident, 0, len(s.Residents))
	for _, x := range s.Residents {
		if x == nil {
			continue
		}
		r := *x
		cp.Residents = append(cp.Residents, &r)
	}
	if s.LaneInflight != nil {
		cp.LaneInflight = make(map[string]int, len(s.LaneInflight))
		for k, v := range s.LaneInflight {
			cp.LaneInflight[k] = v
		}
	}
	return cp
}

// FindResident returns the routable resident copy matching model (via ModelKey) at clock time now.
func (s NodeSched) FindResident(model string, now float64) *Resident {
	k := ModelKey(model)
	for _, x := range s.Residents {
		if x != nil && ModelKey(x.Name) == k && x.UnloadingUntil <= now {
			return x
		}
	}
	return nil
}

// IsUnloading reports whether model (via ModelKey) is currently being unloaded at clock time now.
func (s NodeSched) IsUnloading(model string, now float64) bool {
	k := ModelKey(model)
	for _, x := range s.Residents {
		if x != nil && ModelKey(x.Name) == k && x.UnloadingUntil > now {
			return true
		}
	}
	return false
}
