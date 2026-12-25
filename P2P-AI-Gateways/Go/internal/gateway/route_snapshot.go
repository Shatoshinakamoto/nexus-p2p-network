package gateway

// route_snapshot.go — ADR-051 R-2: a copy-on-write routing snapshot, so requests rank nodes without the registry lock.
//
// Purpose: every request ranks every node (scheduler.go rankLocked). Without this file that runs under Registry.mu,
// so with N nodes and many requests the ranking work is serialised behind one lock (brainstorm 17 section 3, audit
// 09 A5). With GATEWAY_ROUTE_SNAPSHOT=on, the per-request path (CandidatesHint) ranks a frozen copy of the routing
// state instead. The copy is rebuilt at most every GATEWAY_ROUTE_SNAPSHOT_MS (default 50 ms) by one rebuilder under
// the lock; between rebuilds any number of requests rank it in parallel, with no lock at all.
//
// How it stays correct:
//   - The snapshot is a separate Registry value (frozen = true) holding deep copies of every node's routing fields:
//     slices, maps and resident records are copied, so a heartbeat or lease that changes the live registry never
//     changes the copy, and no reader sees a half-written node (CWE-362).
//   - A frozen registry never writes during ranking (scheduler.go jobTokensLocked and fitLocked skip their lazy
//     writes when frozen), so concurrent rankers only read. `go test -race` covers it (route_snapshot_test.go).
//   - Ranked copies map back to the live nodes. AcquireKV then re-checks the live node under the lock (still
//     registered, in service, under its limits, fits); a request that loses the race takes its next candidate, as
//     before. So routing data can be up to GATEWAY_ROUTE_SNAPSHOT_MS stale but capacity is never over-promised
//     (CWE-770): this is the "lease compare-and-swap" of the design, done by the existing one-node critical section.
//   - The explain view, Saturated, Distributed and every admin path keep using the live registry under the lock.
//
// Inputs / trust boundaries: none new; the copy holds the same node data the registry holds, minus the credential
// fields (TokenHash, MediaKey), which routing never reads (data minimisation, CWE-200).
// Security controls: bounded staleness (1-1000 ms, CWE-20), deep copies (CWE-362), live re-check on acquire
// (CWE-367, CWE-770), the same trust filter (minTrust is still required, NIST AC-4).
// Dependencies: standard library only (sync/atomic.Pointer).

import "time"

const (
	snapshotMSDefault = 50   // GATEWAY_ROUTE_SNAPSHOT_MS default (brainstorm 17: under half a heartbeat's jitter)
	snapshotMSMax     = 1000 // upper bound on staleness
)

// routeSnapshot is one published copy of the routing state.
type routeSnapshot struct {
	reg  *Registry       // frozen copy; never written after build, read without a lock
	live map[*Node]*Node // copy -> live node
	at   time.Time       // when it was built (wall clock, only for its age)
}

// candidatesFromSnapshot ranks the current snapshot for one request. ok is false when no snapshot can be had (the
// caller then ranks the live registry under the lock).
func (r *Registry) candidatesFromSnapshot(model string, need, kv float64, minTrust Trust, h *routeHints) ([]*Node, bool) {
	s := r.routeSnapshot()
	if s == nil {
		return nil, false
	}
	ranked, _ := s.reg.rankLocked(model, need, kv, minTrust, h, false) // "Locked" holds: a frozen copy needs no lock
	out := make([]*Node, 0, len(ranked))
	for _, c := range ranked {
		if n := s.live[c.n]; n != nil {
			out = append(out, n)
		}
	}
	return out, true
}

// routeSnapshot returns a snapshot no older than GATEWAY_ROUTE_SNAPSHOT_MS, rebuilding it when needed. One caller
// rebuilds; while it does, the others keep ranking the previous snapshot (its age is then at most the rebuild time
// over the bound), so no request waits on the rebuild except the very first.
func (r *Registry) routeSnapshot() *routeSnapshot {
	maxAge := time.Duration(r.rt.SnapshotMS) * time.Millisecond
	cur := r.snap.Load()
	if cur != nil && time.Since(cur.at) < maxAge {
		return cur
	}
	if !r.snapMu.TryLock() {
		if cur != nil {
			return cur // another request is rebuilding: use the previous copy meanwhile
		}
		r.snapMu.Lock() // no snapshot yet: wait for the first one
	}
	defer r.snapMu.Unlock()
	if s := r.snap.Load(); s != nil && time.Since(s.at) < maxAge {
		return s
	}
	r.mu.Lock()
	s := r.buildSnapshotLocked()
	r.mu.Unlock()
	r.snap.Store(s)
	return s
}

// buildSnapshotLocked copies the routing state. Caller holds r.mu. O(nodes + residents).
func (r *Registry) buildSnapshotLocked() *routeSnapshot {
	c := &Registry{
		Clusters:  append([]Cluster(nil), r.Clusters...),
		timeout:   r.timeout,
		clock:     r.clock, // the live clock: online and quarantine checks use the time of the request
		sched:     r.sched,
		repCfg:    r.repCfg,
		rt:        r.rt,
		nodeTrust: r.nodeTrust,
		catalog:   r.catalog, // replaced as a whole, never changed in place (models_catalog.go)
		frozen:    true,
	}
	c.admin = make(map[string]string, len(r.admin))
	for k, v := range r.admin {
		c.admin[k] = v
	}
	c.rep = make(map[string]*repEntry, len(r.rep))
	for k, e := range r.rep {
		if e != nil {
			cp := *e
			c.rep[k] = &cp
		}
	}
	c.Nodes = make(map[string]*Node, len(r.Nodes))
	live := make(map[*Node]*Node, len(r.Nodes))
	for id, n := range r.Nodes {
		cp := cloneNodeLocked(n)
		c.Nodes[id] = cp
		live[cp] = n
	}
	return &routeSnapshot{reg: c, live: live, at: time.Now()}
}

// cloneNodeLocked is a deep copy of n's routing state. Caller holds r.mu (the live registry's lock).
// Every Node field is listed: TestCloneNodeCoversEveryField fails when a field is added, so a new field is copied
// (or deliberately left out) by decision, never forgotten.
// SECURITY: TokenHash and MediaKey stay out of the copy; routing never reads them (CWE-200).
func cloneNodeLocked(n *Node) *Node {
	c := &Node{
		ID: n.ID, Name: n.Name, Kind: n.Kind, Endpoint: n.Endpoint, Cluster: n.Cluster,
		VRAMGB: n.VRAMGB, RAMGB: n.RAMGB, CPUCores: n.CPUCores,
		Models:      append([]string(nil), n.Models...),
		AcceptsGzip: n.AcceptsGzip, IsStatic: n.IsStatic,
		StageEngines: append([]string(nil), n.StageEngines...),
		ServesPublic: n.ServesPublic, ServesMaster: n.ServesMaster, Embeds: n.Embeds, ModelInfo: n.ModelInfo,
		LicencePools: n.LicencePools, ModelEngine: n.ModelEngine, NexusVersion: n.NexusVersion,
		NexusParity: append([]string(nil), n.NexusParity...),
		Role:        n.Role, Shard: n.Shard,
		NexusFeatures: append([]string(nil), n.NexusFeatures...),
		MediaKinds:    append([]string(nil), n.MediaKinds...),
		Attached:      n.Attached, attachPeer: n.attachPeer, relayHome: n.relayHome, fedMember: n.fedMember,
		Platform: n.Platform, // replaced as a whole on each report, never changed in place
		LastSeen: n.LastSeen, Inflight: n.Inflight, Failures: n.Failures, seenAt: n.seenAt,
		Devices:   append([]float64(nil), n.Devices...),
		MaxLoaded: n.MaxLoaded, JobLimit: n.JobLimit, RatePerMin: n.RatePerMin,
		upKnown: n.upKnown, upStandby: n.upStandby, upQueued: n.upQueued, upSlotLimit: n.upSlotLimit,
		orchHold: n.orchHold, orchOverflow: n.orchOverflow, openEnrolled: n.openEnrolled, InjectRelay: n.InjectRelay,
		Fit:        n.Fit,        // a signed card, replaced as a whole (fit_routing.go)
		BenchHosts: n.BenchHosts, // verified cards, never changed after the node is built (bench_hosts.go)
		FitHost:    n.FitHost, PowerEco: n.PowerEco,
		Draftless: append([]string(nil), n.Draftless...),
	}
	if n.Lanes != nil {
		c.Lanes = make([]EngineLane, len(n.Lanes))
		for i, l := range n.Lanes {
			l.Features = append([]string(nil), l.Features...)
			c.Lanes[i] = l
		}
	}
	if n.Digests != nil {
		c.Digests = make(map[string]string, len(n.Digests))
		for k, v := range n.Digests {
			c.Digests[k] = v
		}
	}
	if n.ModelLicences != nil {
		c.ModelLicences = make(map[string]string, len(n.ModelLicences))
		for k, v := range n.ModelLicences {
			c.ModelLicences[k] = v
		}
	}
	if n.fitSeen != nil {
		c.fitSeen = make(map[string]*fitObs, len(n.fitSeen))
		for k, o := range n.fitSeen {
			if o != nil {
				cp := *o
				c.fitSeen[k] = &cp
			}
		}
	}
	c.sched = n.sched
	c.sched.residents = make([]*resident, 0, len(n.sched.residents))
	for _, x := range n.sched.residents {
		cp := *x
		c.sched.residents = append(c.sched.residents, &cp)
	}
	if n.sched.laneInflight != nil {
		c.sched.laneInflight = make(map[string]int, len(n.sched.laneInflight))
		for k, v := range n.sched.laneInflight {
			c.sched.laneInflight[k] = v
		}
	}
	c.trust.Store(n.trust.Load())
	return c
}
