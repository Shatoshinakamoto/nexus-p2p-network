package gateway

// scheduler.go -- node states, per-device VRAM accounting, reservations, scored placement with
// an explanation, and the idle-model unload policy (MASTER-TODO section 6, NEXT_TODO section 4).
//
// Purpose: decides which node serves a chat request and keeps the gateway's view of each
// node's GPU memory honest while requests run. It replaces the old "sort by tier, then by
// in-flight count" ordering in Registry.Candidates.
//
// How it works:
//
//	plan() -> Registry.Candidates(model, need, lvl)  rank every node: filter, fit, score
//	call*() -> Registry.Acquire(node, model, need)   re-check the fit and reserve, atomically
//	          ... request runs on the node ...
//	          Registry.Release(lease, outcome)        drop the reservation, learn speed/faults
//	maintainLoop -> Registry.SweepIdle()              unload models idle longer than the TTL
//
// Memory model (per node, per device, never summed across peers):
//   - A node has one or more devices. An attached node reports each GPU (NODE-SPEC
//     capabilities devices[]); an HTTP-registered node is one device of vram_gb; a CPU node
//     is one device of 80% of its RAM.
//   - A model in use or recently used on a device is "resident": it holds its VRAM estimate
//     (ModelVRAMGB, or the vram_bytes the node reported) on exactly one device. A model must
//     fit on a single device; capacity on two GPUs or two peers is never added together,
//     because a request cannot be split across them by this scheduler (sharded serving is the
//     "distributed" cluster's job).
//   - A request for a resident model shares its reservation (refs++). A request for a new
//     model reserves room on one device; idle residents (refs == 0) may be evicted, oldest
//     first, to make room, the way Ollama evicts idle models itself.
//   - Acquire runs under the registry lock and re-checks the fit, so two concurrent requests
//     can never both take the last free gigabytes of a device (CWE-362 race, CWE-770).
//   - Context memory (KV cache): a model's estimate covers GATEWAY_DEFAULT_CONTEXT_TOKENS of
//     context. A request that asks for a longer context (num_ctx) also reserves the extra KV
//     cache on the model's device while it runs (KVExtraGB), so a client cannot make a node
//     allocate more memory than it has by asking for a huge context. Running requests' extra
//     KV adds up; it is released with the lease. This can over-reserve (Ollama shares one KV
//     allocation between parallel requests, and a node's report may already include it), but
//     never under-reserves.
//
// Node states (reported in /v1/status and the explain route):
//
//	offline      no heartbeat within GATEWAY_HEARTBEAT_TIMEOUT_SEC
//	quarantined  3 consecutive request failures, for GATEWAY_NODE_QUARANTINE_SEC; or set by an admin
//	draining     set by an admin: finishes running work, gets no new work
//	provisioning a model is being loaded onto the node (it still serves its loaded models)
//	busy         has work in flight (routable until GATEWAY_NODE_MAX_INFLIGHT)
//	ready        online with no work in flight
//
// Inputs / trust boundaries:
//   - Device sizes and loaded-model reports come from nodes (untrusted). They were clamped by
//     claimsOf/clampNum and capped by the operator approval before reaching this file; here they
//     are only compared, never used as sizes for allocation or as indexes (CWE-20, CWE-129).
//   - Admin state changes arrive through admin-authenticated routes in server.go (NIST AC-3).
//
// Security controls:
//   - CWE-362 / CWE-770 / NIST SC-5: reservations are taken atomically under r.mu, so concurrent
//     requests cannot over-allocate a device; GATEWAY_NODE_MAX_INFLIGHT bounds per-node load;
//     a long-context request reserves its extra KV cache too (CWE-400, CWE-770).
//   - NIST SI-4 / SI-17 (fail-safe): a failing node is quarantined for a fixed time instead of
//     being retried on every heartbeat; an admin can quarantine or drain a node at once.
//   - CWE-400: every map here is bounded (residents per node <= maxResidents; admin overrides
//     are kept only for nodes the registry knows, plus a hard cap).
//   - CWE-532: explanations contain node names, scores and sizes only, never prompts or tokens.
//
// Dependencies: Go standard library only.

import (
	"fmt"
	"log"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/registry"
)

// explainModelRe is the allow-list for model names on the admin explain route: Ollama tags such
// as "llama3.2:1b", "org/model:tag" or "model@sha256:<hex>" (CWE-20). Kept separate from any
// other model-name pattern so this file does not depend on the API-route files.
var explainModelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`)

// Node states. Strings are part of the admin API (status, explain, state route).
const (
	StateOffline      = "offline"
	StateQuarantined  = "quarantined"
	StateDraining     = "draining"
	StateProvisioning = "provisioning"
	StateBusy         = "busy"
	StateReady        = "ready"
)

const (
	// failureThreshold failures in a row quarantine a node (was the old Failures < 3 rule). A
	// success or a heartbeat resets the count, as heartbeats always did.
	failureThreshold = 3
	// maxResidents caps the resident models tracked per node (CWE-770). NODE-SPEC nodes load
	// at most 2; Ollama hosts rarely keep more than a handful.
	maxResidents = 16
	// maxAdminStates caps stored admin overrides (CWE-770).
	maxAdminStates = 4096
	// sharedWarnEvery is the shortest gap (registry clock, seconds) between two log lines
	// about unavailable shared memory reservations, so an outage does not flood the log.
	sharedWarnEvery = 30.0
	// Score weights. Tier order is applied before the score (see Candidates), so these only
	// order nodes inside one tier. They add up to 100 for a perfect node.
	// Affinity is worth less than an empty queue: a warm node with several requests queued
	// loses to an idle node that has to load the model first.
	wAffinity = 25.0 // model already resident: no load time, no eviction
	wHeadroom = 10.0 // share of the chosen device that stays free after placement
	wQueue    = 30.0 // fewer requests in flight: wQueue / (1 + inflight)
	wSpeed    = 25.0 // measured tokens per second, relative to the fastest online node
	wHealth   = 10.0 // low recent failure rate
	// wLatency rewards a node that starts answering soon after the job is sent: its measured start latency
	// (minStart / its own, both EWMA), so a node that waits for its next heartbeat to pick a job up, or that
	// is slow to load, ranks below one that starts at once (added 2026-11-15: in the PC load runs nodes
	// without instant pickup took about 1 s per job, the Go node about 10 ms, and nothing in the score saw it).
	wLatency = 20.0
	// startFloor is the smallest start latency the score tells apart (seconds): below it network jitter
	// would decide the order.
	startFloor = 0.005
	// startHalfLife (seconds): while a node gets no new start sample, the part of its measured start latency
	// above the quickest node's fades with this half-life. Without it a node that was slow for a while (a
	// degraded link) stayed ranked last after it recovered, because it got no work and so no new sample: in
	// the link-delay chaos runs of 2026-11-15 the recovered node got 1 of about 90 requests in the last
	// minute. With it the node is tried again within about a minute and re-measured; if it is still slow, its
	// next sample ranks it low again, so a slow node costs about one slow request a minute (CWE-400).
	startHalfLife = 10.0
	// ewmaAlpha is the weight of the newest observation in the speed and failure averages.
	ewmaAlpha = 0.2
)

// resident is one model held in a device's memory, as far as the gateway knows.
type resident struct {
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
	// unloadingUntil is set when the gateway asked the node to unload the model; until then
	// it is neither routable nor re-added from a stale heartbeat report.
	unloadingUntil float64
}

// nodeSched is the scheduler's per-node state. It lives in Node and is guarded by Registry.mu.
type nodeSched struct {
	residents        []*resident
	quarantinedUntil float64
	provisioning     int     // model loads in progress (set by provisioning code)
	tps              float64 // EWMA of generated tokens per second; 0 = not measured yet
	beff             float64 // EWMA of tokens/s x model GB (ADR-049 B_eff, GB/s); 0 = not measured yet
	startS           float64 // EWMA of seconds from sending a job to its first answer; 0 = not measured yet
	startAt          float64 // registry clock of the newest start sample (startHalfLife)
	// jobTokens mirrors the node's own token bucket for jobs (Node.RatePerMin; refilled at RatePerMin/60 a second
	// up to RatePerMin, as NODE-SPEC 7 defines it). jobTokensAt is when it was last refilled; 0 = full, not used yet.
	jobTokens, jobTokensAt float64
	failRate               float64 // EWMA of request outcomes, 1 = failure
	jobS                   float64 // EWMA of a completed job's wall time in seconds (tier spill, runtime_routing.go)
	served                 int     // requests completed (for the explain output)
	// laneInflight counts requests in flight per engine bucket (NR-7, engine_ledger.go).
	laneInflight map[string]int
}

// SchedulerConfig holds the scheduling knobs (GATEWAY_* env, see config.go).
type SchedulerConfig struct {
	IdleTTLSec    float64 // GATEWAY_MODEL_IDLE_TTL_SEC: unload a model idle this long; 0 = never
	QuarantineSec float64 // GATEWAY_NODE_QUARANTINE_SEC: how long a failing node is skipped
	MaxInflight   int     // GATEWAY_NODE_MAX_INFLIGHT: per-node cap on concurrent requests; 0 = none
	KVRatio       float64 // GATEWAY_KV_CACHE_RATIO: GB per 1,000 extra context tokens per GB of model; 0 = off
	DefaultCtx    int     // GATEWAY_DEFAULT_CONTEXT_TOKENS: context the model estimates already cover
}

// KVExtraGB is the context memory (KV cache) a request for ctx tokens of context needs on top
// of a model estimate of need GB: KVRatio GB per 1,000 tokens above DefaultCtx, per GB of
// model. 0 when ctx is unset (0) or within the default, or when the ratio is 0 (off).
//
// The ratio is a conservative rule of thumb, not a model-specific figure: with the default
// 0.025, an 8B model (estimate 5.8 GB) gets about 0.15 GB per 1,000 extra tokens, a little
// above its real fp16 KV cache. ctx is bounded by checkOptions (1..131072, options.go) before
// it gets here, so the result is bounded too (CWE-190 not reachable).
func (r *Registry) KVExtraGB(need float64, ctx int) float64 {
	if r.sched.KVRatio <= 0 || need <= 0 || ctx <= r.sched.DefaultCtx {
		return 0
	}
	return r.sched.KVRatio * need * float64(ctx-r.sched.DefaultCtx) / 1000
}

// NodeLease is one request's hold on a node. Release it exactly once.
type NodeLease struct {
	n        *Node
	res      *resident // nil for distributed nodes (no per-device accounting)
	kv       float64   // extra context memory this request holds on res's device
	start    float64
	released bool
	// bucket is the engine bucket counted in the node's laneInflight (NR-7), "" for distributed nodes.
	bucket string
	// shared is the request's memory reservation in Redis on a shared (HTTP-registered) node
	// when several replicas share state (shared_sched.go); nil otherwise.
	shared *Lease
	// Why is the explanation of this placement (score breakdown, device, evictions).
	Why Map
}

// Outcome is what happened to a leased request.
type Outcome struct {
	Fault bool // the node failed (unreachable, 5xx, broken stream): counts toward quarantine
	// Busy: the node refused the job for capacity (its job queue, concurrency or rate limit was
	// full) and did no work. It is not a fault, so a full but healthy node is never quarantined
	// (load test 2026-11-12: two nodes at their rate limit were both quarantined and the model
	// answered 503 for 30 s at a time). It still lowers the node's health score a little, so the
	// planner prefers nodes with room, and a node that always says busy sinks to the end of the
	// order instead of being asked first every time (NIST SC-5).
	Busy       bool
	Tokens     int     // generated tokens (eval_count); 0 = unknown
	GenSeconds float64 // generation time (eval_duration); 0 = use wall-clock time
	// StartSeconds is how long the node took to start answering: a stream's time to its first chunk, measured by
	// the gateway. 0 = derive it for a whole answer as the lease's wall time minus GenSeconds (when known).
	StartSeconds float64
}

// devices returns the per-device memory sizes routing uses for n.
func (n *Node) devices() []float64 {
	if n.Kind == "cpu" {
		return []float64{n.RAMGB * 0.8}
	}
	if len(n.Devices) > 0 {
		return n.Devices
	}
	return []float64{n.VRAMGB}
}

// modelKey normalises a model tag for name matching ("llama3:latest" == "llama3"), the same
// equivalence the old CanServe and the attached-node digest lookup use. Case is kept.
func modelKey(name string) string { return registry.ModelKey(name) }

// CanServe reports whether n lists model and has one device big enough for need GB. It is a
// capacity check only (no reservations, no state): routing uses Candidates and Acquire, and
// this is kept for callers that only need to know if a node could ever run the model.
func (n *Node) CanServe(model string, need float64) bool {
	if !n.hasModel(model) {
		return false
	}
	for _, d := range n.devices() {
		if d >= need {
			return true
		}
	}
	return false
}

// AddInflight adjusts n's in-flight count for work that does not reserve model memory (for
// example a request type that is not a chat model). Chat routing uses Acquire / Release.
func (r *Registry) AddInflight(n *Node, d int) {
	r.mu.Lock()
	n.Inflight = max(0, n.Inflight+d)
	r.mu.Unlock()
}

// inServiceLocked reports whether n is in service: online (heartbeat within the timeout), not
// quarantined after repeated failures and not drained by an admin. Busy and provisioning nodes
// are in service. Model lists (api_models.go catalog) use it, so they list what routing could
// use, without flapping as nodes reach GATEWAY_NODE_MAX_INFLIGHT. Caller holds r.mu.
//
// SECURITY: fail-safe (NIST SI-17): a failing or drained node leaves every list at once.
func (r *Registry) inServiceLocked(n *Node, now float64) bool {
	switch r.stateLocked(n, now) {
	case StateOffline, StateQuarantined, StateDraining:
		return false
	}
	return true
}

// routableLocked reports whether n can take new work now: in service and under
// GATEWAY_NODE_MAX_INFLIGHT. Caller holds r.mu.
func (r *Registry) routableLocked(n *Node) bool {
	return r.inServiceLocked(n, r.clock()) && (r.sched.MaxInflight == 0 || n.Inflight < r.sched.MaxInflight)
}

// hasModel reports whether n lists model. An empty list means "any model" for an HTTP node that
// did not report its models, but "none" for an attached node: its list is what it reports loaded
// on every heartbeat (syncNode), and dispatch refuses any other model ("model not loaded on
// node"). Until 2026-11-15 an attached node whose backend had died (nothing loaded) counted as
// serving every model, so the scheduler kept planning it and each such job came back as a node
// fault (backend-crash chaos runs, docs/commands/load-test.md).
// SECURITY: deny by default for attached nodes (NIST AC-3); the list comes from the node's own
// report, and only makes it serve less.
func (n *Node) hasModel(model string) bool {
	if len(n.Models) == 0 {
		return !n.Attached
	}
	k := modelKey(model)
	for _, m := range n.Models {
		if modelKey(m) == k {
			return true
		}
	}
	return false
}

// findResident returns the routable resident copy of model on n. Caller holds r.mu.
func (n *Node) findResident(model string, now float64) *resident {
	k := modelKey(model)
	for _, x := range n.sched.residents {
		if modelKey(x.Name) == k && x.unloadingUntil <= now {
			return x
		}
	}
	return nil
}

// unloading reports whether the gateway is unloading model from n. Caller holds r.mu.
func (n *Node) unloading(model string, now float64) bool {
	k := modelKey(model)
	for _, x := range n.sched.residents {
		if modelKey(x.Name) == k && x.unloadingUntil > now {
			return true
		}
	}
	return false
}

// stateLocked derives n's state. Caller holds r.mu.
func (r *Registry) stateLocked(n *Node, now float64) string {
	switch {
	case !r.online(n):
		return StateOffline
	case r.admin[n.Name] == StateQuarantined || n.sched.quarantinedUntil > now || r.repQuarantinedLocked(n):
		return StateQuarantined
	case r.admin[n.Name] == StateDraining:
		return StateDraining
	case n.sched.provisioning > 0:
		return StateProvisioning
	case n.Inflight > 0:
		return StateBusy
	}
	return StateReady
}

// State returns n's current state.
func (r *Registry) State(n *Node) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stateLocked(n, r.clock())
}

// fit is the result of trying to place one model on one node.
type fit struct {
	ok       bool
	resident *resident   // already resident: share it
	device   int         // device the new reservation goes to
	free     float64     // GB left free on that device after placement
	total    float64     // size of that device
	evict    []*resident // idle residents to drop first (oldest first)
	reason   string      // why it does not fit (ok == false)
}

// fitLocked works out whether model (needing need GB, plus kv GB of extra context memory for
// this request) can run on n now, without changing anything. Caller holds r.mu.
//
// SECURITY: this is the over-allocation guard (CWE-770). Only idle residents (refs == 0) can
// be evicted, so memory a running request depends on is never promised to another one. A
// resident model is shared, but a long-context request must still find room for its own KV
// cache on that model's device (CWE-400).
func (r *Registry) fitLocked(n *Node, model string, need, kv float64, now float64) fit {
	if n.fedMember != "" {
		// A federation member places models (and their KV cache) on its own nodes with its own
		// scheduler; the hub bounds what it sends by the member's max_concurrent (federation_hub.go).
		return fit{ok: true}
	}
	if x := n.findResident(model, now); x != nil {
		devs := n.devices()
		dev := x.Device
		if dev < 0 || dev >= len(devs) {
			dev = 0 // device list shrank: account it on device 0 (CWE-129)
			if !r.frozen {
				x.Device = 0 // the live registry keeps the correction; a snapshot copy is never written (ADR-051 R-2)
			}
		}
		free := devs[dev] - r.usedOn(n, dev)
		if kv > 0 && free < kv {
			return fit{reason: "no room on the model's device for the requested context (KV cache)"}
		}
		return fit{ok: true, resident: x, device: dev, total: devs[dev], free: free - kv}
	}
	if n.unloading(model, now) {
		return fit{reason: "model is being unloaded"}
	}
	devs := n.devices()
	biggest := 0.0
	for _, d := range devs {
		biggest = math.Max(biggest, d)
	}
	if biggest < need {
		return fit{reason: "model does not fit on any single device"}
	}
	// From here on need is the model plus this request's context memory: both must fit on
	// one device, next to what running requests already hold there.
	need += kv
	if biggest < need {
		return fit{reason: "model with the requested context does not fit on any single device"}
	}
	// Idle residents, least recently used first: the eviction order.
	idle := []*resident{}
	for _, x := range n.sched.residents {
		if x.Refs == 0 {
			idle = append(idle, x)
		}
	}
	sort.SliceStable(idle, func(i, j int) bool { return idle[i].LastUsed < idle[j].LastUsed })
	// Respect the node's own cap on loaded models (NODE-SPEC max_loaded_models).
	var forced []*resident
	if n.MaxLoaded > 0 && len(n.sched.residents) >= n.MaxLoaded {
		over := len(n.sched.residents) - n.MaxLoaded + 1
		if over > len(idle) {
			return fit{reason: "node is at its loaded-model limit and every model is in use"}
		}
		forced = idle[:over]
		idle = idle[over:]
	}
	best := fit{reason: "no device has enough free memory (reserved by running requests)"}
	for d, size := range devs {
		if size < need {
			continue
		}
		free := size - r.usedOn(n, d)
		ev := append([]*resident{}, forced...)
		for _, x := range forced {
			if x.Device == d {
				free += x.GB
			}
		}
		for _, x := range idle {
			if free >= need {
				break
			}
			if x.Device == d {
				free += x.GB
				ev = append(ev, x)
			}
		}
		if free < need {
			continue
		}
		cand := fit{ok: true, device: d, free: free - need, total: size, evict: ev}
		// Prefer fewer evictions, then the tightest fit (keeps big devices free for big models).
		if !best.ok || len(cand.evict) < len(best.evict) || (len(cand.evict) == len(best.evict) && cand.free < best.free) {
			best = cand
		}
	}
	return best
}

// usedOn is the memory residents hold on device d of n, with the extra context memory of
// their running requests. Caller holds r.mu.
func (r *Registry) usedOn(n *Node, d int) float64 {
	used := 0.0
	for _, x := range n.sched.residents {
		if x.Device == d {
			used += x.GB + x.KVGB
		}
	}
	return used
}

// excludeReason says why n cannot take a new request for model now ("" = it can).
// Caller holds r.mu.
func (r *Registry) excludeReason(n *Node, model string, now float64) string {
	switch st := r.stateLocked(n, now); st {
	case StateOffline, StateQuarantined, StateDraining:
		return "node is " + st
	}
	if r.sched.MaxInflight > 0 && n.Inflight >= r.sched.MaxInflight {
		return "node is at GATEWAY_NODE_MAX_INFLIGHT"
	}
	if n.JobLimit > 0 && n.Inflight >= n.JobLimit {
		return "node is at its own job limit (max_concurrent_jobs)"
	}
	// NR-7: a dual-engine node's own slot split per engine (engine_ledger.go); only narrows (NIST AC-6).
	if why := laneSlotReasonLocked(n, model); why != "" {
		return why
	}
	if n.RatePerMin > 0 && r.jobTokensLocked(n, now) < 1 {
		return "node is at its own rate limit (rate_limit_per_min)"
	}
	// ADR-039 M2: a node that serves several upstreams says what it can take from this gateway (upstream_load.go).
	if why := upstreamReasonLocked(n); why != "" {
		return why
	}
	// ADR-039 M3c: a Dev-Orchestrator slot node gets no model work before its class is measured.
	if n.orchHold != "" {
		return n.orchHold
	}
	if !n.hasModel(model) {
		return "model not available on node"
	}
	// SECURITY: digest pinning against the operator catalog (CWE-494, CWE-345).
	return r.catalogReasonLocked(n, model)
}

// scored is one ranked candidate.
type scored struct {
	n     *Node
	f     fit
	why   Map     // score breakdown; nil unless the caller asked for an explanation (ADR-049 point 3)
	score float64 // total score, the sort key
}

// scoreLocked scores a node that fits. maxTPS is the fastest measured candidate speed and minStart the
// shortest measured start latency (0 = none measured). The score is a pure function of the registry state,
// so the same state always gives the same order (ties keep the registry's stable order).
// explain=false skips building the breakdown map (ADR-049 point 3: the hot path ranks every node per request and only
// the admin explain view and the job record read the map); the score is the same either way.
// Caller holds r.mu.
func (r *Registry) scoreLocked(n *Node, f fit, maxTPS, minStart float64, now float64, explain bool) (float64, Map) {
	affinity := 0.0
	if f.resident != nil {
		affinity = wAffinity
	}
	headroom := 0.0
	if f.total > 0 {
		headroom = wHeadroom * math.Max(0, math.Min(1, f.free/f.total))
	}
	queue := wQueue / float64(1+n.Inflight)
	speed := wSpeed / 2 // not measured yet: neutral
	// ADR-049 point 1: with GATEWAY_SPEED_SCORE=bandwidth both sides of the ratio are B_eff (runtime_routing.go).
	if sp := r.speedOfLocked(n); sp > 0 && maxTPS > 0 {
		speed = wSpeed * sp / maxTPS
	}
	health := wHealth * (1 - math.Min(1, n.sched.failRate))
	latency := wLatency / 2 // not measured yet: neutral
	start := effectiveStart(n.sched.startS, n.sched.startAt, minStart, now)
	if start > 0 && minStart > 0 {
		latency = wLatency * math.Max(minStart, startFloor) / math.Max(start, startFloor)
	}
	total := affinity + headroom + queue + speed + health + latency
	// Reputation (rank 9a, GATEWAY_REPUTATION=on): public nodes are ordered by their record, so a new one gets
	// little traffic until it has one (slow start). Other levels get the full weight: it never reorders them.
	reputation := 0.0
	if r.repCfg.On {
		reputation = wReputation * r.repScoreLocked(n, now)
		total += reputation
	}
	if !explain {
		return total, nil
	}
	why := Map{
		"node": n.Name, "cluster": n.Cluster, "state": r.stateLocked(n, now), "score": round2(total),
		"components": Map{"affinity": round2(affinity), "headroom": round2(headroom), "queue": round2(queue),
			"speed": round2(speed), "health": round2(health), "latency": round2(latency), "reputation": round2(reputation)},
		"resident": f.resident != nil, "device": f.device, "device_gb": round2(f.total), "free_after_gb": round2(f.free),
		"inflight": n.Inflight, "tokens_per_s": round2(n.sched.tps), "failure_rate": round2(n.sched.failRate),
		"start_s": round3(n.sched.startS), "start_s_effective": round3(start),
	}
	if r.rt.SpeedBandwidth {
		why["bandwidth_gb_s"] = round2(n.sched.beff)
	}
	if len(f.evict) > 0 {
		names := make([]string, 0, len(f.evict))
		for _, x := range f.evict {
			names = append(names, x.Name)
		}
		why["evicts"] = names
	}
	return total, why
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }

// minStartLocked is the shortest measured start latency of any online node: the reference the latency
// score is relative to, the same for planning and for the explanation stored with a job. 0 = none measured.
// Caller holds r.mu.
func (r *Registry) minStartLocked() float64 {
	m := 0.0
	for _, n := range r.Nodes {
		if r.online(n) && n.sched.startS > 0 && (m == 0 || n.sched.startS < m) {
			m = n.sched.startS
		}
	}
	return m
}

// maxTPSLocked is the fastest measured speed (tokens/s, or B_eff with GATEWAY_SPEED_SCORE=bandwidth) of any online
// node: the reference the speed
// score is relative to, the same for planning and for the explanation stored with a job.
// Caller holds r.mu.
func (r *Registry) maxTPSLocked() float64 {
	m := 0.0
	for _, n := range r.Nodes {
		if r.online(n) {
			m = math.Max(m, r.speedOfLocked(n))
		}
	}
	return m
}

// rankLocked filters, fits and scores every non-distributed node for model (need GB, plus kv
// GB of extra context memory). The result is ordered by tier (smallest capable tier first, as
// before) and then by score, highest first. Nodes below minTrust are left out first
// (trust.go). Caller holds r.mu.
//
// SECURITY: minTrust is a required argument, so no routing path can forget the trust filter
// (NIST AC-4, fail closed).
//
// h (may be nil) carries the request's opt-in runtime hints (runtime_routing.go): exact KV memory, prefix and context
// affinity bonuses, and tier spill. They change only scores and order, never which nodes pass the filters.
//
// explain=false (the per-request path) builds neither the score maps nor the excluded list (ADR-049 point 3); the order
// is identical.
func (r *Registry) rankLocked(model string, need, kv float64, minTrust Trust, h *routeHints, explain bool) (ranked []scored, excluded []Map) {
	now := r.clock()
	order := r.TierIndex()
	maxTPS, minStart := r.maxTPSLocked(), r.minStartLocked()
	type pending struct {
		n *Node
		f fit
	}
	var ok []pending
	// ADR-048 D2 (GATEWAY_KV_EXACT=on): the model's reported KV bytes per token replace the ratio estimate.
	if h != nil && r.rt.KVExact {
		kv = r.exactKVGB(r.modelKVLocked(model), h.ctx, kv)
	}
	for _, n := range r.Nodes {
		if n.Cluster == "distributed" {
			continue
		}
		reason := ""
		if !n.Trust().Meets(minTrust) {
			reason = "below trust"
			if explain {
				reason = "node trust " + n.Trust().String() + " is below " + minTrust.String()
			}
		} else {
			reason = r.excludeReason(n, model, now)
		}
		var f fit
		if reason == "" {
			if f = r.fitLocked(n, model, need, kv, now); !f.ok {
				reason = f.reason
			}
		}
		if reason != "" {
			if explain {
				excluded = append(excluded, Map{"node": n.Name, "cluster": n.Cluster, "trust": n.Trust().String(), "reason": reason})
			}
			continue
		}
		ok = append(ok, pending{n, f})
	}
	for _, p := range ok {
		s, why := r.scoreLocked(p.n, p.f, maxTPS, minStart, now, explain)
		if pb, cb := r.runtimeBonusLocked(p.n, model, h, now); pb+cb > 0 {
			s += pb + cb
			if why != nil {
				comps, _ := why["components"].(Map)
				comps["prefix"], comps["ctx"] = round2(pb), round2(cb)
				why["score"] = round2(s)
			}
		}
		if why != nil {
			why["trust"] = p.n.Trust().String()
		}
		ranked = append(ranked, scored{n: p.n, f: p.f, why: why, score: s})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		// ADR-039 M3d: standby-list nodes of a Dev-Orchestrator take overflow work only, after every slot holder.
		if a.n.orchOverflow != b.n.orchOverflow {
			return !a.n.orchOverflow
		}
		if order[a.n.Cluster] != order[b.n.Cluster] {
			return order[a.n.Cluster] < order[b.n.Cluster]
		}
		if a.score != b.score {
			return a.score > b.score
		}
		return a.n.Name < b.n.Name // deterministic order for equal scores
	})
	ranked = r.spillLocked(ranked, order) // ADR-049: GATEWAY_TIER_SPILL_SEC > 0 only
	sort.SliceStable(excluded, func(i, j int) bool { return excluded[i]["node"].(string) < excluded[j]["node"].(string) })
	return ranked, excluded
}

// Candidates returns the nodes at or above minTrust that can serve model now, best first
// (tier, then score), for a request within the default context.
func (r *Registry) Candidates(model string, need float64, minTrust Trust) []*Node {
	return r.CandidatesKV(model, need, 0, minTrust)
}

// CandidatesKV is Candidates for a request that also needs kv GB of extra context memory
// (KVExtraGB). minTrust is required here too (NIST AC-4).
func (r *Registry) CandidatesKV(model string, need, kv float64, minTrust Trust) []*Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	ranked, _ := r.rankLocked(model, need, kv, minTrust, nil, false)
	out := make([]*Node, 0, len(ranked))
	for _, s := range ranked {
		out = append(out, s.n)
	}
	return out
}

// Saturated lists the nodes that would take a request for model at minTrust but are at a capacity limit right now:
// GATEWAY_NODE_MAX_INFLIGHT, the node's own job or rate limit, or (ADR-039 M2) no free slot for this gateway or standby
// for another upstream, while its state, trust and models all pass. Not
// ranked. Used only by the bounded failover wait after a node fault (failover_wait.go), to tell "wait a moment" from
// "no other node can serve this".
// SECURITY: minTrust is required, as for Candidates (NIST AC-4); distributed-cluster nodes are left out, as there.
func (r *Registry) Saturated(model string, minTrust Trust) []*Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	var out []*Node
	for _, n := range r.Nodes {
		if n.Cluster == "distributed" || !n.Trust().Meets(minTrust) || !n.hasModel(model) {
			continue
		}
		switch r.stateLocked(n, now) {
		case StateOffline, StateQuarantined, StateDraining:
			continue
		}
		if (r.sched.MaxInflight > 0 && n.Inflight >= r.sched.MaxInflight) ||
			(n.JobLimit > 0 && n.Inflight >= n.JobLimit) ||
			laneSlotReasonLocked(n, model) != "" || // NR-7: its engine's slots are full, may free up
			(n.RatePerMin > 0 && r.jobTokensLocked(n, now) < 1) ||
			upstreamReasonLocked(n) != "" { // ADR-039 M2: full or on standby for now, may free up
			out = append(out, n)
		}
	}
	return out
}

// Explain is the admin view of one scheduling decision for a request that needs minTrust:
// every candidate with its score breakdown, in routing order, and every node that was left
// out with the reason (a node below the level says so).
func (r *Registry) Explain(model string, need float64, minTrust Trust) Map {
	return r.ExplainKV(model, need, 0, minTrust)
}

// ExplainKV is Explain for a request that also needs kv GB of extra context memory.
func (r *Registry) ExplainKV(model string, need, kv float64, minTrust Trust) Map {
	r.mu.Lock()
	defer r.mu.Unlock()
	ranked, excluded := r.rankLocked(model, need, kv, minTrust, nil, true)
	cands := make([]Map, 0, len(ranked))
	for _, s := range ranked {
		cands = append(cands, s.why)
	}
	if excluded == nil {
		excluded = []Map{}
	}
	return Map{"model": model, "need_gb": round2(need), "context_gb": round2(kv), "trust": minTrust.String(), "candidates": cands, "excluded": excluded,
		"weights": Map{"affinity": wAffinity, "headroom": wHeadroom, "queue": wQueue, "speed": wSpeed, "health": wHealth, "latency": wLatency},
		"order":   "tier (smallest capable first), then score (highest first)"}
}

// Distributed returns the online "distributed" (sharded) nodes at or above minTrust that list
// model, least loaded first. They do their own memory planning, so no per-device accounting
// applies. SECURITY: the same required trust filter as Candidates (NIST AC-4).
func (r *Registry) Distributed(model string, minTrust Trust) []*Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	out := []*Node{}
	for _, n := range r.Nodes {
		if n.Cluster != "distributed" || !n.Trust().Meets(minTrust) || r.excludeReason(n, model, now) != "" {
			continue
		}
		out = append(out, n)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Inflight != out[j].Inflight {
			return out[i].Inflight < out[j].Inflight
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Acquire reserves n for one request of model (need GB) within the default context.
func (r *Registry) Acquire(n *Node, model string, need float64) (*NodeLease, bool) {
	return r.AcquireKV(n, model, need, 0)
}

// AcquireKV reserves n for one request of model (need GB) that also needs kv GB of extra
// context memory (KVExtraGB). It re-checks state and fit under the lock, so a node that
// filled up after planning is refused (ok == false) instead of being over-allocated. Evicted
// idle residents are returned through the unload hook.
//
// SECURITY: the check and the reservation happen in one critical section (CWE-362, CWE-770);
// the context memory is held on the model's device until Release (CWE-400). On a node that
// several replicas share (GATEWAY_REDIS_URL, HTTP-registered), the request must also get a
// memory reservation in Redis for that device, so replicas cannot together promise a GPU
// more than it has; if Redis says the device is full, the node is refused. If Redis cannot
// answer, this replica's ledger alone decides (fail safe, like the shared rate limits). The
// network call runs without the lock, and the fit is checked again after it.
func (r *Registry) AcquireKV(n *Node, model string, need, kv float64) (*NodeLease, bool) {
	r.mu.Lock()
	now := r.clock()
	// SECURITY: the node must still be the registered one (it may have left or re-registered since planning, which
	// with GATEWAY_ROUTE_SNAPSHOT=on can be up to GATEWAY_ROUTE_SNAPSHOT_MS ago; CWE-367).
	if r.Nodes[n.ID] != n || r.excludeReason(n, model, now) != "" {
		r.mu.Unlock()
		return nil, false
	}
	if n.Cluster == "distributed" || n.fedMember != "" {
		n.Inflight++
		r.mu.Unlock()
		return &NodeLease{n: n, start: now, Why: Map{"node": n.Name, "cluster": n.Cluster, "inflight": n.Inflight - 1}}, true
	}
	f := r.fitLocked(n, model, need, kv, now)
	if !f.ok {
		r.mu.Unlock()
		return nil, false
	}
	var shared *Lease
	// PRC-B-16: with GATEWAY_RELAY_SHARED_VRAM an attached node (its home replica's entry and every relayed entry of it
	// elsewhere) reserves in Redis under its peer id, so replicas cannot together over-commit its GPU (CWE-770).
	sharedAttached := n.Attached && r.attachedVRAM && peerIDRe.MatchString(n.attachPeer)
	if s := r.shared; s != nil && !n.IsStatic && (!n.Attached || sharedAttached) {
		vramID := n.ID
		if sharedAttached {
			vramID = "peer:" + n.attachPeer
		}
		modelGB := need
		if f.resident != nil {
			modelGB = f.resident.GB
		}
		dev, size := f.device, f.total
		r.mu.Unlock()
		l, ok, err := s.AcquireVRAM(vramID, dev, model, modelGB, kv, size)
		r.mu.Lock()
		switch {
		case err != nil:
			// SECURITY: fail safe, the same rule as the shared rate limits (shared.go): while
			// Redis cannot answer, this replica's own ledger still limits the node (per
			// replica, never unaccounted), so routing keeps working on the last good view.
			// The error is logged at most every sharedWarnEvery, without request data (CWE-532).
			r.sharedUnavailable++
			if t := r.clock(); t-r.sharedWarnAt >= sharedWarnEvery {
				r.sharedWarnAt = t
				log.Printf("gateway: shared memory reservations unavailable (%s); using this replica's ledger only", sanitizeRedisErr(err))
			}
		case !ok:
			r.sharedNoRoom++
			r.mu.Unlock()
			return nil, false
		}
		// The registry may have changed while Redis answered: re-check state and fit, and
		// give the reservation back if the request no longer lands on the same device.
		now = r.clock()
		if r.Nodes[n.ID] == n && r.excludeReason(n, model, now) == "" {
			f = r.fitLocked(n, model, need, kv, now)
		} else {
			f = fit{}
		}
		if !f.ok || f.device != dev {
			r.mu.Unlock()
			l.Release()
			return nil, false
		}
		shared = l
	}
	_, why := r.scoreLocked(n, f, r.maxTPSLocked(), r.minStartLocked(), now, true)
	var evicted []resident
	for _, x := range f.evict {
		evicted = append(evicted, *x)
		r.dropResidentLocked(n, x)
	}
	res := f.resident
	if res == nil {
		res = &resident{Name: model, GB: need, Device: f.device}
		if len(n.sched.residents) < maxResidents {
			n.sched.residents = append(n.sched.residents, res)
		}
	}
	res.Refs++
	res.KVGB += kv
	res.LastUsed = now
	n.Inflight++
	bucket := laneAcquireLocked(n, model) // NR-7 per-engine count (engine_ledger.go)
	r.demand.addLocked(bucket, now)
	r.takeJobTokenLocked(n, now)
	hook := r.onUnload
	r.mu.Unlock()
	if hook != nil {
		for _, x := range evicted {
			hook(n, x)
		}
	}
	return &NodeLease{n: n, res: res, kv: kv, start: now, Why: why, shared: shared, bucket: bucket}, true
}

// Release ends a lease and records what happened. Safe to call once per lease; extra calls
// are ignored so a defer plus an early release cannot double-count.
func (r *Registry) Release(l *NodeLease, o Outcome) {
	if l == nil {
		return
	}
	// The shared memory reservation goes first, without the lock (network I/O). Lease.Release
	// is idempotent, so a second Release of the same lease is still harmless.
	l.shared.Release()
	r.mu.Lock()
	defer r.mu.Unlock()
	if l.released {
		return
	}
	l.released = true
	n, now := l.n, r.clock()
	n.Inflight--
	laneReleaseLocked(n, l.bucket) // NR-7
	if l.res != nil {
		l.res.Refs--
		// The request's context memory is free again (never below 0, even if the resident was
		// re-created by a node report while the request ran).
		l.res.KVGB = math.Max(0, l.res.KVGB-l.kv)
		if l.res.Refs <= 0 {
			l.res.KVGB = 0
		}
		l.res.LastUsed = now
	}
	if o.Fault {
		r.faultLocked(n, now)
		return
	}
	if o.Busy {
		// Not a failure in a row (n.Failures is left alone) and not a success either.
		n.sched.failRate = (1-ewmaAlpha)*n.sched.failRate + ewmaAlpha
		r.busyRefusals++
		// The node's own bucket is empty even if this replica's mirror is not (another client of the node, or a
		// restart): start the mirror from empty, so no further job is sent until it would refill.
		if n.RatePerMin > 0 {
			r.jobTokensLocked(n, now)
			n.sched.jobTokens = 0
		}
		return
	}
	n.sched.failRate *= 1 - ewmaAlpha
	n.sched.served++
	// Tier spill (runtime_routing.go): average wall time of a completed job, bounded like start latency (CWE-20).
	if d := now - l.start; d > 0 && d <= maxStartSeconds*10 {
		if n.sched.jobS == 0 {
			n.sched.jobS = d
		} else {
			n.sched.jobS = (1-ewmaAlpha)*n.sched.jobS + ewmaAlpha*d
		}
	}
	n.Failures = 0 // quarantine counts failures in a row
	// Reputation (rank 9a): a completed request.
	r.repEventLocked(n, 1, 0, "", false, now)
	secs := o.GenSeconds
	if secs <= 0 {
		secs = now - l.start
	}
	if o.Tokens > 0 && secs > 0.01 {
		tps := float64(o.Tokens) / secs
		if n.sched.tps == 0 {
			n.sched.tps = tps
		} else {
			n.sched.tps = (1-ewmaAlpha)*n.sched.tps + ewmaAlpha*tps
		}
		if l.res != nil {
			fitObserveLocked(n, l.res.Name, tps) // NR-15: per-model measurement (fit_routing.go)
		}
		observeBandwidthLocked(n, l.res, tps) // ADR-049 B_eff (runtime_routing.go); only read when switched on

	}
	start := o.StartSeconds
	if start <= 0 && o.GenSeconds > 0 {
		start = (now - l.start) - o.GenSeconds
	}
	// SECURITY: GenSeconds comes from the node; a start outside (0, maxStartSeconds] is not recorded, so a node
	// cannot buy itself a better place with impossible timings (CWE-20). The gateway's own measurement of a
	// stream's first chunk is used as it is.
	if start > 0 && start <= maxStartSeconds {
		if n.sched.startS == 0 {
			n.sched.startS = start
		} else {
			// The average builds on the faded value, so a node probed again after a slow spell starts from
			// where the score already put it.
			n.sched.startS = (1-ewmaAlpha)*effectiveStart(n.sched.startS, n.sched.startAt, r.minStartLocked(), now) + ewmaAlpha*start
		}
		n.sched.startAt = now
	}
}

// effectiveStart is a node's start latency for scoring: the measured average s, with the part above the quickest
// node's (minStart) faded by the time since the newest sample (at), with half-life startHalfLife. s itself is
// returned when nothing is measured, when the node is already the quickest, or when no time has passed.
func effectiveStart(s, at, minStart, now float64) float64 {
	if s <= 0 || minStart <= 0 || s <= minStart || at <= 0 || now <= at {
		return s
	}
	return minStart + (s-minStart)*math.Exp2(-(now-at)/startHalfLife)
}

// jobTokensLocked refills and returns the mirror of n's job bucket (n.RatePerMin > 0). Caller holds r.mu.
func (r *Registry) jobTokensLocked(n *Node, now float64) float64 {
	s := &n.sched
	if r.frozen {
		// ADR-051 R-2: a snapshot is shared by concurrent rankers, so it computes the refill without storing it.
		t, at := s.jobTokens, s.jobTokensAt
		if at == 0 {
			t, at = n.RatePerMin, now
		}
		if dt := now - at; dt > 0 {
			t = math.Min(n.RatePerMin, t+dt*n.RatePerMin/60)
		}
		return t
	}
	if s.jobTokensAt == 0 {
		s.jobTokens, s.jobTokensAt = n.RatePerMin, now // a new node starts full, as the node's own bucket does
	}
	if dt := now - s.jobTokensAt; dt > 0 {
		s.jobTokens = math.Min(n.RatePerMin, s.jobTokens+dt*n.RatePerMin/60)
	}
	s.jobTokensAt = now
	return s.jobTokens
}

// takeJobTokenLocked uses one token of n's job bucket mirror for a job just sent. Caller holds r.mu.
func (r *Registry) takeJobTokenLocked(n *Node, now float64) {
	if n.RatePerMin > 0 && r.jobTokensLocked(n, now) >= 1 {
		n.sched.jobTokens--
	}
}

// maxStartSeconds bounds a recorded start latency (a job's own timeout is far below it).
const maxStartSeconds = 600.0

// faultLocked records a node failure; failureThreshold in a row quarantine it. Caller holds r.mu.
func (r *Registry) faultLocked(n *Node, now float64) {
	r.repEventLocked(n, 0, repFault, "", false, now) // reputation (rank 9a): a failed request
	n.Failures++
	n.sched.failRate = (1-ewmaAlpha)*n.sched.failRate + ewmaAlpha
	if n.Failures >= failureThreshold {
		// SECURITY: fail-safe isolation of a misbehaving node (NIST SI-17). A heartbeat does not
		// lift it early: a node that answers heartbeats but fails requests stays out.
		n.sched.quarantinedUntil = now + math.Max(r.sched.QuarantineSec, 1)
		n.Failures = 0
		r.quarantines++
	}
}

// AddFailure records a failure outside a lease (kept for callers without one).
func (r *Registry) AddFailure(n *Node) { r.mu.Lock(); r.faultLocked(n, r.clock()); r.mu.Unlock() }

// dropResidentLocked removes x from n's residents. Caller holds r.mu.
func (r *Registry) dropResidentLocked(n *Node, x *resident) {
	out := n.sched.residents[:0]
	for _, y := range n.sched.residents {
		if y != x {
			out = append(out, y)
		}
	}
	n.sched.residents = out
}

// LoadedModel is one model a node reports as loaded (NODE-SPEC capabilities loaded[]).
type LoadedModel struct {
	Name, Digest string
	GB           float64 // reported VRAM; 0 = estimate with ModelVRAMGB
	Ctx          int     // loaded context (node-reported, clamped); 0 = unknown
	KVBPT        int64   // KV-cache bytes per token (node-reported, clamped); 0 = unknown
}

// SetLoaded reconciles n's residents with what the node reports as loaded. Reported models
// the gateway did not know are added (idle, last used now); known ones keep their refs and
// idle time; models the node no longer reports are dropped unless a request is using them.
// est sizes models whose report has no VRAM figure.
func (r *Registry) SetLoaded(n *Node, loaded []LoadedModel, est func(string) float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	reported := map[string]LoadedModel{}
	for _, m := range loaded {
		if m.Name != "" && len(reported) < maxResidents {
			reported[modelKey(m.Name)] = m
		}
	}
	keep := n.sched.residents[:0]
	seen := map[string]bool{}
	for _, x := range n.sched.residents {
		k := modelKey(x.Name)
		m, still := reported[k]
		switch {
		case still:
			x.Reported, x.Digest = true, m.Digest
			x.Ctx, x.KVBPT = m.Ctx, m.KVBPT
			if m.GB > 0 {
				x.GB = m.GB
			}
			if x.unloadingUntil > 0 && x.unloadingUntil <= now {
				// The unload did not happen (refused by node policy, or lost): normal resident again.
				x.unloadingUntil, x.LastUsed = 0, now
			}
		case x.Refs > 0:
			// In use right now: the report is older than our reservation; keep it.
		default:
			continue // unloaded on the node (or by Ollama): free its memory
		}
		seen[k] = true
		keep = append(keep, x)
	}
	n.sched.residents = keep
	names := make([]string, 0, len(reported))
	for k := range reported {
		names = append(names, k)
	}
	sort.Strings(names) // deterministic device placement
	for _, k := range names {
		if seen[k] || len(n.sched.residents) >= maxResidents {
			continue
		}
		m := reported[k]
		gb := m.GB
		if gb <= 0 {
			gb = est(m.Name)
		}
		// Place on the device with the most free memory (the node did not say which one).
		devs, dev, bestFree := n.devices(), 0, math.Inf(-1)
		for d, size := range devs {
			if free := size - r.usedOn(n, d); free > bestFree {
				dev, bestFree = d, free
			}
		}
		n.sched.residents = append(n.sched.residents, &resident{Name: m.Name, Digest: m.Digest, GB: gb, Device: dev, LastUsed: now, Reported: true,
			Ctx: m.Ctx, KVBPT: m.KVBPT})
	}
}

// SweepIdle applies the idle-TTL unload policy. A resident idle longer than
// GATEWAY_MODEL_IDLE_TTL_SEC is released from the gateway's accounting; for an attached node the
// unload hook also sends it a signed unload_model command. A node's last loaded model is kept,
// because NODE-SPEC nodes auto-load a model when none is loaded and would only load it again.
// Returns the number of models released.
func (r *Registry) SweepIdle() int {
	if r.sched.IdleTTLSec <= 0 {
		return 0
	}
	type unload struct {
		n *Node
		x resident
	}
	var todo []unload
	r.mu.Lock()
	now := r.clock()
	grace := math.Max(r.timeout*2, 10)
	for _, n := range r.Nodes {
		if n.relayHome != "" {
			continue // a relayed node's residents are its home replica's to unload (shared_relay.go)
		}
		// Oldest first, so on a node that keeps its last model, the most recently used one stays.
		idle := append([]*resident{}, n.sched.residents...)
		sort.SliceStable(idle, func(i, j int) bool { return idle[i].LastUsed < idle[j].LastUsed })
		for _, x := range idle {
			if x.Refs > 0 || x.unloadingUntil > 0 || now-x.LastUsed <= r.sched.IdleTTLSec {
				continue
			}
			if x.Reported && n.Attached {
				live := 0
				for _, y := range n.sched.residents {
					if y.unloadingUntil == 0 {
						live++
					}
				}
				if live <= 1 {
					continue // keep the node's last model warm
				}
				x.unloadingUntil = now + grace
				todo = append(todo, unload{n, *x})
				continue
			}
			r.dropResidentLocked(n, x)
			todo = append(todo, unload{n, *x})
		}
	}
	r.unloads += uint64(len(todo))
	hook := r.onUnload
	r.mu.Unlock()
	if hook != nil {
		for _, u := range todo {
			hook(u.n, u.x)
		}
	}
	return len(todo)
}

// SetAdminState sets an operator override for the node called name: StateDraining,
// StateQuarantined, or StateReady (clears the override and any automatic quarantine).
// Overrides are kept by name so they survive a node re-registering. found is false when no
// node has that name, the state is not allowed, or maxAdminStates overrides are stored.
//
// With shared state (GATEWAY_REDIS_URL) the change is written to Redis first and every
// replica applies it on its next refresh (shared_sched.go); err is set when Redis cannot
// store it, and then nothing changed anywhere (the route answers 503).
//
// Precondition: the caller is an authenticated admin (checked in server.go, NIST AC-3).
func (r *Registry) SetAdminState(name, state string) (found bool, err error) {
	if state != StateReady && state != StateDraining && state != StateQuarantined {
		return false, nil
	}
	r.mu.Lock()
	s := r.shared
	if s == nil {
		defer r.mu.Unlock()
		return r.setAdminLocked(name, state, 0), nil
	}
	known := r.knownNameLocked(name)
	r.mu.Unlock()
	if !known {
		return false, nil
	}
	// SECURITY: Redis first, so every replica gets the change or none does (CWE-636). The
	// network call runs without the lock.
	at, ok, err := s.SetAdminState(name, state)
	if err != nil || !ok {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setAdminLocked(name, state, at), nil
}

// knownNameLocked reports whether a node called name is in the registry. Caller holds r.mu.
func (r *Registry) knownNameLocked(name string) bool {
	for _, n := range r.Nodes {
		if n.Name == name {
			return true
		}
	}
	return false
}

// setAdminLocked applies an operator state on this replica. at is the Redis time of the
// change in shared mode (0 otherwise). Caller holds r.mu.
func (r *Registry) setAdminLocked(name, state string, at int64) bool {
	if !r.knownNameLocked(name) {
		return false
	}
	r.adminGen++
	switch state {
	case StateReady:
		for _, n := range r.Nodes {
			if n.Name == name {
				n.sched.quarantinedUntil, n.Failures = 0, 0
			}
		}
		r.repClearLocked(name) // reputation (rank 9a): the node starts again from the prior
		delete(r.admin, name)
		if r.adminCleared != nil && at > 0 {
			r.adminCleared[name] = max(r.adminCleared[name], at)
		}
	default:
		// SECURITY: bounded (CWE-770); in shared mode Redis enforces the same cap.
		if _, has := r.admin[name]; !has && len(r.admin) >= maxAdminStates {
			return false
		}
		r.admin[name] = state
	}
	return true
}

// AdminStateOf returns the operator override of a node name ("draining" or "quarantined"), or "" when none is set
// (shown in GET /v1/admin/nodes/attached).
func (r *Registry) AdminStateOf(name string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.admin[name]
}

// SetProvisioning adjusts n's count of model loads in progress (provisioning code calls it
// with +1 before sending load_model and -1 when the node answers).
func (r *Registry) SetProvisioning(n *Node, d int) {
	r.mu.Lock()
	n.sched.provisioning = max(0, n.sched.provisioning+d)
	r.mu.Unlock()
}

// schedStatusLocked is the scheduler part of one node's /v1/status entry. Caller holds r.mu.
func (r *Registry) schedStatusLocked(n *Node) Map {
	now := r.clock()
	devs := n.devices()
	dl := make([]Map, 0, len(devs))
	for d, size := range devs {
		dl = append(dl, Map{"index": d, "total_gb": round2(size), "reserved_gb": round2(r.usedOn(n, d)),
			"free_gb": round2(math.Max(0, size-r.usedOn(n, d)))})
	}
	rl := make([]Map, 0, len(n.sched.residents))
	for _, x := range n.sched.residents {
		e := Map{"model": x.Name, "gb": round2(x.GB), "device": x.Device, "in_use": x.Refs,
			"idle_s": round2(math.Max(0, now-x.LastUsed))}
		if x.Digest != "" {
			e["digest"] = x.Digest
		}
		if x.KVGB > 0 {
			e["context_gb"] = round2(x.KVGB) // extra KV cache held by running long-context requests
		}
		if x.unloadingUntil > now {
			e["unloading"] = true
		}
		rl = append(rl, e)
	}
	out := Map{"state": r.stateLocked(n, now), "devices": dl, "resident_models": rl,
		"tokens_per_s": round2(n.sched.tps), "failure_rate": round2(n.sched.failRate), "served": n.sched.served}
	if a := r.admin[n.Name]; a != "" {
		out["admin_state"] = a
	}
	// SECURITY: /v1/status needs the admin key, so scores are seen by admins only (CWE-359).
	if rs := r.repStatusLocked(n, now); rs != nil {
		out["reputation"] = rs
	}
	if ls := laneStatusLocked(n); ls != nil {
		out["engine_ledger"] = ls // NR-7: per-engine slots, in-flight requests and resident memory
	}
	if up := upstreamStatusLocked(n); up != nil {
		out["upstream"] = up // ADR-039 M2: what the node reports it can take from this gateway
	}
	if n.sched.quarantinedUntil > now {
		out["quarantined_for_s"] = math.Ceil(n.sched.quarantinedUntil - now)
	}
	return out
}

// writeSchedulerMetrics adds the scheduler's gauges and counters to /metrics. Labels are a
// fixed set (the six states), never node names, model names or ids: bounded cardinality
// (CWE-400) and no topology in a scrape (CWE-200).
func (g *Gateway) writeSchedulerMetrics(b *strings.Builder, family func(name, typ, help string)) {
	r := g.Reg
	byState := map[string]int{}
	total, reserved := 0.0, 0.0
	r.mu.Lock()
	now := r.clock()
	for _, n := range r.Nodes {
		st := r.stateLocked(n, now)
		byState[st]++
		if st == StateOffline || n.Cluster == "distributed" {
			continue
		}
		for d, size := range n.devices() {
			total += size
			reserved += math.Min(size, r.usedOn(n, d))
		}
	}
	quarantines, unloads, busy, repQ := r.quarantines, r.unloads, r.busyRefusals, r.repQuarantines
	noRoom, unavailable, sharedMode := r.sharedNoRoom, r.sharedUnavailable, r.shared != nil
	r.mu.Unlock()
	family("p2p_gateway_scheduler_nodes", "gauge", "Nodes known to this replica, by scheduler state.")
	for _, st := range []string{StateReady, StateBusy, StateProvisioning, StateDraining, StateQuarantined, StateOffline} {
		fmt.Fprintf(b, "p2p_gateway_scheduler_nodes{state=%q} %d\n", st, byState[st])
	}
	family("p2p_gateway_scheduler_device_memory_gb", "gauge", "Device memory of online nodes, total and held by resident or reserved models (per-device sums; a model never spans devices).")
	fmt.Fprintf(b, "p2p_gateway_scheduler_device_memory_gb{kind=\"total\"} %s\n", formatFloat(round2(total)))
	fmt.Fprintf(b, "p2p_gateway_scheduler_device_memory_gb{kind=\"reserved\"} %s\n", formatFloat(round2(reserved)))
	family("p2p_gateway_scheduler_quarantines_total", "counter", "Times a node was quarantined after repeated failures.")
	fmt.Fprintf(b, "p2p_gateway_scheduler_quarantines_total %d\n", quarantines)
	family("p2p_gateway_reputation_quarantines_total", "counter", "Public nodes quarantined by reputation (GATEWAY_REPUTATION, low score or a failed check).")
	fmt.Fprintf(b, "p2p_gateway_reputation_quarantines_total %d\n", repQ)
	if oc := g.checks; oc != nil {
		family("p2p_gateway_output_checks_total", "counter", "Checks of public nodes' output (canary: known answer; duplicate: the same request on a trusted node), sent and failed.")
		fmt.Fprintf(b, "p2p_gateway_output_checks_total{kind=\"canary\",result=\"sent\"} %d\n", oc.canariesSent.Load())
		fmt.Fprintf(b, "p2p_gateway_output_checks_total{kind=\"canary\",result=\"mismatch\"} %d\n", oc.canaryMismatches.Load())
		fmt.Fprintf(b, "p2p_gateway_output_checks_total{kind=\"duplicate\",result=\"sent\"} %d\n", oc.duplicatesSent.Load())
		fmt.Fprintf(b, "p2p_gateway_output_checks_total{kind=\"duplicate\",result=\"mismatch\"} %d\n", oc.duplicateMismatches.Load())
	}
	family("p2p_gateway_scheduler_busy_refusals_total", "counter", "Jobs a node refused because it was full (queue, concurrency or rate limit); never a fault.")
	fmt.Fprintf(b, "p2p_gateway_scheduler_busy_refusals_total %d\n", busy)
	family("p2p_gateway_scheduler_idle_unloads_total", "counter", "Models released by the idle-TTL policy (attached nodes were sent unload_model).")
	fmt.Fprintf(b, "p2p_gateway_scheduler_idle_unloads_total %d\n", unloads)
	prov := 0
	if g.provisioner != nil {
		g.provisioner.mu.Lock()
		prov = len(g.provisioner.pending)
		g.provisioner.mu.Unlock()
	}
	family("p2p_gateway_model_provisioning", "gauge", "Signed load_model commands in progress (model catalog auto-provisioning).")
	fmt.Fprintf(b, "p2p_gateway_model_provisioning %d\n", prov)
	if sharedMode {
		// Shared memory reservations (shared_sched.go); fixed labels only, no node names (CWE-200).
		family("p2p_gateway_scheduler_shared_reservations_total", "counter", "Shared-node placements refused because the device is full across replicas (no_room), or made on this replica's ledger alone because Redis could not answer (unavailable).")
		fmt.Fprintf(b, "p2p_gateway_scheduler_shared_reservations_total{result=\"no_room\"} %d\n", noRoom)
		fmt.Fprintf(b, "p2p_gateway_scheduler_shared_reservations_total{result=\"unavailable\"} %d\n", unavailable)
	}
}
