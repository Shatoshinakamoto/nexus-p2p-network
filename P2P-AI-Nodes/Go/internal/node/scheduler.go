package node

// Upstream scheduler (ADR-039 phase M1a, docs/features/multi-upstream-dev-orchestrators-plan.md section 2).
//
// Purpose: one node may serve several upstreams (gateways and, later, Dev-Orchestrators). Every upstream's jobs pass
// through this scheduler in front of the one executor, so adding upstreams never adds capacity. Two modes:
//
//   - main-first (default, choice O3): the first upstream ("main") always comes first. The others are standby: their
//     jobs start only while main has nothing queued and has sent nothing for main_idle_s, or while main is offline,
//     and reserve_for_main slots stay free for main.
//   - parallel: every upstream gets a weighted fair share, ceil(max_concurrent_jobs * weight / total weight), and may
//     use more only while no other upstream has jobs waiting.
//
// Each upstream has a small queue (queue_depth jobs, each waiting at most queue_wait_s). A job that cannot start and
// cannot queue is refused at once with resource_exhausted, so the upstream sends it elsewhere. Running jobs are never
// stopped to make room. With a single upstream the queue is off (depth 0): behaviour is exactly the pre-M1 executor
// (refuse at once when full), so existing single-gateway nodes see no change.
//
// Inputs: upstream ids from the node's own configuration (never from a command), job ids from verified commands.
// Trust boundary: the upstreams are remote gateways; nothing they send can raise the limits here.
//
// Security: one global cap for all upstreams, bounded per-upstream queues, a wait limit and immediate refusal when
// full defend against overload by one or several upstreams (NIST SC-5; CWE-400, CWE-770). The model-load guard keeps
// a standby upstream from making the backend swap models while main is busy (CWE-400). Standard library only.

import (
	"sync"
	"time"
)

// Upstream modes (config upstream_mode).
const (
	UpstreamMainFirst = "main-first"
	UpstreamParallel  = "parallel"
)

// Hard ranges for the scheduler settings (config validation, NODE-SPEC 10).
const (
	MaxUpstreamsCap   = 8
	MaxQueueDepth     = 16
	MaxQueueWaitS     = 300
	MaxMainIdleS      = 3600
	MaxUpstreamWeight = 100
)

// SchedPolicy is the scheduler's part of the node config.
type SchedPolicy struct {
	Mode           string
	MaxConcurrent  int
	QueueDepth     int
	QueueWait      time.Duration
	MainIdle       time.Duration
	ReserveForMain int
}

// schedWaiter is one queued job. start runs it; expire tells the upstream it could not start in time.
type schedWaiter struct {
	up, job string
	start   func()
	expire  func()
	timer   *time.Timer
}

// Scheduler admits jobs from several upstreams into one shared set of slots.
//
// All methods are safe for concurrent use. start and expire callbacks are always called without the lock held and
// from their own goroutine, so a callback may call back into the scheduler.
type Scheduler struct {
	mu       sync.Mutex
	pol      SchedPolicy
	reserve  int            // reserve_for_main as set, for setCap
	order    []string       // upstream ids; order[0] is main in main-first mode
	weight   map[string]int // parallel weights (>= 1)
	online   map[string]bool
	running  map[string]int
	total    int
	queues   map[string][]*schedWaiter
	lastMain time.Time // last time main sent a job (admitted, queued or refused)
	rr       int       // parallel round-robin cursor
	now      func() time.Time
	closed   bool
	// OnFree, when set before the first job, is called (never under s.mu) with an upstream that had no slot until a
	// job of another upstream ended, so its gateway can be told at once and not at the next heartbeat (slot_update.go).
	OnFree func(up string)
}

// NewScheduler builds a scheduler for the given upstreams (at least one; the first is main). weights may be nil
// (all 1). The policy is assumed validated (validateUpstreamPolicy); values are clamped again here so a bad caller
// cannot lift the cap (defence in depth, CWE-770).
func NewScheduler(pol SchedPolicy, upstreams []string, weights map[string]int) *Scheduler {
	// 0 slots refuses every job (config validation requires >= 1; tests use 0).
	pol.MaxConcurrent = max(0, pol.MaxConcurrent)
	if pol.Mode != UpstreamParallel {
		pol.Mode = UpstreamMainFirst
	}
	if len(upstreams) <= 1 {
		// One upstream: no queue, exactly the pre-M1 behaviour (refuse at once when full).
		pol.QueueDepth = 0
		pol.ReserveForMain = 0
	}
	pol.QueueDepth = max(0, min(pol.QueueDepth, MaxQueueDepth))
	// SECURITY: the reserve can never take every slot from standby upstreams' view of the cap below zero, nor
	// exceed cap-1 (so standby work is possible at all when cap >= 2).
	pol.ReserveForMain = max(0, min(pol.ReserveForMain, pol.MaxConcurrent-1))
	s := &Scheduler{pol: pol, reserve: pol.ReserveForMain, weight: map[string]int{}, online: map[string]bool{}, running: map[string]int{},
		queues: map[string][]*schedWaiter{}, now: time.Now}
	for _, u := range upstreams {
		if _, dup := s.weight[u]; dup {
			continue
		}
		s.order = append(s.order, u)
		w := weights[u]
		s.weight[u] = max(1, min(w, MaxUpstreamWeight))
		s.online[u] = true
	}
	return s
}

// Main is the main upstream's id.
func (s *Scheduler) Main() string { return s.order[0] }

// known reports whether up is one of the configured upstreams. Caller holds s.mu.
func (s *Scheduler) known(up string) bool { _, ok := s.weight[up]; return ok }

// mainIdle reports whether main lets standby work start: main is offline, or has nothing queued and sent nothing
// for MainIdle. Caller holds s.mu.
func (s *Scheduler) mainIdle() bool {
	m := s.order[0]
	if !s.online[m] {
		return true
	}
	return len(s.queues[m]) == 0 && s.now().Sub(s.lastMain) >= s.pol.MainIdle
}

// share is an upstream's fair share of the slots in parallel mode. Caller holds s.mu.
func (s *Scheduler) share(up string) int {
	tw := 0
	for _, u := range s.order {
		tw += s.weight[u]
	}
	return (s.pol.MaxConcurrent*s.weight[up] + tw - 1) / tw // ceil
}

// othersWaiting reports whether an upstream other than up has queued jobs. Caller holds s.mu.
func (s *Scheduler) othersWaiting(up string) bool {
	for _, u := range s.order {
		if u != up && len(s.queues[u]) > 0 {
			return true
		}
	}
	return false
}

// canStart reports whether a job from up (a new one, or the head of up's own queue) may take a slot now. up's own
// queued jobs never count against it as "others waiting". Caller holds s.mu.
func (s *Scheduler) canStart(up string) bool {
	if s.closed || s.total >= s.pol.MaxConcurrent {
		return false
	}
	if s.pol.Mode == UpstreamParallel {
		return s.running[up] < s.share(up) || !s.othersWaiting(up)
	}
	if up == s.order[0] {
		return true
	}
	// Standby upstream: only while main is idle, and never into the slots kept for main.
	return s.mainIdle() && s.total < s.pol.MaxConcurrent-s.pol.ReserveForMain
}

// Submit offers a job. It returns "run" (a slot is taken: the caller starts the job now and calls Done when it
// ends), "queued" (start or expire will be called later, exactly once, from another goroutine) or a refusal code:
// "resource_exhausted" (no slot and no queue room) or "unavailable" (unknown upstream, or the scheduler is closed).
//
// SECURITY: an unknown upstream id is refused, never given a fresh queue, so the number of queues stays bounded by
// configuration (CWE-770).
func (s *Scheduler) Submit(up, job string, start, expire func()) string {
	s.mu.Lock()
	if s.closed || !s.known(up) {
		s.mu.Unlock()
		return "unavailable"
	}
	if up == s.order[0] {
		s.lastMain = s.now()
	}
	// A new job never overtakes jobs already queued for the same upstream.
	if len(s.queues[up]) == 0 && s.canStart(up) {
		s.running[up]++
		s.total++
		s.mu.Unlock()
		return "run"
	}
	if len(s.queues[up]) >= s.pol.QueueDepth {
		s.mu.Unlock()
		return "resource_exhausted"
	}
	w := &schedWaiter{up: up, job: job, start: start, expire: expire}
	s.queues[up] = append(s.queues[up], w)
	w.timer = time.AfterFunc(s.pol.QueueWait, func() { s.timeout(w) })
	s.mu.Unlock()
	return "queued"
}

// TryStart takes a slot for up only if one is free now; it never queues. Used for short admitted work that has no
// queue path (embed, model_info) and by the single-upstream executor path. It returns "run" or a refusal code.
func (s *Scheduler) TryStart(up string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.known(up) {
		return "unavailable"
	}
	if up == s.order[0] {
		s.lastMain = s.now()
	}
	if len(s.queues[up]) > 0 || !s.canStart(up) {
		return "resource_exhausted"
	}
	s.running[up]++
	s.total++
	return "run"
}

// timeout removes a waiter whose wait ran out and tells its upstream.
func (s *Scheduler) timeout(w *schedWaiter) {
	s.mu.Lock()
	if !s.remove(w) {
		s.mu.Unlock()
		return // already started or cancelled
	}
	s.mu.Unlock()
	go w.expire()
	s.Kick() // main's queue may have emptied, which can let standby work start
}

// remove takes w out of its queue. Caller holds s.mu. It reports whether w was still queued.
func (s *Scheduler) remove(w *schedWaiter) bool {
	q := s.queues[w.up]
	for i, x := range q {
		if x == w {
			s.queues[w.up] = append(q[:i:i], q[i+1:]...)
			return true
		}
	}
	return false
}

// Cancel removes a queued job (cancel_job before it started). It reports whether the job was queued; its expire
// callback is not called.
func (s *Scheduler) Cancel(up, job string) bool {
	s.mu.Lock()
	for _, w := range s.queues[up] {
		if w.job == job {
			s.remove(w)
			w.timer.Stop()
			s.mu.Unlock()
			s.Kick()
			return true
		}
	}
	s.mu.Unlock()
	return false
}

// Done releases the slot of a job that Submit answered "run" for, or that a start callback started.
func (s *Scheduler) Done(up string) {
	s.mu.Lock()
	full := []string{} // the other upstreams that can start nothing right now
	if s.OnFree != nil {
		for _, u := range s.order {
			if u != up && s.online[u] && s.loadLocked(u).Available == 0 {
				full = append(full, u)
			}
		}
	}
	if s.running[up] > 0 {
		s.running[up]--
		s.total--
	}
	s.mu.Unlock()
	s.Kick()
	for _, u := range full {
		if s.Load(u).Available > 0 {
			s.OnFree(u)
		}
	}
}

// Kick starts every queued job that may start now: main first (main-first mode) or round robin (parallel).
func (s *Scheduler) Kick() {
	for {
		s.mu.Lock()
		w := s.next()
		if w == nil {
			s.mu.Unlock()
			return
		}
		s.remove(w)
		w.timer.Stop()
		s.running[w.up]++
		s.total++
		s.mu.Unlock()
		go w.start()
	}
}

// next picks the queued job that should start now, or nil. Caller holds s.mu.
func (s *Scheduler) next() *schedWaiter {
	if s.closed || s.total >= s.pol.MaxConcurrent {
		return nil
	}
	n := len(s.order)
	for i := range n {
		idx := i
		if s.pol.Mode == UpstreamParallel {
			idx = (s.rr + i) % n
		}
		u := s.order[idx]
		if len(s.queues[u]) > 0 && s.canStart(u) {
			if s.pol.Mode == UpstreamParallel {
				s.rr = (idx + 1) % n
			}
			return s.queues[u][0]
		}
	}
	return nil
}

// SetOnline records whether an upstream's session is connected. Main going offline lets standby work start.
func (s *Scheduler) SetOnline(up string, on bool) {
	s.mu.Lock()
	if s.known(up) {
		s.online[up] = on
	}
	s.mu.Unlock()
	s.Kick()
}

// AllowLoad is the guard of load_model and unload_model: a standby upstream (main-first mode) may make the node load or
// unload a model only while
// main runs nothing, has nothing queued and is idle (or offline), so two upstreams cannot make the backend swap big models back and forth (CWE-400). Main, and every
// upstream in parallel mode, may always ask (the node's own model rules still apply).
func (s *Scheduler) AllowLoad(up string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.known(up) {
		return false
	}
	if s.pol.Mode == UpstreamParallel || up == s.order[0] {
		return true
	}
	// Main must be neither running nor waiting for work, and quiet for main_idle_s (or offline).
	return s.running[s.order[0]] == 0 && s.mainIdle()
}

// UpstreamLoad is what one upstream's heartbeat reports (NODE-SPEC 3.4 heartbeat status, ADR-039): how many jobs it
// could start now, how many of its jobs wait, and whether it is a standby upstream right now.
type UpstreamLoad struct {
	Available int
	Queued    int
	Standby   bool
}

// Load reports UpstreamLoad for up.
func (s *Scheduler) Load(up string) UpstreamLoad {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked(up)
}

// loadLocked is Load for a caller that holds s.mu.
func (s *Scheduler) loadLocked(up string) UpstreamLoad {
	if !s.known(up) {
		return UpstreamLoad{}
	}
	free := s.pol.MaxConcurrent - s.total
	standby := false
	switch {
	case s.pol.Mode == UpstreamParallel:
		free = min(free, max(0, s.share(up)-s.running[up]))
		if !s.othersWaiting(up) {
			free = s.pol.MaxConcurrent - s.total
		}
	case up != s.order[0]:
		if s.mainIdle() {
			free = max(0, s.pol.MaxConcurrent-s.pol.ReserveForMain-s.total)
		} else {
			free, standby = 0, true
		}
	}
	return UpstreamLoad{Available: max(0, free), Queued: len(s.queues[up]), Standby: standby}
}

// UpstreamState is one upstream's line in the node's loopback status (ADR-039 M4, the desktop app's Upstreams list):
// its scheduler id, whether its session is connected, and its running, waiting and free slots.
type UpstreamState struct {
	Name      string `json:"name"`
	Online    bool   `json:"online"`
	Running   int    `json:"running"`
	Queued    int    `json:"queued"`
	Available int    `json:"available"`
	Standby   bool   `json:"standby"`
}

// States lists every upstream in scheduler order (main first). Counts only: no job id, prompt or address (CWE-200).
func (s *Scheduler) States() []UpstreamState {
	s.mu.Lock()
	order := append([]string{}, s.order...)
	online, running := map[string]bool{}, map[string]int{}
	for _, u := range order {
		online[u], running[u] = s.online[u], s.running[u]
	}
	s.mu.Unlock()
	out := make([]UpstreamState, 0, len(order))
	for _, u := range order {
		ld := s.Load(u)
		out = append(out, UpstreamState{Name: u, Online: online[u], Running: running[u], Queued: ld.Queued,
			Available: ld.Available, Standby: ld.Standby})
	}
	return out
}

// setCap changes the number of jobs at once: the computer's limits file may lower it while the node runs (lend.go). Jobs that
// run already are not stopped.
func (s *Scheduler) setCap(n int) {
	n = max(0, n)
	s.mu.Lock()
	if n == s.pol.MaxConcurrent {
		s.mu.Unlock()
		return
	}
	s.pol.MaxConcurrent = n
	s.pol.ReserveForMain = max(0, min(s.reserve, n-1))
	s.mu.Unlock()
	s.Kick()
}

// Running is the number of slots taken by all upstreams.
func (s *Scheduler) Running() int { s.mu.Lock(); defer s.mu.Unlock(); return s.total }

// Close refuses new jobs and expires every queued one (shutdown, NODE-SPEC 11). Running jobs are not touched here;
// the executor stops them.
func (s *Scheduler) Close() {
	s.mu.Lock()
	s.closed = true
	var gone []*schedWaiter
	for _, u := range s.order {
		for _, w := range s.queues[u] {
			w.timer.Stop()
			gone = append(gone, w)
		}
		s.queues[u] = nil
	}
	s.mu.Unlock()
	for _, w := range gone {
		go w.expire()
	}
}

// validateUpstreamPolicy checks the scheduler keys (NODE-SPEC 10). SECURITY: every value has a hard range so a typo
// cannot remove the queue's bounds or let standby upstreams take every slot (CWE-770, CWE-1284); the mode is one of
// two fixed words (CWE-20).
func validateUpstreamPolicy(c Config) error {
	if c.UpstreamMode != UpstreamMainFirst && c.UpstreamMode != UpstreamParallel {
		return cfgErr("upstream_mode must be main-first or parallel")
	}
	if c.MaxUpstreams < 1 || c.MaxUpstreams > MaxUpstreamsCap {
		return cfgErr("max_upstreams must be 1 to %d", MaxUpstreamsCap)
	}
	if c.QueueDepth < 0 || c.QueueDepth > MaxQueueDepth {
		return cfgErr("queue_depth must be 0 to %d", MaxQueueDepth)
	}
	if c.QueueWaitS < 1 || c.QueueWaitS > MaxQueueWaitS {
		return cfgErr("queue_wait_s must be 1 to %d", MaxQueueWaitS)
	}
	if c.MainIdleS < 0 || c.MainIdleS > MaxMainIdleS {
		return cfgErr("main_idle_s must be 0 to %d", MaxMainIdleS)
	}
	// reserve_for_main is clamped to max_concurrent_jobs-1 when used (a node with one slot keeps none back), so only
	// negatives and absurd values are refused here.
	if c.ReserveForMain < 0 || c.ReserveForMain > 64 {
		return cfgErr("reserve_for_main must be 0 to 64")
	}
	return nil
}

// schedPolicy is the scheduler policy from the config.
func schedPolicy(c Config) SchedPolicy {
	return SchedPolicy{Mode: c.UpstreamMode, MaxConcurrent: c.MaxConcurrentJobs, QueueDepth: c.QueueDepth,
		QueueWait: time.Duration(c.QueueWaitS) * time.Second, MainIdle: time.Duration(c.MainIdleS) * time.Second,
		ReserveForMain: c.ReserveForMain}
}
