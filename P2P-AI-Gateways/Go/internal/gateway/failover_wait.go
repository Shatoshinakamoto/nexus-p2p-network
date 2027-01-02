package gateway

// failover_wait.go -- the walk over one chat request's plan: the scheduler's nodes in order, then, after a node
// fault, one short wait for a node that is only full.
//
// Purpose: found by the backend-crash chaos runs of 2026-11-15 (docs/commands/load-test.md, "Backend crash, fixed").
// When the one node with room failed (its backend had just died) and every other node for the model was at its own
// job limit, the request was answered 502 upstream_error at once, although the other node freed a slot milliseconds
// later. Now a request whose attempt faulted re-plans (pauses from 5 ms doubling to 50 ms), for at most failoverWait, while some node
// that would serve it is only at a capacity limit (Registry.Saturated), and is sent to the first new node that takes
// it. If none does in time it is answered 503 no_capacity with Retry-After (retryable) instead of 502. A request with
// no such node keeps the old answer at once.
//
// Inputs: the plan from the scheduler, the caller's re-plan function (the same filters as the first plan: trust,
// requirements, federation) and the registry's live reservations. Output: the next reserved node, or none.
// Security: the wait is bounded by failoverWait and the request's own context; every candidate comes from the same
// plan function, so the trust filter cannot be skipped (NIST AC-4); reservations go through the same acquire path,
// so the wait can never over-allocate a node (CWE-770, NIST SC-5). Only a request that already met a node fault
// waits, at most once, and a node is tried at most once per request, so a broken or busy node is never hammered and
// a fault cannot multiply load (CWE-400).

import (
	"context"
	"time"
)

// failoverWait bounds how long a request that met a node fault waits for a full node to free a slot. Meanwhile it
// re-plans after failoverPollMin, doubling the pause up to failoverPoll: a node that is full for one short job (about
// 10 ms with the test backend) is found within milliseconds, while a long wait still re-plans only every
// failoverPoll, so a 2 s wait re-plans at most about 45 times. (Until 2026-11-15 the pause was a flat 50 ms, which
// added 50 ms to every such request in the backend-crash chaos runs: failover_wait_ms=50 on the access log.)
// Variables so tests can shorten them.
var (
	failoverWait    = 2 * time.Second
	failoverPollMin = 5 * time.Millisecond
	failoverPoll    = 50 * time.Millisecond
)

// replanFunc re-plans one request: ready are the nodes that can take it now, in routing order; full are those that
// would but are at a capacity limit right now. Both come from the same filters as the request's first plan.
type replanFunc func() (ready, full []*Node)

// planWalk hands out the nodes of one request. Not safe for concurrent use: one request, one goroutine.
type planWalk struct {
	g      *Gateway
	ctx    context.Context
	body   Map
	plan   []*Node
	i      int
	tried  map[*Node]bool
	replan replanFunc // nil: no second pass (callers without a plan of their own)
	fault  bool       // an attempt failed with a node fault, not a capacity refusal
	wait   bool       // the second pass has started
	until  time.Time  // end of the second pass
	late   bool       // a node refused as busy in the second pass
	gaveUp bool       // the second pass ended at failoverWait with nodes still full
	began  time.Time  // start of the second pass (for the access log)
}

func (g *Gateway) walkPlan(ctx context.Context, nodes []*Node, body Map, replan replanFunc) *planWalk {
	return &planWalk{g: g, ctx: ctx, body: body, plan: nodes, tried: map[*Node]bool{}, replan: replan}
}

// next reserves the next node to try and returns it with its lease, or nil, nil when there is none left.
func (w *planWalk) next() (*Node, *NodeLease) {
	for w.i < len(w.plan) {
		n := w.plan[w.i]
		w.i++
		if l := w.take(n); l != nil {
			return n, l
		}
	}
	if !w.fault || w.replan == nil || w.gaveUp {
		return nil, nil
	}
	if !w.wait {
		w.wait = true
		w.began = time.Now()
		w.until = w.began.Add(failoverWait)
	}
	pause := min(failoverPollMin, failoverPoll)
	t := time.NewTimer(pause)
	defer t.Stop()
	for confirm := false; ; {
		ready, full := w.replan()
		for _, n := range ready {
			if l := w.take(n); l != nil {
				w.logged("node_found")
				return n, l
			}
		}
		if !w.untried(ready) && !w.untried(full) {
			// Nothing left to wait for: the answer the request would have had without the wait. One more sample
			// first, so a node that changed state while the lists were read (taken by another request just as it
			// was freed) is not missed.
			if confirm {
				return nil, nil
			}
			confirm = true
			continue
		}
		confirm = false
		if !time.Now().Before(w.until) {
			w.gaveUp = true
			w.logged("gave_up")
			return nil, nil
		}
		select {
		case <-w.ctx.Done():
			return nil, nil
		case <-t.C:
		}
		// SECURITY: the pause doubles up to failoverPoll, so the number of re-plans per wait stays bounded (CWE-400).
		pause = min(2*pause, failoverPoll)
		t.Reset(pause)
	}
}

// logged records on the request's access log line how the wait ended ("node_found": a node not tried yet took the request;
// "gave_up": failoverWait passed) and how long it took, so operators can see how often requests wait (NIST AU-2).
func (w *planWalk) logged(how string) {
	ms := time.Since(w.began).Milliseconds()
	infoOf(w.ctx).update(func(x *reqInfo) { x.failoverWait, x.failoverWaitMs = how, ms })
}

// take reserves n unless this request already tried it. SECURITY: one attempt per node and request (CWE-400).
func (w *planWalk) take(n *Node) *NodeLease {
	if w.tried[n] {
		return nil
	}
	l := w.g.acquire(n, w.body)
	if l != nil {
		w.tried[n] = true
	}
	return l
}

// untried reports whether ns holds a node this request has not tried yet.
func (w *planWalk) untried(ns []*Node) bool {
	for _, n := range ns {
		if !w.tried[n] {
			return true
		}
	}
	return false
}

// failed notes a node fault (no answer, a 5xx, a broken answer): the second pass may run.
func (w *planWalk) failed() { w.fault = true }

// refused notes a capacity refusal. In the second pass it means the network is still full for this request.
func (w *planWalk) refused() {
	if w.wait {
		w.late = true
	}
}

// noRoom reports whether the walk ended after a node fault while nodes for the model stayed full: the request then
// gets a retryable 503 (errNoRoomAfterFault), not a 502, because a retry shortly after is likely to be served.
func (w *planWalk) noRoom() bool { return w.fault && (w.gaveUp || w.late) }

// errNoRoomAfterFault is the answer when a node failed and every other node for the model stayed full for
// failoverWait: 503 with a short Retry-After, like errAllBusy (NIST SC-5).
func errNoRoomAfterFault() *apiErr {
	e := newErr(503, "a node failed and every other node for this model is busy; retry shortly", "no_capacity")
	e.retry = 1
	return e
}

// replanner is the re-plan function of one chat request (see replanFunc): the plan with the same filters as plan(),
// and the nodes that pass the same filters but are only full right now (distributed-cluster nodes are never listed
// as full, so a distributed request waits only for its own plan).
func (g *Gateway) replanner(c *Canon, mode, clusterHdr string, trust Trust, pick *clientPick) replanFunc {
	return func() (ready, full []*Node) {
		// SECURITY: the same requirement and federation filters as plan(), so the wait never considers a node the
		// request could not use (NIST AC-4).
		full = g.eligible(g.Reg.Saturated(c.Model, trust), c)
		if !fedPlain(c) {
			full = withoutMembers(full)
		}
		if c.Licence != nil {
			full, _ = g.licenceFilterLocked(c, full)
		} else if g.licenceServingReason(c.Model) != "" {
			full = nil
		} else {
			full, _ = g.licenceFilterLocked(c, full)
		}
		// The full list first: a node that frees its slot between the two registry reads then shows up as ready.
		// Read the other way round it could be in neither list (full when the plan was read, free when the full
		// list was), and the wait ended at once with a 502 (seen as a rare test failure under load, 2026-11-15).
		ready, _ = g.plan(c, mode, clusterHdr, trust)
		if c.routeFilter != nil { // ADR-039 M9: a combo try waits only for nodes of its pool and tiers
			ready, full = c.routeFilter(ready), c.routeFilter(full)
		}
		// SECURITY: a tier or peer the client chose also holds after a node fault (client_selection.go; NIST AC-4).
		return pick.filter(ready), pick.filter(full)
	}
}
