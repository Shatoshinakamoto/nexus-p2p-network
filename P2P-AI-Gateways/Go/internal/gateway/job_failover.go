// job_failover.go -- PRC-E-26 / PRC-F-06 (slice D2): failover of a RUNNING job to another node, opt-in.
//
// Purpose: before this file a job whose node died while it ran was only handled by accident: a non-streamed job
// walked on to the next planned node with no cap and no record, and a stream that had sent text ended with a generic
// upstream error. With GATEWAY_JOB_FAILOVER=on the gateway now decides on purpose, with bounds:
//
//   - A job is "lost" when its node stopped heartbeating or dropped its session (collect code "unavailable"), the
//     node sent no event for GATEWAY_JOB_FAILOVER_STALL_SEC ("stalled"), or the job's deadline passed
//     ("deadline_exceeded"). A node's own error (its model failed) is NOT a loss: that job failed, it is not moved.
//   - Nothing was sent to the caller yet (non-streamed job, or a stream before its first chunk): the job is re-run
//     from scratch on another eligible node. The caller sees one answer from the node that finished; the lost
//     node's partial output is dropped (collect never returns it), so nothing is duplicated or mixed.
//   - A stream that already sent text ends with the stable error code job_moved_restart_required. DESIGN CHOICE:
//     the gateway does NOT resume by replaying the prompt plus the emitted tokens as a continuation. Sampling is
//     not reproducible across nodes (different hardware and seeds), tokenisation can differ at the join, and an
//     engine may re-tokenise the replayed text, so a "continuation" can contradict what the caller already read.
//     The only safe mix-free outcome is to end the stream with a stable code and let the caller restart.
//   - At most GATEWAY_JOB_FAILOVER_MAX_MOVES (default 1, max 2) moves per request; each is counted in the job
//     record ("moves") and in p2p_gateway_job_moves_total{outcome}.
//   - A move goes only to a node that (a) is at the same or a higher trust level than the node that lost the job,
//     (b) is attached to this replica, and (c) holds the same model digest the lost node ran. The plan the request
//     was given already holds only nodes at the request's trust level; (a) tightens it to the lost node's level.
//
// Inputs / trust boundaries: node-reported codes are matched against a fixed allow-list; the lost-job mark travels
// on a response the gateway builds itself (never copied from a node). Output: job record, metrics, caller answer.
// Security controls: CWE-284 / NIST AC-4 (never to a lower trust level), CWE-494 (same digest), CWE-400 / NIST SC-5
// (bounded moves, one attempt per node and request), CWE-345 (the mark is gateway-set), CWE-200 (the job record
// holds a count, never a node), CWE-754 (a cut-off stream ends in an error code, never as a clean "done").
// Dependencies: standard library only.
package gateway

import (
	"net/http"
)

const (
	// jobMovedRestartCode is the stable error code of a stream that lost its node after it sent text.
	jobMovedRestartCode = "job_moved_restart_required"
	// jobFailoverExhaustedCode ends a non-streamed (or not yet started) job that lost its node more often than allowed.
	jobFailoverExhaustedCode = "job_failover_exhausted"
	// jobLostHeader marks a synthetic 503 for a job that was running when its node was lost. Set only by the gateway.
	jobLostHeader = "X-P2P-Job-Lost"
	// jobLostChunkCode marks the error line of a stream whose node was lost mid-job (set only by the gateway).
	jobLostChunkCode = "job_lost"
)

// lostCodes are the collect codes that mean "the node is gone", not "the job failed".
var lostCodes = map[string]bool{"unavailable": true, "stalled": true, "deadline_exceeded": true}

// markLost sets the lost-job header on r when failover is on and code is a loss. r is the gateway's own response.
func (a *nodeAttach) markLost(r *http.Response, code string) *http.Response {
	if a.g.Cfg.JobFailover && lostCodes[code] {
		r.Header.Set(jobLostHeader, "1")
	}
	return r
}

// jobMover tracks the moves of one request. The zero value (failover off) refuses everything and records nothing.
type jobMover struct {
	g      *Gateway
	j      *job
	model  string
	on     bool
	max    int
	moves  int
	trust  Trust  // trust level of the node that last ran the job
	digest string // model digest that node ran ("" = unknown: no move)
}

func (g *Gateway) newJobMover(j *job, model string) *jobMover {
	return &jobMover{g: g, j: j, model: model, on: g.Cfg.JobFailover, max: g.Cfg.JobFailoverMaxMoves}
}

// begin records the node about to run the job (its level and digest).
func (m *jobMover) begin(n *Node) {
	if !m.on {
		return
	}
	m.trust = n.Trust()
	m.digest = m.g.localDigest(n, m.model)
}

// eligible reports whether n may take over a job that was lost (only after at least one move was granted).
// SECURITY: never a lower trust level (CWE-284), only a node attached here whose digest equals the lost node's
// (CWE-494); anything unknown is refused (fail closed, CWE-636).
func (m *jobMover) eligible(n *Node) bool {
	if !m.on || m.moves == 0 {
		return true
	}
	if n.Trust() < m.trust {
		m.g.metrics.observeJobMove("skipped_trust")
		return false
	}
	if d := m.g.localDigest(n, m.model); d == "" || m.digest == "" || d != m.digest {
		m.g.metrics.observeJobMove("skipped_digest")
		return false
	}
	return true
}

// lose notes that the job was running and its node was lost. It returns true when the job may move on (the next
// eligible node is then tried) and false when failover is off or the cap is reached.
func (m *jobMover) lose() bool {
	if !m.on {
		return true // legacy behaviour: the plan walk simply goes on
	}
	if m.moves >= m.max {
		m.g.metrics.observeJobMove("exhausted")
		return false
	}
	m.moves++
	m.g.metrics.observeJobMove("moved")
	m.g.mu.Lock()
	m.j.Moves = m.moves
	m.g.mu.Unlock()
	m.g.saveJob(m.j)
	return true
}

// localDigest is the digest of model that n (attached to this replica) reports, or "".
func (g *Gateway) localDigest(n *Node, model string) string {
	if g.attach == nil || !n.Attached || n.relayHome != "" {
		return ""
	}
	g.attach.mu.Lock()
	defer g.attach.mu.Unlock()
	p := g.attach.peers[n.attachPeer]
	if p == nil {
		return ""
	}
	return digestFor(p, model)
}

// errJobFailoverExhausted is the answer when a job lost its node more often than GATEWAY_JOB_FAILOVER_MAX_MOVES
// allows: a retryable 503 (nothing partial was returned).
func errJobFailoverExhausted() *apiErr {
	e := newErr(503, "the node running this job was lost and the job could not be moved; retry shortly", jobFailoverExhaustedCode)
	e.retry = 1
	return e
}
