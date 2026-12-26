package gateway

// node_approval_http.go -- GATEWAY_NODE_REQUIRE_APPROVAL for servers that register over HTTP
// (POST /v1/nodes/register), the counterpart of node_approval.go for attached nodes.
//
// Purpose: with approval on, a server that registers with the enrollment token gets no work until an operator
// approves it, and then no more hardware is believed than was approved. Before 2026-12-26 only attached nodes were
// held, so a holder of the enrollment token could take prompts by registering over HTTP instead.
//
//	server registers --> stored with state "awaiting_approval", not routable; the answer and the log name its id
//	admin: GET  /v1/admin/nodes/attached                 lists it with that id ("transport": "http")
//	admin: POST /v1/admin/nodes/approve {peer_id: <id>}  --> routed with min(claim, limit)
//	admin: DELETE /v1/admin/nodes/approved/<id>          --> held again at once
//
// The id: an HTTP server has no key of its own, so its approval is bound to its name and address (httpPeerID).
// Registering again under the same name and address keeps the approval, which a restart needs; another address or
// name is another id and waits. Jobs only ever go to the approved address, so somebody else who holds the
// enrollment token cannot move an approval to a machine of their own.
//
// Inputs / trust boundaries: name, address and hardware are claims from the network, checked by nodeRegister.
//
// Security controls:
//   - CWE-862, CWE-284 / NIST AC-3, IA-3: deny by default. A node starts held; the flag is part of the scheduler's
//     node state, so ranking, reservation (Acquire), listing and dispatch all refuse it.
//   - CWE-345: hardware above the approved limits is not believed.
//   - CWE-636: approvals that cannot be read from Redis for approvalMaxStale hold every server again.
//   - NIST AU-2, AU-12: a held registration is logged with its id.
//
// Dependencies: Go standard library only.

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"math"
	"sort"
)

// StateAwaiting is the state of a server that registered over HTTP and is not approved yet.
const StateAwaiting = "awaiting_approval"

// httpPeerID is the approval id of a server registered over HTTP: 40 hex characters like a peer id, from its name
// and its checked address. The prefix keeps it apart from peer ids, which are digests of a node's public key.
func httpPeerID(name, endpoint string) string {
	h := sha256.Sum256([]byte("p2p-ai-http-node-v1\x00" + name + "\x00" + endpoint))
	return hex.EncodeToString(h[:20])
}

// httpRegistered reports whether n came in over POST /v1/nodes/register (not the static node, not attached, not a
// federation member; those have their own rules).
func (n *Node) httpRegistered() bool { return !n.IsStatic && !n.Attached && n.fedMember == "" }

// HoldUnapproved makes every server that registers over HTTP start held. Called once at start-up.
func (r *Registry) HoldUnapproved() {
	r.mu.Lock()
	r.holdHTTP = true
	r.mu.Unlock()
}

// initHoldLocked prepares a server record that enters the registry: it remembers what the server claims and holds
// it when approval is on. Caller holds r.mu.
func (r *Registry) initHoldLocked(n *Node) {
	if r.holdHTTP && n.httpRegistered() {
		n.held, n.claimed = true, claimedHardware{VRAMGB: n.VRAMGB, RAMGB: n.RAMGB, CPUCores: n.CPUCores}
	}
}

// applyApprovalLocked sets n's hold and hardware from its approval. Caller holds r.mu. It reports whether the
// node's tier or hold changed.
func (r *Registry) applyApprovalLocked(n *Node, appr nodeApproval, ok bool) bool {
	held, vram, ram, cores := !ok, n.claimed.VRAMGB, n.claimed.RAMGB, n.claimed.CPUCores
	if ok {
		// SECURITY: believe no more hardware than the operator approved (CWE-345).
		vram, ram, cores = min(vram, appr.MaxVRAMGB), min(ram, appr.MaxRAMGB), min(cores, appr.MaxCPUCores)
	}
	if n.held == held && n.VRAMGB == vram && n.RAMGB == ram && n.CPUCores == cores {
		return false
	}
	n.held, n.VRAMGB, n.RAMGB, n.CPUCores = held, vram, ram, cores
	n.Cluster = r.assign(n.Kind, vram)
	return true
}

// ApplyHTTPApprovals holds or releases every server registered over HTTP. approvals is the table in force, already
// without outdated ones; nil holds them all. A no-op while approval is off.
func (r *Registry) ApplyHTTPApprovals(approvals map[string]nodeApproval) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.holdHTTP {
		return
	}
	changed := false
	for _, n := range r.Nodes {
		if n.httpRegistered() {
			appr, ok := approvals[httpPeerID(n.Name, n.Endpoint)]
			changed = r.applyApprovalLocked(n, appr, ok) || changed
		}
	}
	if changed {
		r.reconcileShardsLocked(r.clock()) // automatic clusters follow the new tiers; no-op when off
	}
}

// Held reports whether n waits for approval.
func (r *Registry) Held(n *Node) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return n.held
}

// httpNode is a copy of one server registered over HTTP, for the admin views.
type httpNode struct {
	id, nodeID, name, endpoint string
	claimed                    claimedHardware
	models                     []string
	held                       bool
	age                        float64
}

// httpNodes lists the servers registered over HTTP while approval is on, by approval id; nil when it is off.
func (r *Registry) httpNodes() []httpNode {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.holdHTTP {
		return nil
	}
	var out []httpNode
	now := r.clock()
	for _, n := range r.Nodes {
		if n.httpRegistered() {
			out = append(out, httpNode{id: httpPeerID(n.Name, n.Endpoint), nodeID: n.ID, name: n.Name, endpoint: n.Endpoint,
				claimed: n.claimed, models: append([]string{}, n.Models...), held: n.held, age: now - n.LastSeen})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// httpNodeOf returns the registered server with approval id pid.
func (r *Registry) httpNodeOf(pid string) (httpNode, bool) {
	for _, h := range r.httpNodes() {
		if h.id == pid {
			return h, true
		}
	}
	return httpNode{}, false
}

// syncHTTPApprovals brings the hold of every HTTP server in line with the stored approvals. Called after every
// change of either side: a registration, an approval, a revocation and each sync with the shared registry.
//
// SECURITY: the table is read before the registry is locked, so a slow Redis never blocks routing (CWE-400).
func (g *Gateway) syncHTTPApprovals() {
	if g.attach == nil || g.attach.approvals == nil {
		return
	}
	m := map[string]nodeApproval{}
	for _, a := range g.attach.approvals.list() {
		if g.attach.termsCurrent(a) { // SECURITY: an approval under old contributor terms does not count (AC-3)
			m[a.PeerID] = a
		}
	}
	g.Reg.ApplyHTTPApprovals(m)
}

// admitHTTP looks at a registration before it is stored: it returns the level the server starts at (its approval's
// level, else GATEWAY_NODE_TRUST), or 409 when a server without approval would push out a working node of that name.
//
// SECURITY: the enrollment token alone must not be enough to take an approved node out of service by registering
// its name from another address (CWE-862, NIST SC-5). A server that moved can register once the old one is offline.
func (g *Gateway) admitHTTP(name, endpoint string) (Trust, *apiErr) {
	if g.attach == nil || g.attach.approvals == nil {
		return g.Cfg.nodeTrustLevel(), nil
	}
	g.attach.approvals.recheck() // an approval made on another replica a moment ago must count, with its level
	if appr, ok := g.attach.approvalOf(httpPeerID(name, endpoint)); ok {
		return g.attach.trustFor(appr), nil
	}
	if g.Reg.nameWorks(name, endpoint) {
		return 0, newErr(409, "a node with that name is in service at another address; choose another name", "name_in_use")
	}
	return g.Cfg.nodeTrustLevel(), nil
}

// nameWorks reports whether a node called name that a registration would replace is online, not held and at another
// address.
func (r *Registry) nameWorks(name, endpoint string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.Nodes {
		if n.Name == name && !n.IsStatic && !n.held && n.Endpoint != endpoint && r.online(n) {
			return true
		}
	}
	return false
}

// noteHTTPRegistration settles a new registration's hold and returns the extra fields of the answer: empty for a
// server that may work, else its state and the id the operator has to approve.
func (g *Gateway) noteHTTPRegistration(n *Node) Map {
	g.syncHTTPApprovals()
	if !g.Reg.Held(n) {
		return Map{}
	}
	id := httpPeerID(n.Name, n.Endpoint)
	// SECURITY: audit record (NIST AU-2); the name passed nameRe and the id is hex (CWE-117).
	log.Printf("node approval: server %s registered over HTTP and is awaiting operator approval (POST /v1/admin/nodes/approve with peer_id %s)", n.Name, id)
	return Map{"state": StateAwaiting, "approval_id": id}
}

// httpAdminNodes is the HTTP part of GET /v1/admin/nodes/attached.
func (g *Gateway) httpAdminNodes() []Map {
	out := []Map{}
	for _, h := range g.Reg.httpNodes() {
		sort.Strings(h.models)
		out = append(out, Map{"peer_id": h.id, "node_name": h.name, "transport": "http", "node_id": h.nodeID, "endpoint": h.endpoint,
			"capabilities_received": true, "routed": !h.held, "models": h.models, "last_seen_s": math.Round(h.age),
			"claimed": Map{"vram_gb": h.claimed.VRAMGB, "ram_gb": h.claimed.RAMGB, "cpu_cores": h.claimed.CPUCores,
				"attestation_status": attestationStatusOf(nil)}})
	}
	return out
}
