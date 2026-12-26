package gateway

// node_approval.go -- operator approval of attached nodes (GATEWAY_NODE_REQUIRE_APPROVAL).
//
// Purpose: an attached node (node_attach.go) proves it holds the enrollment token and its own
// key, but everything else it says about itself is a claim: CPU cores, RAM, GPU VRAM. The
// gateway tiers nodes by claimed VRAM, so a node that claims a large GPU attracts apex-tier
// prompts. With approval turned on, a newly attached node gets no work until an operator
// approves its peer id, and the approval pins the hardware the gateway will believe: later
// claims above the approved limits are clamped to them and logged.
//
//	node attaches (token + key) --> listed as "awaiting approval", not routable
//	admin: POST /v1/admin/nodes/approve {peer_id, max_vram_gb?, max_ram_gb?, max_cpu_cores?, trust?}
//	  --> approval stored (GATEWAY_NODE_APPROVALS_FILE), node routed with min(claim, limit)
//	      at the approval's trust level (trust.go), else GATEWAY_NODE_TRUST
//	admin: DELETE /v1/admin/nodes/approved/{peer_id} --> removed from routing at once
//
// Inputs / trust boundaries:
//   - Node claims (capabilities) are untrusted network input; they are clamped (CWE-20).
//   - The admin endpoints are on the API listener and need the admin key (Gateway.auth with
//     admin=true). Their bodies are validated: 40-hex peer id, finite non-negative limits.
//   - GATEWAY_NODE_APPROVALS_FILE is operator-controlled local state, read once at start.
//
// Security controls:
//   - CWE-284 / NIST AC-3, IA-3: deny by default; an unapproved node is never routed, and
//     dispatch refuses it again even if a registry entry were present (defense in depth).
//   - CWE-345 / OWASP API3: claimed hardware above the approved limits is not believed.
//   - CWE-807: a node's trust level is the approval's (an admin's choice) or the gateway
//     setting; the node has no say. An unknown level in the file stops start-up (CWE-20).
//   - NIST AU-2 / AU-12: approvals, revocations and over-claims are logged with the admin key
//     id and peer id (never tokens or prompts, CWE-532).
//   - CWE-636: an unreadable, oversized or invalid approvals file stops the gateway from
//     starting instead of silently starting with no approvals and overwriting the file.
//   - CWE-367 / CWE-732: the file is written atomically, owner-only (writeFileAtomic). On POSIX
//     systems a file that group or others can write is refused at start, because whoever can
//     write it decides which nodes get prompts.
//   - CWE-770: at most maxNodeApprovals entries; the file is size-capped when read.
//
// Replicas: with GATEWAY_REDIS_URL the approvals are shared by every replica (shared_nodes.go, replicas phase 1):
// Redis is the source, the file is imported once (Redis wins on conflict) and no longer written, and every replica
// keeps the last good copy, checked every approvalSyncInterval. Attachment itself is still per replica (phase 2).
//
// Dependencies: Go standard library only.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/registry"
)

const (
	// maxNodeApprovals bounds the approval table (CWE-770); several times maxAttachedPeers so
	// approvals of nodes that are offline for a while are kept.
	maxNodeApprovals = 8 * maxAttachedPeers
	// maxApprovalsFileBytes caps how much of GATEWAY_NODE_APPROVALS_FILE is read (CWE-400).
	maxApprovalsFileBytes = 4 << 20
	// Upper bounds for approved limits; they match the clamps applied to node claims.
	maxApprovedVRAMGB = registry.MaxApprovedVRAMGB
	maxApprovedRAMGB  = registry.MaxApprovedRAMGB
	maxApprovedCores  = registry.MaxApprovedCores
	// approvalSyncInterval is how often a replica checks the shared approvals' version (shared_nodes.go): an
	// approval or a revocation on another replica takes effect here within about this time.
	approvalSyncInterval = 2 * time.Second
	// approvalMaxStale is how long the last good shared copy is used while Redis does not answer; after that no
	// node counts as approved (fail closed, CWE-636).
	approvalMaxStale = 30 * time.Second
)

// nodeApproval is one approved node and the hardware the gateway believes for it.
type nodeApproval struct {
	PeerID      string  `json:"peer_id"`
	NodeName    string  `json:"node_name,omitempty"` // display only, as shown at approval time
	MaxVRAMGB   float64 `json:"max_vram_gb"`
	MaxRAMGB    float64 `json:"max_ram_gb"`
	MaxCPUCores int     `json:"max_cpu_cores"`
	ApprovedAt  int64   `json:"approved_at"` // Unix seconds
	ApprovedBy  string  `json:"approved_by"` // admin key id (not the key)
	// Trust is the node's trust level ("private", "trusted" or "public"; trust.go). Empty
	// means GATEWAY_NODE_TRUST. Approvals written before trust levels have none.
	Trust string `json:"trust,omitempty"`
	// ContributorKey is the id of the API key that earns credits for this node's work (credits.go, rank 9c), or
	// empty. An admin chooses it; it must name an existing non-admin key at approval time.
	ContributorKey string `json:"contributor_key,omitempty"`
	// TermsVersion is the contributor terms version (GATEWAY_CONTRIBUTOR_TERMS_VERSION) the approval was made under.
	TermsVersion string `json:"terms_version,omitempty"`
}

// approvalStore holds approvals in memory and, when path is set, in an owner-only JSON file.
type approvalStore struct {
	mu     sync.Mutex
	path   string
	byPeer map[string]nodeApproval
	// Shared mode (GATEWAY_REDIS_URL, shared_nodes.go): shared is the source; byPeer is the last good copy at
	// version ver, read at goodAt and checked at checkedAt. refreshing is set while one caller reloads it.
	shared     *SharedState
	ver        int64
	goodAt     time.Time
	checkedAt  time.Time
	refreshing bool
	now        func() time.Time
}

type approvalsFile struct {
	Approvals []nodeApproval `json:"approvals"`
}

// validApproval reports whether a is well formed: a NODE-SPEC peer id and finite limits in
// range. Used for admin input and for every record read from the file.
func validApproval(a nodeApproval) bool {
	finite := func(f, max float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 && f <= max }
	return peerIDRe.MatchString(a.PeerID) && finite(a.MaxVRAMGB, maxApprovedVRAMGB) &&
		finite(a.MaxRAMGB, maxApprovedRAMGB) && a.MaxCPUCores >= 0 && a.MaxCPUCores <= maxApprovedCores &&
		len(a.NodeName) <= 64 && len(a.ApprovedBy) <= 64 &&
		(a.Trust == "" || validTrustName(a.Trust)) && // SECURITY: exact level allow-list (CWE-20)
		(a.ContributorKey == "" || contributorKeyRe.MatchString(a.ContributorKey)) &&
		(a.TermsVersion == "" || termsVersionRe.MatchString(a.TermsVersion))
}

// approvalOf returns peerID's approval when it counts: stored, and made under the contributor terms in force
// (GATEWAY_CONTRIBUTOR_TERMS_VERSION). Caller made sure approval is on.
func (a *nodeAttach) approvalOf(peerID string) (nodeApproval, bool) {
	if localToolPeer(&a.g.Cfg, peerID) {
		// ADR-037 P3: the gateway's own tools node is named by its operator in GATEWAY_LOCAL_TOOL_PEERS (a peer id
		// bound to the node's key), which is the approval; it serves no models, so no hardware limits apply.
		return nodeApproval{}, true
	}
	appr, ok := a.approvals.get(peerID)
	// SECURITY: after the terms change, an approval under the old terms no longer gives work (deny by default,
	// NIST AC-3): the contributor has not accepted what is in force now.
	if ok && !a.termsCurrent(appr) {
		return nodeApproval{}, false
	}
	return appr, ok
}

// termsCurrent reports whether appr was made under the terms in force (always true when none are set).
func (a *nodeAttach) termsCurrent(appr nodeApproval) bool {
	t := a.g.Cfg.ContributorTermsVersion
	return t == "" || appr.TermsVersion == t
}

// trustFor is the level an attached node gets: its approval's level when approval is on and
// the approval has one, else GATEWAY_NODE_TRUST.
func (a *nodeAttach) trustFor(appr nodeApproval) Trust {
	if a.approvals != nil {
		if t, ok := ParseTrust(appr.Trust); ok {
			return t
		}
	}
	return a.g.Cfg.nodeTrustLevel()
}

// levelOf is the level the node peerID really works at under appr: trustFor, except for the two kinds of node whose
// level no approval changes (syncNode, node_attach.go).
//
// SECURITY: audit lines, contributor rules and credits must use this, not trustFor: a node that joined without the
// enrollment token is public whatever its approval says (ADR-021, CWE-269, NIST AU-3). Must not be called with a.mu held.
func (a *nodeAttach) levelOf(peerID string, appr nodeApproval) Trust {
	switch {
	case a.isOpen(peerID):
		return TrustPublic
	case localToolPeer(&a.g.Cfg, peerID):
		return TrustPrivate
	}
	return a.trustFor(appr)
}

// loadNodeApprovals reads path once at start-up. An empty path keeps approvals in memory
// only (they are lost on restart, so nodes wait for approval again: fail closed). A missing
// file is a fresh start. Anything else wrong is an error, so the gateway refuses to start.
func loadNodeApprovals(path string) (*approvalStore, error) {
	s := &approvalStore{path: path, byPeer: map[string]nodeApproval{}}
	if path == "" {
		return s, nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// SECURITY: refuse an approvals file others may change (CWE-732). Checked on the open file,
	// so the file checked is the file read (no TOCTOU, CWE-367). Windows has no POSIX mode bits;
	// protect the file with an ACL there.
	if runtime.GOOS != "windows" {
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if st.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("%s must not be writable by group or others (chmod 600)", path)
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, maxApprovalsFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxApprovalsFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxApprovalsFileBytes)
	}
	var d approvalsFile
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %v", path, err)
	}
	for _, a := range d.Approvals {
		// SECURITY: a record that fails validation is refused rather than skipped, because a
		// skipped approval silently changes who gets work (CWE-20, CWE-636).
		if !validApproval(a) {
			return nil, fmt.Errorf("%s holds an invalid approval record", path)
		}
		if len(s.byPeer) >= maxNodeApprovals {
			return nil, fmt.Errorf("%s holds more than %d approvals", path, maxNodeApprovals)
		}
		s.byPeer[a.PeerID] = a
	}
	return s, nil
}

func (s *approvalStore) get(peerID string) (nodeApproval, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.currentLocked()
	a, ok := m[peerID]
	return a, ok
}

// recheck makes the next read ask Redis for a newer table instead of waiting for approvalSyncInterval. A no-op in
// local mode, where the table is always current.
func (s *approvalStore) recheck() {
	s.mu.Lock()
	s.checkedAt = time.Time{}
	s.mu.Unlock()
}

func (s *approvalStore) list() []nodeApproval {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.currentLocked()
	out := make([]nodeApproval, 0, len(m))
	for _, a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out
}

// useShared switches the store to the shared approvals in sh (replicas phase 1). The approvals of the local file
// are imported first where Redis has none for that peer, then the shared table must load: a replica that cannot
// read it does not start (fail closed, CWE-636). From then on the file is neither read nor written.
func (s *approvalStore) useShared(sh *SharedState) (imported int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	local := make([]nodeApproval, 0, len(s.byPeer))
	for _, a := range s.byPeer {
		local = append(local, a)
	}
	sort.Slice(local, func(i, j int) bool { return local[i].PeerID < local[j].PeerID })
	if imported, err = sh.ImportApprovals(local); err != nil {
		return 0, err
	}
	m, ver, err := sh.LoadApprovals()
	if err != nil {
		return imported, err
	}
	if s.now == nil {
		s.now = time.Now
	}
	t := s.now()
	s.shared, s.byPeer, s.ver, s.goodAt, s.checkedAt = sh, m, ver, t, t
	return imported, nil
}

// currentLocked returns the approvals to use now. Caller holds s.mu. Local mode: the table. Shared mode: the last
// good copy, refreshed when its check is older than approvalSyncInterval, and empty when Redis has not answered for
// approvalMaxStale (fail closed).
//
// SECURITY: one caller at a time reloads, without holding the lock during the Redis calls, so a slow Redis delays
// only that caller (bounded by sharedOpTimeout) and never every routing decision (CWE-400).
func (s *approvalStore) currentLocked() map[string]nodeApproval {
	if s.shared == nil {
		return s.byPeer
	}
	now := s.now()
	if now.Sub(s.checkedAt) >= approvalSyncInterval && !s.refreshing {
		s.refreshing = true
		have := s.ver
		s.mu.Unlock()
		m, ver, ok := s.fetchShared(have)
		s.mu.Lock()
		s.refreshing = false
		if ok {
			s.checkedAt, s.goodAt = now, now
			// A write on this replica may have moved ver past the fetched one meanwhile: never go back.
			if m != nil && ver >= s.ver {
				s.byPeer, s.ver = m, ver
			}
		} else {
			s.checkedAt = now // retry after one interval, not on every call
		}
	}
	if now.Sub(s.goodAt) > approvalMaxStale {
		return nil // SECURITY: Redis unreachable for too long: nobody is approved (CWE-636)
	}
	return s.byPeer
}

// fetchShared reads the shared version and, when it differs from have, the whole table. ok=false on any error.
// m is nil when the version did not move.
func (s *approvalStore) fetchShared(have int64) (m map[string]nodeApproval, ver int64, ok bool) {
	ver, err := s.shared.ApprovalsVersion()
	if err != nil {
		logApprovalSync(err)
		return nil, 0, false
	}
	if ver == have {
		return nil, ver, true
	}
	m, ver, err = s.shared.LoadApprovals()
	if err != nil {
		logApprovalSync(err)
		return nil, 0, false
	}
	return m, ver, true
}

// approvalSyncLog limits the "cannot read shared approvals" log line to one a minute (CWE-779).
var approvalSyncLog = struct {
	sync.Mutex
	last time.Time
}{}

func logApprovalSync(err error) {
	approvalSyncLog.Lock()
	defer approvalSyncLog.Unlock()
	if time.Since(approvalSyncLog.last) < time.Minute {
		return
	}
	approvalSyncLog.last = time.Now()
	log.Printf("node approval: cannot read the shared approvals from Redis (using the last copy for up to %s): %v",
		approvalMaxStale, sanitizeRedisErr(err))
}

// saveLocked writes m to the file. Caller holds s.mu. Nothing changes in memory unless the
// write succeeds, so the file and the running gateway never disagree.
func (s *approvalStore) saveLocked(m map[string]nodeApproval) error {
	if s.path == "" {
		return nil
	}
	d := approvalsFile{Approvals: make([]nodeApproval, 0, len(m))}
	for _, a := range m {
		d.Approvals = append(d.Approvals, a)
	}
	sort.Slice(d.Approvals, func(i, j int) bool { return d.Approvals[i].PeerID < d.Approvals[j].PeerID })
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, b) // SECURITY: owner-only temp file + fsync + rename
}

// put stores or replaces an approval. It fails, changing nothing, when the table is full or
// the file cannot be written.
func (s *approvalStore) put(a nodeApproval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shared != nil {
		ver, err := s.shared.PutApproval(a)
		if err != nil {
			return err
		}
		s.applySharedLocked(ver, func(m map[string]nodeApproval) { m[a.PeerID] = a })
		return nil
	}
	if _, exists := s.byPeer[a.PeerID]; !exists && len(s.byPeer) >= maxNodeApprovals {
		return errors.New("approval table is full")
	}
	next := make(map[string]nodeApproval, len(s.byPeer)+1)
	for k, v := range s.byPeer {
		next[k] = v
	}
	next[a.PeerID] = a
	if err := s.saveLocked(next); err != nil {
		return err
	}
	s.byPeer = next
	return nil
}

// remove deletes an approval; found=false when there was none.
func (s *approvalStore) remove(peerID string) (found bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shared != nil {
		found, ver, err := s.shared.DeleteApproval(peerID)
		if err != nil || !found {
			return found, err
		}
		s.applySharedLocked(ver, func(m map[string]nodeApproval) { delete(m, peerID) })
		return true, nil
	}
	if _, ok := s.byPeer[peerID]; !ok {
		return false, nil
	}
	next := make(map[string]nodeApproval, len(s.byPeer))
	for k, v := range s.byPeer {
		if k != peerID {
			next[k] = v
		}
	}
	if err := s.saveLocked(next); err != nil {
		return true, err
	}
	s.byPeer = next
	return true, nil
}

// applySharedLocked applies this replica's own write to the local copy at once, so the admin who made it sees it
// (and routing follows it) without waiting for the next check. Caller holds s.mu. When the write's version is not
// the next one, another replica changed the table too: the next check reloads it.
func (s *approvalStore) applySharedLocked(ver int64, change func(map[string]nodeApproval)) {
	next := make(map[string]nodeApproval, len(s.byPeer)+1)
	for k, v := range s.byPeer {
		next[k] = v
	}
	change(next)
	s.byPeer = next
	if ver == s.ver+1 {
		s.ver = ver
	} else {
		s.checkedAt = time.Time{} // force a reload on the next call
	}
}

// claimedHardware is what a node says about itself, already clamped to sane ranges.
// AttestationStatus is one of "self-reported" (default, no hardware attestation),
// "tpm-attested" (TPM 2.0 quote + policy, PRC-B-54 HW) or "gpu-attested" (NVIDIA
// DMI/ROCm measurement, PRC-B-54 HW). Today only "self-reported" is used: the node
// operator states the values and no TPM or GPU attestation has been built. The field
// is exposed in GET /v1/admin/nodes/attached so operators can see the attestation level
// without reading source (PRC-H-06, R-067).
type claimedHardware = registry.ClaimedHardware

func attestationStatusOf(caps Map) string { return registry.AttestationStatusOf(caps) }

// claimsOf extracts and clamps the hardware in a capabilities message (CWE-20).
// AttestationStatus is taken from the optional "attestation_status" field; a missing or
// unrecognised value defaults to "self-reported" (NIST AC-6: no attestation is believed
// without an explicit, allow-listed claim).
func claimsOf(caps Map) claimedHardware {
	vram := 0.0
	if devs, ok := caps["devices"].([]any); ok {
		for _, d := range devs {
			dm, _ := d.(Map)
			vram = math.Max(vram, clampNum(dm["vram_total_bytes"], 1<<50)/(1<<30))
		}
	}
	q, _ := parseNodeQuantities(caps["quantities"]) // applyCaps refused a bad one; OMS-N2: it can only lower a claim
	return claimedHardware{
		VRAMGB:            narrowGB(math.Round(vram*100)/100, q, "vram"),
		AttestationStatus: attestationStatusOf(caps),
		RAMGB:             narrowGB(math.Round(clampNum(caps["system_ram_bytes"], 1<<50)/(1<<30)*100)/100, q, "ram"),
		CPUCores:          int(clampNum(caps["cpu_cores"], maxApprovedCores)),
	}
}

// isOpen reports whether peerID enrolled without the token (open enrollment).
func (a *nodeAttach) isOpen(peerID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	return p != nil && p.open
}

// approved reports whether peerID may receive work. Always true when approval is off.
func (a *nodeAttach) approved(peerID string) bool {
	if a.approvals == nil {
		return true
	}
	_, ok := a.approvalOf(peerID)
	return ok
}

// nameOfPeer returns the registry name an attached peer routes under (registryName), and whether it is attached.
func (a *nodeAttach) nameOfPeer(peerID string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	if p == nil {
		return "", false
	}
	return registryName(p.nodeName, p.peerID), true
}

// adminNodes lists attached nodes and, when approval is on, the stored approvals
// (GET /v1/admin/nodes/attached). Values come from node claims and are labelled as such.
func (a *nodeAttach) adminNodes() Map {
	now := a.now()
	a.mu.Lock()
	nodes := make([]Map, 0, len(a.peers))
	for _, p := range a.peers {
		h := claimsOf(p.caps)
		models := make([]string, 0, len(p.loaded))
		for m := range p.loaded {
			models = append(models, m)
		}
		sort.Strings(models)
		e := Map{
			"peer_id": p.peerID, "node_name": registryName(p.nodeName, p.peerID),
			"capabilities_received": p.caps != nil, "routed": p.node != nil,
			"claimed": Map{
				"vram_gb":   h.VRAMGB,
				"ram_gb":    h.RAMGB,
				"cpu_cores": h.CPUCores,
				// PRC-H-06 (R-067): expose the attestation level so operators can see
				// that hardware claims are self-reported until PRC-B-54 (HW) is built.
				"attestation_status": h.AttestationStatus,
			},
			"models": models, "last_seen_s": math.Round(now.Sub(p.lastSeen).Seconds()),
		}
		if q, _ := parseNodeQuantities(p.caps["quantities"]); len(q) > 0 { // OMS-N2: with their units, as the node wrote them
			e["claimed"].(Map)["quantities"] = quantitiesView(q)
		}
		nodes = append(nodes, e)
	}
	a.mu.Unlock()
	nodes = append(nodes, a.g.httpAdminNodes()...) // servers registered over HTTP, only while approval is on
	sort.Slice(nodes, func(i, j int) bool { return nodes[i]["peer_id"].(string) < nodes[j]["peer_id"].(string) })
	out := Map{"approval_required": a.approvals != nil, "nodes": nodes}
	if a.approvals != nil {
		for _, n := range nodes {
			appr, stored := a.approvals.get(n["peer_id"].(string))
			n["approved"] = stored && a.termsCurrent(appr)
			if stored && !a.termsCurrent(appr) {
				n["terms_outdated"] = true // approve again under the current terms
			}
		}
		out["approvals"] = a.approvals.list()
	}
	return out
}

// approve handles POST /v1/admin/nodes/approve. Body: peer_id (40 hex) and optional
// max_vram_gb, max_ram_gb, max_cpu_cores. A missing limit defaults to what the attached node
// claims now, so approving pins today's claim; a node that is not attached needs all three.
// Optional trust ("private", "trusted" or "public"; trust.go) is the node's level; without
// it the node gets GATEWAY_NODE_TRUST. Approving again replaces the level.
func (a *nodeAttach) approve(b Map, adminID string) (Map, *apiErr) {
	if a.approvals == nil {
		return nil, newErr(409, "node approval is off (set GATEWAY_NODE_REQUIRE_APPROVAL=true)", "failed_precondition")
	}
	pid, _ := b["peer_id"].(string)
	if !peerIDRe.MatchString(pid) {
		return nil, newErr(400, "peer_id must be 40 lowercase hex characters", "invalid_request")
	}
	a.mu.Lock()
	var claim *claimedHardware
	name := ""
	if p := a.peers[pid]; p != nil && p.caps != nil {
		h := claimsOf(p.caps)
		claim, name = &h, registryName(p.nodeName, p.peerID)
	}
	a.mu.Unlock()
	http, isHTTP := a.g.Reg.httpNodeOf(pid) // a server registered over HTTP (node_approval_http.go)
	if isHTTP {
		claim, name = &http.claimed, http.name
		if v := b["contributor_key"]; v != nil {
			// Credits are booked per attached peer; do not let the admin think this server earns any.
			return nil, newErr(400, "contributor_key is only for attached nodes", "invalid_request")
		}
	}
	limit := func(key string, def float64, max float64) (float64, bool) {
		v, has := b[key]
		if !has || v == nil {
			return def, claim != nil
		}
		f, isNum := v.(float64)
		if !isNum || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > max {
			return 0, false
		}
		return f, true
	}
	var def claimedHardware
	if claim != nil {
		def = *claim
	}
	vram, ok1 := limit("max_vram_gb", def.VRAMGB, maxApprovedVRAMGB)
	ram, ok2 := limit("max_ram_gb", def.RAMGB, maxApprovedRAMGB)
	cores, ok3 := limit("max_cpu_cores", float64(def.CPUCores), maxApprovedCores)
	if !ok1 || !ok2 || !ok3 || cores != math.Trunc(cores) {
		if claim == nil {
			return nil, newErr(400, "node is not attached: give max_vram_gb, max_ram_gb and max_cpu_cores (finite, >= 0)", "invalid_request")
		}
		return nil, newErr(400, "invalid limit", "invalid_request")
	}
	trust := ""
	if v, has := b["trust"]; has && v != nil {
		str, _ := v.(string)
		// SECURITY: exact allow-list; only an admin reaches this (CWE-20, NIST AC-6).
		if !validTrustName(str) {
			return nil, newErr(400, "trust must be private, trusted or public", "invalid_request")
		}
		trust = str
	}
	contributor := ""
	if v, has := b["contributor_key"]; has && v != nil {
		str, _ := v.(string)
		// SECURITY: allow-listed id of an existing non-admin key (CWE-20, NIST AC-6): credits must not raise an admin
		// key's reach, and a typo must not book credits to nobody.
		k := (*APIKey)(nil)
		if contributorKeyRe.MatchString(str) {
			k = a.g.Keys.lookup(str)
		}
		if k == nil || k.Role == "admin" {
			return nil, newErr(400, "contributor_key must be the id of an existing non-admin key", "invalid_request")
		}
		contributor = str
	}
	// PRC-B-31 (contributor_accounts.go): a node bound to a contributor account books credits to that account only;
	// with GATEWAY_CONTRIBUTOR_ACCOUNTS=require a public-level node must be bound first.
	contributor, ce := a.g.contribApproval(pid, contributor, a.levelOf(pid, nodeApproval{Trust: trust}))
	if ce != nil {
		return nil, ce
	}
	terms := a.g.Cfg.ContributorTermsVersion
	if terms != "" {
		// SECURITY: the admin confirms which terms the contributor accepted; only the version in force is taken.
		if v, _ := b["terms_version"].(string); v != terms {
			return nil, newErr(400, "terms_version must be the contributor terms in force ("+terms+")", "invalid_request")
		}
	}
	rec := nodeApproval{PeerID: pid, NodeName: name, MaxVRAMGB: vram, MaxRAMGB: ram, MaxCPUCores: int(cores),
		ApprovedAt: a.now().Unix(), ApprovedBy: adminID, Trust: trust, ContributorKey: contributor, TermsVersion: terms}
	if !validApproval(rec) {
		return nil, newErr(400, "invalid approval", "invalid_request")
	}
	if isHTTP {
		// SECURITY: the level first, then the approval, so the server never gets work at another level than the
		// approved one, also when the second step fails (fail closed, CWE-636).
		if _, _, _, err := a.g.Reg.SetNodeTrust(http.nodeID, a.trustFor(rec)); err != nil {
			return nil, sharedUnavailable(err)
		}
	}
	if err := a.approvals.put(rec); err != nil {
		log.Printf("node approval: storing approval for peer %s failed: %v", pid, err)
		return nil, newErr(503, "approval could not be stored", "unavailable")
	}
	// SECURITY: audit record (NIST AU-2): who approved which node with which limits.
	log.Printf("node approval: peer %s approved by key %s (max_vram_gb=%g max_ram_gb=%g max_cpu_cores=%d trust=%s contributor=%s terms=%s)",
		pid, adminID, rec.MaxVRAMGB, rec.MaxRAMGB, rec.MaxCPUCores, a.levelOf(pid, rec), rec.ContributorKey, rec.TermsVersion)
	a.mu.Lock()
	p := a.peers[pid]
	a.mu.Unlock()
	if p != nil {
		if err := a.syncNode(p, true); err != nil {
			log.Printf("node approval: routing peer %s failed: %v", pid, err)
		}
	}
	a.g.syncHTTPApprovals()
	// effective_trust: the level the node works at, which can be lower than the approval's (levelOf).
	return Map{"approved": rec, "effective_trust": a.levelOf(pid, rec).String()}, nil
}

// revoke handles DELETE /v1/admin/nodes/approved/{peer_id}: the approval is deleted and the
// node leaves routing at once. Its session stays, so it keeps polling and shows as awaiting
// approval; running jobs finish.
func (a *nodeAttach) revoke(pid, adminID string) (Map, *apiErr) {
	if a.approvals == nil {
		return nil, newErr(409, "node approval is off (set GATEWAY_NODE_REQUIRE_APPROVAL=true)", "failed_precondition")
	}
	found, err := a.approvals.remove(pid)
	if err != nil {
		log.Printf("node approval: removing approval for peer %s failed: %v", pid, err)
		return nil, newErr(503, "approval could not be removed", "unavailable")
	}
	if !found {
		return nil, newErr(404, "no approval for this peer", "not_found")
	}
	log.Printf("node approval: peer %s revoked by key %s", pid, adminID)
	a.unroute(pid)
	a.g.syncHTTPApprovals() // a server registered over HTTP is held again at once
	return Map{"revoked": true}, nil
}

// unroute removes peerID's routing entry, if any.
func (a *nodeAttach) unroute(peerID string) {
	a.mu.Lock()
	var n *Node
	if p := a.peers[peerID]; p != nil {
		n, p.node = p.node, nil
	}
	a.mu.Unlock()
	if n != nil {
		if err := a.g.Reg.Remove(n.ID); err != nil {
			log.Printf("node approval: removing peer %s from routing failed: %v", peerID, err)
		}
	}
}
