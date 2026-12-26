// orchestrator_slots.go - ADR-039 M3b-M3d: slot enrollment, class measurement, leases and the standby list of a
// Dev-Orchestrator (GATEWAY_ROLE=dev-orchestrator; the mode itself is orchestrator.go).
//
// Purpose: a Dev-Orchestrator lets nodes in without the enrollment token, but only into a free place of a capped slot
// pool (plan docs/features/multi-upstream-dev-orchestrators-plan.md section 4). This file is the slot board:
//   - M3b enrollment: a tokenless node's capabilities give its claimed class (the biggest catalog model it lists, by
//     the size in its name: big 600B+, medium 30B to under 600B, small under 30B) and engine (model_engine nexus-proxy
//     or nexus-runtime = Nexus, anything else = Ollama), and its sandbox OS (linux, windows, mac or universal). It gets
//     a place in its model pool and a tools place for each OS it offers, while they are free. With no free place it
//     goes to the standby list (up to the pool's cap); with no room there either it is refused and told why.
//   - M3c measurement: a model place is not used until the class is measured: the node's model_info answer for the
//     digest it lists gives the parameter count, an Ollama node must report enough memory for that many parameters, and
//     a short check prompt must answer within orchCheckTimeout. A node whose model measures smaller than it claimed, or
//     whose memory cannot hold it, has its key blocked here; a node that fails for other reasons waits a cool-down.
//   - M3d leases: a place is held while the node heartbeats. No heartbeat for 2 minutes ends the session (the node
//     signs in again); no work for 30 minutes, or 2 minutes of reporting standby for its main upstream, while another
//     node waits for that pool moves the holder to the standby list. Standby nodes are promoted, oldest first, when a
//     place frees, and get model work only as overflow (ranked after every slot holder) once measured.
//
// Owner nodes (the ones that hold the enrollment token) are outside the slots, as are the owner's own sandboxes
// (choice O6): only tokenless nodes are counted.
//
// Inputs / trust boundaries: the node's capabilities, heartbeats, model_info answer and check-prompt answer are all
// untrusted contributor data. Outputs: routing state on the registry entry (Node.orchHold, Node.orchOverflow), the
// tool records the node keeps, the advert's open_slots counts, the heartbeat answer's orchestrator_slot record, and the
// admin board (GET /v1/admin/orchestrator/slots).
//
// Security controls:
//   - CWE-345 / NIST SI-10: the class is measured before a model place is used; claims only decide where a node waits.
//     A proven over-claim blocks the node key here; blocked keys are refused at hello.
//   - CWE-770 / NIST SC-5: every pool, the standby list, the tokenless sessions, the measurements in flight
//     (orchMeasureMax), the refusal log and the block list are bounded.
//   - NIST AC-6: slot nodes stay at public trust (open enrollment rules) and a standby node gets no tool records, so it
//     cannot be sent code; the measurement itself is a normal public-origin job.
//   - CWE-200: the advert carries counts only; the admin board needs the admin key.
//   - CWE-117: refusal reasons are fixed texts built here, never node text.
//
// Accepted risks: the check prompt proves the model answers in time, not which model it is; a node can serve a smaller
// model under a bigger model's digest and name, and only the memory check and the answer time stand in its way. Blocks
// live in memory and end when the gateway restarts.
//
// Dependencies: Go standard library only.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched"
)

const (
	// orchLeaseBeat ends a slot session after this long without a heartbeat (plan 4.2).
	orchLeaseBeat = 2 * time.Minute
	// orchLeaseIdle releases a held place with no work for this long while another node waits for it (plan 4.2).
	orchLeaseIdle = 30 * time.Minute
	// orchUpstreamStandby moves a holder that has reported standby for its main upstream this long to the standby
	// list while another node waits for its pool (plan 4.2, O5).
	orchUpstreamStandby = 2 * time.Minute
	// orchCheckTimeout is the time limit of the check prompt (M3c).
	orchCheckTimeout = 120 * time.Second
	// orchMeasureBudget bounds one whole measurement: waiting for a measurement turn, model_info and the check.
	orchMeasureBudget = 5 * time.Minute
	// orchCooldown is how long a node that failed a measurement for a reason other than an over-claim waits.
	orchCooldown = 10 * time.Minute
	// orchMeasureMax is how many measurements run at once (CWE-770).
	orchMeasureMax = 4
	// orchBlockMax bounds the block list and orchRefusedMax the refusal log (CWE-770).
	orchBlockMax   = 4096
	orchRefusedMax = 32
	// orchMemGBPerB is the least memory (GB) one billion parameters need on an Ollama node: 4-bit weights.
	orchMemGBPerB = 0.5
	// orchCheckPrompt is the check prompt. Short, harmless and answerable by any chat model.
	orchCheckPrompt = "Reply with the single word: ready"
	// Entry states.
	slotHeld    = "held"
	slotStandby = "standby"
)

// orchBlockForever is the "until" of a block that lasts until the owner lifts it (POST
// /v1/admin/orchestrator/slots/unblock); without GATEWAY_ORCH_BLOCKS_FILE a restart also lifts it.
var orchBlockForever = time.Unix(1<<62, 0)

// orchClaim is what a node's capabilities say it brings: its model pool (by the claimed class of its biggest catalog
// model and its engine; "" when it serves no catalog model) and the sandbox OSes it offers tools places for.
type orchClaim struct {
	Pool    string   // model pool key (orchModelPools), "" = no model place wanted
	Engine  string   // "nexus" or "ollama"
	Model   string   // the model the class is measured on
	Digest  string   // its digest, as the node lists it
	ParamsB float64  // claimed size in billions of parameters (from the name), 0 when the name has none
	ToolsOS []string // sandbox OSes (orchSandboxOS order)
	// Swarm (ADR-039 M6): a Nexus node whose native lane reports it can join NEXUS swarms for inference
	// (`nexus_native.swarm`, ADR-038 E10 spec docs/features/nexus-swarm-grants.md 2.1). Such a node may hold a place in
	// the swarm half of its Nexus pool (choice O9).
	Swarm bool
}

// orchToolRecs are the tool records a node sent, kept while it holds no tools place so a promotion can give them back.
type orchToolRecs struct {
	caps    Map // the whole capabilities message (with its workspace record)
	sandbox *sandboxCaps
	net     *netCaps
	compose *composeCaps
}

// orchEntry is one tokenless node on the slot board. Guarded by nodeAttach.mu.
type orchEntry struct {
	claim     orchClaim
	state     string   // slotHeld or slotStandby
	pool      string   // model pool place held ("" = none)
	tools     []string // tools places held, one per OS
	measured  bool     // the model class was measured (M3c)
	measuring bool     // a measurement is running
	measuredB float64  // the measured size, billions of parameters
	// swarm: its model place is in the swarm half of its Nexus pool (M6): at most half of the pool's cap, and only
	// these nodes can be named in the hub's swarm grants once ADR-038 E10 is in.
	swarm    bool
	since    time.Time
	lastWork time.Time
	// upStandbySince is when the node started reporting standby for its main upstream (zero = it does not).
	upStandbySince time.Time
	saved          orchToolRecs
}

// orchBlock is a refused node key: until when, and why (a fixed text).
type orchBlock struct {
	until, at time.Time
	why       string
}

// orchBoard is the Dev-Orchestrator's slot board. Guarded by nodeAttach.mu.
type orchBoard struct {
	caps    OrchSlots
	entries map[string]*orchEntry
	blocked map[string]orchBlock
	refused []Map // newest last, at most orchRefusedMax
	// file is GATEWAY_ORCH_BLOCKS_FILE ("" = blocks in memory only); saveMu orders its writers
	// (orchestrator_blocks.go). saveMu is never taken while nodeAttach.mu is held.
	file   string
	saveMu sync.Mutex
}

func newOrchBoard(caps OrchSlots) *orchBoard {
	return &orchBoard{caps: caps, entries: map[string]*orchEntry{}, blocked: map[string]orchBlock{}}
}

// slotMode reports whether tokenless nodes come in through slots (dev-orchestrator mode).
func (a *nodeAttach) slotMode() bool { return a.slots != nil }

// orchClassOf delegates to internal/sched.OrchClassOf (PRC-F-28a).
func orchClassOf(b float64) string { return sched.OrchClassOf(b) }

// orchClassRank orders classes so a smaller measured class can be told from a larger one.
var orchClassRank = map[string]int{"small": 0, "medium": 1, "big": 2}

// orchEngineOf delegates to internal/sched.OrchEngineOf (PRC-F-28a).
func orchEngineOf(caps Map) string { return sched.OrchEngineOf(caps) }

// orchNameParams delegates to internal/sched.OrchNameParams (PRC-F-28a).
func orchNameParams(model string) float64 { return sched.OrchNameParams(model) }

// orchToolsOS returns the sandbox OSes a node offers tools places for: universal for the universal sandbox, else the
// runner's OS family (darwin -> mac). Empty for no runner.
func orchToolsOS(sb *sandboxCaps, plat *PlatformCaps) []string {
	if sb == nil {
		return nil
	}
	if sb.CopyKind == "universal" {
		return []string{"universal"}
	}
	p := sb.Platform
	if p == nil {
		p = plat
	}
	if p == nil {
		return nil
	}
	switch p.OS.Family {
	case "linux", "windows":
		return []string{p.OS.Family}
	case "darwin":
		return []string{"mac"}
	}
	return nil
}

// reportedSizes delegates to internal/sched.ReportedSizes (PRC-F-28a).
func reportedSizes(v any) map[string]float64 { return sched.ReportedSizes(v) }

// claimOf builds a node's claim from its loaded models (with the sizes it reported, else the size in the model name),
// capabilities and sandbox record.
//
// Only models the operator catalog allows (with the pinned digest, when one is pinned) count, because no other model
// is routed here anyway. SECURITY: every field is a claim; it decides only where the node waits (CWE-345).
func (a *nodeAttach) claimOf(loaded map[string]string, sizes map[string]float64, caps Map, sb *sandboxCaps, plat *PlatformCaps) orchClaim {
	c := orchClaim{Engine: orchEngineOf(caps), ToolsOS: orchToolsOS(sb, plat)}
	names := make([]string, 0, len(loaded))
	for name := range loaded {
		names = append(names, name)
	}
	sort.Strings(names) // equal sizes pick the same model every time
	for _, name := range names {
		digest := loaded[name]
		if pin, listed := a.g.Reg.catalog.PinnedDigest(name); !listed || (pin != "" && normDigest(digest) != pin) {
			continue
		}
		b, reported := sizes[name]
		if !reported {
			b = orchNameParams(name)
		}
		if c.Model == "" || b > c.ParamsB {
			c.Model, c.Digest, c.ParamsB = name, digest, b
		}
	}
	if c.Model != "" {
		c.Pool = orchClassOf(c.ParamsB) + "_" + c.Engine
		c.Swarm = c.Engine == "nexus" && orchSwarmCapable(caps)
	}
	return c
}

// orchSwarmCapable reports whether a node's capabilities say it can join NEXUS swarms for inference: a valid native
// lane record (nativeVersionOf) whose `swarm` holds a 64-hex key and `inference: true` (ADR-038 E10 spec 2.1; the node
// sends it only when its owner set nexus_swarm_grants).
// SECURITY: a claim like every capability (CWE-345). It only decides which half of the Nexus pool the node waits in;
// the node is still measured, and a swarm runs only on grants the hub signs for its own measured nodes (E10).
func orchSwarmCapable(caps Map) bool {
	if nativeVersionOf(caps) == "" {
		return false
	}
	// SECURITY: the same strict parser the grant path uses (nexus_swarm.go, E10): grants_v1 true, a 64-hex key, exact
	// types; anything else fails closed (CWE-345, CWE-20).
	rec := parseSwarmCaps(caps)
	return rec != nil && rec.Inference
}

// orchSwarmKey delegates to internal/sched.OrchSwarmKey (PRC-F-28a).
func orchSwarmKey(pool string) string { return sched.OrchSwarmKey(pool) }

// usedLocked counts the places held: per model pool, "tools" (all tools places) and "tools_<os>".
func (b *orchBoard) usedLocked() map[string]int {
	used := map[string]int{}
	for _, e := range b.entries {
		if e.pool != "" {
			used[e.pool]++
			if e.swarm {
				used[orchSwarmKey(e.pool)]++ // M6: the swarm half, counted inside its Nexus pool
			}
		}
		for _, os := range e.tools {
			used["tools"]++
			used["tools_"+os]++
		}
	}
	return used
}

// standbyKey is the list a waiting node queues on: its model pool, else "tools".
func standbyKey(c orchClaim) string {
	if c.Pool != "" {
		return c.Pool
	}
	return "tools"
}

// standbyRoomLocked reports whether the standby list for e's pool has room (up to the pool's cap; plan 4.2, O5).
func (b *orchBoard) standbyRoomLocked(e *orchEntry, self string) bool {
	key := standbyKey(e.claim)
	limit := b.caps.Tools
	if key != "tools" {
		limit = b.caps.Pools[key]
	}
	n := 0
	for id, x := range b.entries {
		if id != self && x.state == slotStandby && standbyKey(x.claim) == key {
			n++
		}
	}
	return n < limit
}

// takePlacesLocked gives e every free place it claims and does not hold yet: its model pool and one tools place per
// OS, within the per-OS and total tools caps. Returns whether anything was added.
func (b *orchBoard) takePlacesLocked(e *orchEntry) bool {
	used := b.usedLocked()
	added := false
	if e.claim.Pool != "" && e.pool == "" && used[e.claim.Pool] < b.caps.Pools[e.claim.Pool] {
		e.pool, added = e.claim.Pool, true
		// M6 (choice O9): a swarm-capable node takes a swarm place while the swarm half (cap/2) has room; otherwise it
		// holds the place as a single node and is not offered for swarms.
		if sk := orchSwarmKey(e.pool); e.claim.Swarm && sk != "" && used[sk] < b.caps.Pools[e.pool]/2 {
			e.swarm = true
		}
	}
	for _, os := range e.claim.ToolsOS {
		if containsStr(e.tools, os) {
			continue
		}
		if used["tools_"+os] < b.caps.ToolsPerOS && used["tools"] < b.caps.Tools {
			e.tools = append(e.tools, os)
			used["tools_"+os]++
			used["tools"]++
			added = true
		}
	}
	return added
}

// placeLocked (re)places e from scratch: places when free, else the standby list, else refused (false).
func (b *orchBoard) placeLocked(id string, e *orchEntry, now time.Time) bool {
	e.pool, e.tools, e.swarm = "", nil, false
	if b.takePlacesLocked(e) {
		e.state = slotHeld
	} else if b.standbyRoomLocked(e, id) {
		e.state = slotStandby
	} else {
		return false
	}
	e.since = now
	return true
}

// waitingLocked reports whether a standby node that could be promoted (its upstream is not busy) waits for key.
func (a *nodeAttach) waitingLocked(key string) bool {
	for id, x := range a.slots.entries {
		if x.state != slotStandby || standbyKey(x.claim) != key {
			continue
		}
		if p := a.peers[id]; p != nil && !(p.upLoad.Known && p.upLoad.Standby) {
			return true
		}
	}
	return false
}

// promoteLocked fills free places: standby nodes oldest first (skipping ones whose main upstream is busy), then holders
// that still miss a place they claim. Returns the peers whose places changed.
func (a *nodeAttach) promoteLocked(now time.Time) []string {
	ids := make([]string, 0, len(a.slots.entries))
	for id := range a.slots.entries {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		x, y := a.slots.entries[ids[i]], a.slots.entries[ids[j]]
		if (x.state == slotStandby) != (y.state == slotStandby) {
			return x.state == slotStandby
		}
		if !x.since.Equal(y.since) {
			return x.since.Before(y.since)
		}
		return ids[i] < ids[j]
	})
	var changed []string
	for _, id := range ids {
		e, p := a.slots.entries[id], a.peers[id]
		if p == nil || (e.state == slotStandby && p.upLoad.Known && p.upLoad.Standby) {
			continue
		}
		if a.slots.takePlacesLocked(e) {
			if e.state == slotStandby {
				e.state, e.since = slotHeld, now
				log.Printf("node attach: peer %s promoted from the standby list to a slot", id)
			}
			changed = append(changed, id)
		}
	}
	return changed
}

// noteLocked records a refusal or release for the board (bounded; fixed texts only, CWE-117).
func (b *orchBoard) noteLocked(id, why string, now time.Time) {
	b.refused = append(b.refused, Map{"at": now.UTC().Format(time.RFC3339), "peer_id": id, "reason": why})
	if len(b.refused) > orchRefusedMax {
		b.refused = b.refused[len(b.refused)-orchRefusedMax:]
	}
}

// blockLocked refuses id's key until until (orchBlockForever for a proven over-claim). The list is bounded: expired
// blocks go first, then the oldest one (CWE-770).
func (b *orchBoard) blockLocked(id, why string, now, until time.Time) {
	if _, ok := b.blocked[id]; !ok && len(b.blocked) >= orchBlockMax {
		oldest := ""
		for k, v := range b.blocked {
			if !now.Before(v.until) {
				delete(b.blocked, k)
				oldest = ""
				break
			}
			if oldest == "" || v.at.Before(b.blocked[oldest].at) {
				oldest = k
			}
		}
		if oldest != "" {
			delete(b.blocked, oldest)
		}
	}
	b.blocked[id] = orchBlock{until: until, at: now, why: why}
}

// blockedLocked returns why id may not enroll now ("" = it may).
func (b *orchBoard) blockedLocked(id string, now time.Time) string {
	x, ok := b.blocked[id]
	if !ok {
		return ""
	}
	if !now.Before(x.until) {
		delete(b.blocked, id)
		return ""
	}
	return x.why
}

// maxSlotPeers bounds the tokenless sessions and hellos of a Dev-Orchestrator: every place plus a full standby list.
func (b *orchBoard) maxSlotPeers() int {
	n := b.caps.Tools
	for _, p := range orchModelPools {
		n += b.caps.Pools[p.Key]
	}
	return min(2*n, maxAttachedPeers)
}

// slotAdmit places a tokenless node from its capabilities (M3b). It returns the tool records the node keeps (none while
// it holds no tools place) or the refusal to answer with.
//
// p is the authenticated peer; b, sb, nt, ct are the capabilities and the records already validated by capabilities().
// SECURITY: a node with no place and no standby room is refused and its session ended (CWE-770); a standby node keeps
// no tool record, so no code path can send it code (NIST AC-6).
func (a *nodeAttach) slotAdmit(p *attachedPeer, b Map, sb *sandboxCaps, nt *netCaps, ct *composeCaps,
	plat *PlatformCaps, role string) (Map, *sandboxCaps, *netCaps, *composeCaps, *apiErr) {
	tmp := &attachedPeer{role: role}
	setLoaded(tmp, b["loaded"])
	claim := a.claimOf(tmp.loaded, reportedSizes(b["loaded"]), b, sb, plat)
	now := a.now()
	a.mu.Lock()
	id := p.peerID
	e := a.slots.entries[id]
	if e == nil {
		e = &orchEntry{lastWork: now}
	}
	saved := orchToolRecs{caps: b, sandbox: sb, net: nt, compose: ct}
	same := a.slots.entries[id] != nil && e.claim.Pool == claim.Pool && e.claim.Model == claim.Model &&
		e.claim.Digest == claim.Digest && strings.Join(e.claim.ToolsOS, ",") == strings.Join(claim.ToolsOS, ",")
	e.saved = saved
	if !same {
		// A new node, or one whose models or sandbox changed: place again and measure again (M3c).
		e.claim, e.measured, e.measuredB = claim, false, 0
		if claim.Pool == "" && len(claim.ToolsOS) == 0 {
			delete(a.slots.entries, id)
			a.slots.noteLocked(id, "refused: no catalog model and no sandbox to offer", now)
			a.mu.Unlock()
			a.endSlotSession(id)
			return nil, nil, nil, nil, newErr(403, "nothing this Dev-Orchestrator can use: no catalog model and no sandbox", "permission_denied")
		}
		if !a.slots.placeLocked(id, e, now) {
			delete(a.slots.entries, id)
			a.slots.noteLocked(id, "refused: the pool and its standby list are full", now)
			a.mu.Unlock()
			a.endSlotSession(id)
			log.Printf("node attach: peer %s refused: no free slot or standby place for its class", id)
			er := newErr(503, "no free slot for this node's class", "registry_full")
			er.retry = 300
			return nil, nil, nil, nil, er
		}
		a.slots.entries[id] = e
		log.Printf("node attach: peer %s %s (pool %q, tools %v)", id, map[string]string{slotHeld: "took a slot",
			slotStandby: "is on the standby list"}[e.state], e.pool, e.tools)
	}
	hasTools := len(e.tools) > 0
	a.mu.Unlock()
	if !hasTools {
		// SECURITY: no tools place, no tool records (NIST AC-6, CM-7).
		return withoutWorkspace(b), nil, nil, nil, nil
	}
	return b, sb, nt, ct, nil
}

// slotRoutingLocked returns the routing state of a slot node: the reason it gets no model work yet ("" = none) and
// whether its model work is overflow only. Caller holds a.mu. SECURITY: fail closed: a tokenless node with no entry
// gets no model work.
func (a *nodeAttach) slotRoutingLocked(id string) (hold string, overflow bool) {
	p := a.peers[id]
	if a.slots == nil || p == nil || !p.open {
		return "", false
	}
	e := a.slots.entries[id]
	switch {
	case e == nil:
		return "node holds no Dev-Orchestrator slot", false
	case e.claim.Pool == "":
		return "", false
	case !e.measured:
		return "slot class is being measured (ADR-039 M3c)", false
	}
	return "", e.pool == ""
}

// slotSwarmLocked reports whether peer id may be a member of a swarm grant here (ADR-039 M6). Outside slot mode, and
// for the owner's own token nodes (not open), the E10 rules alone decide. A tokenless slot node must hold a measured
// pool place and a swarm place (the swarm half, choice O9). Caller holds a.mu.
// SECURITY: fail closed: a slot node with no entry, still being measured, on standby or outside the swarm half never
// joins a grant, so helpers cannot be drawn into more work than their place allows (NIST AC-6, CWE-770).
func (a *nodeAttach) slotSwarmLocked(id string) bool {
	p := a.peers[id]
	if a.slots == nil || p == nil || !p.open {
		return true
	}
	e := a.slots.entries[id]
	return e != nil && e.swarm && e.measured && e.state == slotHeld && e.pool != ""
}

// slotMeasureLocked marks e as measuring and reports whether a measurement should start: the node is routed, has a
// model to measure, and none is running. Caller holds a.mu.
func (a *nodeAttach) slotMeasureLocked(id string) bool {
	if a.slots == nil {
		return false
	}
	e, p := a.slots.entries[id], a.peers[id]
	if e == nil || p == nil || p.node == nil || e.claim.Pool == "" || e.measured || e.measuring {
		return false
	}
	e.measuring = true
	return true
}

// slotWorkLocked records that work was sent to id (lease idle clock, M3d). Caller holds a.mu.
func (a *nodeAttach) slotWorkLocked(id, typ string) {
	if a.slots == nil || typ == "model_info" {
		return
	}
	if e := a.slots.entries[id]; e != nil {
		e.lastWork = a.now()
	}
}

// slotUpstreamLocked tracks how long a slot node has reported standby for its main upstream. Caller holds a.mu.
func (a *nodeAttach) slotUpstreamLocked(id string, up upstreamLoad) {
	if a.slots == nil {
		return
	}
	e := a.slots.entries[id]
	switch {
	case e == nil:
	case up.Known && up.Standby:
		if e.upStandbySince.IsZero() {
			e.upStandbySince = a.now()
		}
	default:
		e.upStandbySince = time.Time{}
	}
}

// slotStatusLocked is the heartbeat answer's orchestrator_slot record (nil for a node outside the slots), so the node
// knows whether it holds a place, waits on the standby list or is being measured. Caller holds a.mu.
func (a *nodeAttach) slotStatusLocked(id string) Map {
	if a.slots == nil {
		return nil
	}
	e := a.slots.entries[id]
	if e == nil {
		return nil
	}
	st := e.state
	if st == slotHeld && e.claim.Pool != "" && !e.measured {
		st = "measuring"
	}
	tools := append([]string{}, e.tools...)
	return Map{"state": st, "pool": e.pool, "tools": tools}
}

// slotFilled returns the places held per pool for the advert's open_slots (orchestrator.go openSlots).
func (a *nodeAttach) slotFilled() map[string]int {
	if a == nil || a.slots == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.slots.usedLocked()
}

// endSlotSession forgets id's session and takes it out of routing, so its next request is refused and it must sign
// in again (hello applies the block list and the caps). Its slot entry must already be gone.
func (a *nodeAttach) endSlotSession(id string) {
	a.mu.Lock()
	var n *Node
	if p := a.peers[id]; p != nil {
		n = p.node
		delete(a.sessions, p.tokenHash)
		delete(a.peers, id)
	}
	a.mu.Unlock()
	if n != nil {
		_ = a.g.Reg.Remove(n.ID)
	}
}

// slotApply brings the routing of the given peers in line with their entries: tool records given back on a tools
// place or taken away without one (then the registry entry is rebuilt), and the model routing state otherwise.
func (a *nodeAttach) slotApply(ids []string) {
	for _, id := range ids {
		a.mu.Lock()
		p, e := a.peers[id], a.slots.entries[id]
		if p == nil || e == nil {
			a.mu.Unlock()
			continue
		}
		rebuild := false
		if len(e.tools) > 0 && p.sandbox == nil && p.net == nil && p.compose == nil &&
			(e.saved.sandbox != nil || e.saved.net != nil || e.saved.compose != nil) {
			p.caps, p.sandbox, p.net, p.compose = e.saved.caps, e.saved.sandbox, e.saved.net, e.saved.compose
			a.dropStaleProbeLocked(p)
			rebuild = true
		} else if len(e.tools) == 0 && (p.sandbox != nil || p.net != nil || p.compose != nil) {
			// SECURITY: a node that lost its tools place keeps no tool record (NIST AC-6).
			p.caps, p.sandbox, p.net, p.compose = withoutWorkspace(p.caps), nil, nil, nil
			a.dropStaleProbeLocked(p)
			rebuild = true
		}
		hold, over := a.slotRoutingLocked(id)
		n := p.node
		a.mu.Unlock()
		if rebuild {
			if err := a.syncNode(p, true); err != nil {
				log.Printf("node attach: registry update failed for peer %s", id)
			}
		} else if n != nil {
			a.g.Reg.SetOrchState(n, hold, over)
		}
	}
}

// slotSweep runs the leases (M3d), from the maintenance loop: sessions silent for orchLeaseBeat end; holders idle for
// orchLeaseIdle, or on standby for their main upstream for orchUpstreamStandby, while another node waits for their
// pool go to the standby list; then free places go to waiting nodes.
func (a *nodeAttach) slotSweep() {
	if a == nil || a.slots == nil {
		return
	}
	now := a.now()
	var end, changed []string
	a.mu.Lock()
	for id, e := range a.slots.entries {
		p := a.peers[id]
		if p == nil {
			delete(a.slots.entries, id) // the session was pruned: its places are free
			continue
		}
		if now.Sub(latest(p.lastSeen, p.lastContact)) > orchLeaseBeat && len(p.jobs) == 0 {
			delete(a.slots.entries, id)
			a.slots.noteLocked(id, "lease ended: no heartbeat for 2 minutes", now)
			end = append(end, id)
			continue
		}
		if e.state != slotHeld || !a.waitingLocked(standbyKey(e.claim)) {
			continue
		}
		why := ""
		switch {
		case now.Sub(latest(e.lastWork, e.since)) > orchLeaseIdle && len(p.jobs) == 0:
			why = "lease released: no work for 30 minutes while others waited"
		case !e.upStandbySince.IsZero() && now.Sub(e.upStandbySince) > orchUpstreamStandby:
			why = "moved to standby: its main upstream kept it busy while others waited"
		default:
			continue
		}
		// The holder goes to the back of the standby list, so the node that waited longest takes its place first;
		// when the standby list then has no room for it, its session ends.
		a.slots.noteLocked(id, why, now)
		e.pool, e.tools, e.swarm, e.state, e.since = "", nil, false, slotStandby, now
		changed = append(changed, id)
		changed = append(changed, a.promoteLocked(now)...)
		if e.state == slotStandby && !a.slots.standbyRoomLocked(e, id) {
			delete(a.slots.entries, id)
			end = append(end, id)
		}
	}
	changed = append(changed, a.promoteLocked(now)...)
	// A measurement that did not finish (the node was not routed yet, or the gateway was busy) is tried again.
	var measure []string
	for id := range a.slots.entries {
		if a.slotMeasureLocked(id) {
			measure = append(measure, id)
		}
	}
	a.mu.Unlock()
	for _, id := range measure {
		go a.measureSlot(id)
	}
	for _, id := range end {
		log.Printf("node attach: peer %s slot session ended (lease)", id)
		a.endSlotSession(id)
	}
	a.slotApply(changed)
}

// orchVerdict is the result of one class measurement.
type orchVerdict struct {
	paramsB float64
	fail    string // "" = passed; else a fixed reason text
	block   bool   // a proven over-claim: block the key until restart
}

// measureSlot measures the class of a slot node (M3c) and applies the verdict. Runs in its own goroutine.
func (a *nodeAttach) measureSlot(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), orchMeasureBudget)
	defer cancel()
	v := orchVerdict{fail: "measurement did not run in time"}
	model, digest := "", ""
	defer func() { a.slotVerdict(id, model, digest, v) }()
	// SECURITY: bounded measurements in flight (CWE-770).
	select {
	case a.slotSem <- struct{}{}:
		defer func() { <-a.slotSem }()
	case <-ctx.Done():
		return
	case <-a.g.stop:
		v.fail = ""
		return
	}
	a.mu.Lock()
	e, p := a.slots.entries[id], a.peers[id]
	if e == nil || p == nil || p.node == nil {
		a.mu.Unlock()
		v.fail = ""
		return
	}
	model, digest = e.claim.Model, p.loaded[e.claim.Model]
	n, claimed, engine := p.node, e.claim.ParamsB, e.claim.Engine
	h := claimsOf(p.caps)
	devs := devicesOf(p.caps, 0)
	a.mu.Unlock()
	if digest == "" {
		v.fail = ""
		return // the model went away; the next capabilities place it again
	}
	v = a.measureClass(ctx, id, n, model, digest, claimed, engine, h.RAMGB+sumOf(devs))
}

// sumOf delegates to internal/sched.SumOf (PRC-F-28a).
func sumOf(xs []float64) float64 { return sched.SumOf(xs) }

// measureClass runs the three checks of M3c on node n for model / digest: model_info's parameter count, the memory
// check for Ollama nodes and the timed check prompt.
//
// SECURITY: everything the node answers is untrusted: model_info passes sanitizeModelInfo, the count must be a whole
// number in range, and only a proven over-claim blocks (CWE-345, CWE-20).
func (a *nodeAttach) measureClass(ctx context.Context, id string, n *Node, model, digest string, claimedB float64,
	engine string, memGB float64) orchVerdict {
	if !n.ModelInfo {
		return orchVerdict{fail: "cannot be measured: the node does not answer model_info"}
	}
	offline := a.offlineAfter()
	a.mu.Lock()
	p := a.peers[id]
	if p == nil || p.node != n {
		a.mu.Unlock()
		return orchVerdict{}
	}
	cid, ch, queued := a.enqueueLocked(p, "model_info", Map{"request_id": "mi_" + randHex(8), "model_digest": digest, "origin": "public"}, true)
	sess := p.tokenHash
	a.mu.Unlock()
	if !queued {
		return orchVerdict{fail: "measurement failed: the node's command queue is full"}
	}
	res, reason := a.waitResultUntil(ctx, ch, id, sess, cid, offline, offline+showTimeout)
	if reason != "" {
		return orchVerdict{fail: "measurement failed: no model_info answer in time"}
	}
	if ok, _ := res["ok"].(bool); !ok {
		return orchVerdict{fail: "measurement failed: the node did not serve the digest it lists"}
	}
	b := orchParamsB(sanitizeModelInfo(res["model_info"]))
	if b <= 0 {
		return orchVerdict{fail: "measurement failed: model_info gave no parameter count"}
	}
	measured, claimed := orchClassOf(b), orchClassOf(claimedB)
	if orchClassRank[measured] < orchClassRank[claimed] {
		// SECURITY: a node that claimed a bigger class than its model measures is blocked (CWE-345).
		return orchVerdict{paramsB: b, fail: "blocked: the model measures " + measured + " but the node claimed " + claimed, block: true}
	}
	if engine == "ollama" && memGB < b*orchMemGBPerB {
		// SECURITY: an Ollama node must hold the whole model; one that reports less memory than 4-bit weights need
		// cannot be serving it (CWE-345). Nexus nodes may slice a model over a swarm, so they are not held to this.
		return orchVerdict{paramsB: b, fail: "blocked: the model is larger than the memory the node reports", block: true}
	}
	cctx, cancel := context.WithTimeout(ctx, orchCheckTimeout)
	defer cancel()
	resp, err := a.dispatch(cctx, n, Map{"model": model, "stream": false,
		"messages": []any{Map{"role": "user", "content": orchCheckPrompt}}, "options": Map{"num_predict": 16.0}})
	if err != nil || resp == nil {
		return orchVerdict{paramsB: b, fail: "measurement failed: the check prompt took longer than 120 seconds"}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var out struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(bytes.NewReader(body)).Decode(&out) != nil || strings.TrimSpace(out.Message.Content) == "" {
		return orchVerdict{paramsB: b, fail: "measurement failed: the check prompt got no answer"}
	}
	return orchVerdict{paramsB: b}
}

// orchParamsB delegates to internal/sched.OrchParamsB (PRC-F-28a).
func orchParamsB(meta Map) float64 { return sched.OrchParamsB(meta) }

// slotVerdict applies a measurement: a pass marks the class measured and moves the node to the pool it measures in
// (when that is bigger than claimed); a failure ends the session and blocks the key (until restart for an over-claim,
// for orchCooldown otherwise).
func (a *nodeAttach) slotVerdict(id, model, digest string, v orchVerdict) {
	now := a.now()
	a.mu.Lock()
	e, p := a.slots.entries[id], a.peers[id]
	if e != nil {
		e.measuring = false
	}
	if e == nil || p == nil || model == "" || e.claim.Model != model || p.loaded[model] != digest {
		a.mu.Unlock()
		return // the node changed what it serves: its next capabilities start a new measurement
	}
	if v.fail != "" {
		until := now.Add(orchCooldown)
		if v.block {
			until = orchBlockForever
		}
		delete(a.slots.entries, id)
		a.slots.blockLocked(id, v.fail, now, until)
		a.slots.noteLocked(id, v.fail, now)
		changed := a.promoteLocked(now)
		a.mu.Unlock()
		log.Printf("node attach: peer %s slot measurement: %s", id, v.fail)
		a.endSlotSession(id)
		a.slotApply(changed)
		a.saveSlotBlocks() // the block outlives a restart when GATEWAY_ORCH_BLOCKS_FILE is set
		return
	}
	e.measured, e.measuredB = true, v.paramsB
	var changed []string
	if pool := orchClassOf(v.paramsB) + "_" + e.claim.Engine; pool != e.claim.Pool {
		// The model is bigger than its name said: it belongs to the bigger pool.
		e.claim.Pool = pool
		if !a.slots.placeLocked(id, e, now) {
			delete(a.slots.entries, id)
			a.slots.noteLocked(id, "refused: the measured class's pool and standby list are full", now)
			changed = a.promoteLocked(now)
			a.mu.Unlock()
			a.endSlotSession(id)
			a.slotApply(changed)
			return
		}
	}
	changed = append(a.promoteLocked(now), id)
	a.mu.Unlock()
	log.Printf("node attach: peer %s slot class measured: %.1fB parameters", id, v.paramsB)
	a.slotApply(changed)
}

// slotBoard is the admin view of the slot board (GET /v1/admin/orchestrator/slots): caps, places held, the advert's
// open places, each slot node and the recent refusals. SECURITY: admin key only; peer ids are key hashes and node
// names are labelled as the node's own claim (CWE-200).
func (a *nodeAttach) slotBoard() Map {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	used := a.slots.usedLocked()
	nodes := []Map{}
	for id, e := range a.slots.entries {
		st := a.slotStatusLocked(id)
		name := ""
		if p := a.peers[id]; p != nil {
			name = p.nodeName
		}
		st["peer_id"], st["node_name_claimed"], st["claimed_pool"], st["claimed_params_b"] = id, name, e.claim.Pool, e.claim.ParamsB
		st["claimed_tools"], st["measured_params_b"], st["since"] = append([]string{}, e.claim.ToolsOS...), e.measuredB, e.since.UTC().Format(time.RFC3339)
		st["last_work"] = e.lastWork.UTC().Format(time.RFC3339)
		st["swarm"], st["claimed_swarm"] = e.swarm, e.claim.Swarm // M6
		nodes = append(nodes, st)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i]["peer_id"].(string) < nodes[j]["peer_id"].(string) })
	caps := Map{"tools": a.slots.caps.Tools, "tools_per_os": a.slots.caps.ToolsPerOS}
	for _, p := range orchModelPools {
		caps[p.Key] = a.slots.caps.Pools[p.Key]
	}
	blocked := 0
	for _, b := range a.slots.blocked {
		if now.Before(b.until) {
			blocked++
		}
	}
	return Map{"caps": caps, "used": used, "open_slots": openSlots(a.slots.caps, used), "nodes": nodes,
		"recent": append([]Map{}, a.slots.refused...), "blocked_keys": blocked, "blocked": a.slots.blockedViewLocked(now)}
}
