package gateway

// fleet_dispatch.go — SHP-N6 "Smart dispatch across my fleet", first slice (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md
// section 4.7; feature page docs/features/fleet-dispatch.md): a READ-ONLY answer to "where should this run?" over the
// machines of the caller's own fleet, from data this gateway already holds. It starts nothing and changes nothing.
//
//	POST /v1/fleet/dispatch {"ask": {signed fleet.Ask}}
//	  -> {object:"fleet.dispatch", fleet_id, model, ranked:[...best first], unavailable:[...], not_known:[...]}
//
// A machine is a live member of the caller's fleet log (SHP-N1, fleet_log.go) whose device key is also the identity
// key of a node attached to this gateway: the fleet's device id and the node's peer id are the same hash of the same
// key, and the node proved that key when it attached (node_attach.go). The ranking uses only what the registry
// already has for that node: its own job limits and in-flight count (free slots), its hardware claims, its fit card
// (fit_routing.go) and the kind of session it has with this gateway.
//
// Trust boundaries and controls:
//   - Who may ask (NIST AC-3, CWE-285, CWE-639): a user or admin API key selects the log, exactly as the other fleet
//     routes (there is no fleet or account id in the route), AND the body must carry an ask signed by a device that
//     is a live member of that log. A removed device, a device of another fleet, or a key with no log gets nothing.
//   - No leak of other fleets' machines (CWE-200, CWE-203): candidates are built from the caller's member list only.
//     A node that is not a member's device is never read into the answer, is not counted, and does not change the
//     order. A member with no node here is "offline", whatever else is attached to this gateway.
//   - Replay (CWE-294): the ask names the fleet, is valid for fleet.AskWindow around its issued_at and carries a
//     nonce this gateway remembers for that time (bounded; a full table refuses new asks, fail closed).
//   - Input (CWE-20, CWE-770): POST only, 4 KiB body, strict JSON, every ask field allow-listed (internal/fleet).
//     Asks are rate limited per API key like writes (g.enforce).
//   - What the numbers are worth: slots, hardware and fit rates are the nodes' own claims unless the fit source says
//     "measured" or "signed". The answer says so per row (fit_source) and lists what the gateway does not know
//     (not_known). It is advice for the person's own machines, not a trust decision.
//   - Logs: key id, fleet id prefix and counts only (CWE-532).
//
// Dependencies: Go standard library and internal/fleet.

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/fleet"
)

const (
	fleetDispatchRoute  = "/v1/fleet/dispatch"
	fleetAskBodyLimit   = 4 << 10
	fleetAskMaxNonces   = 8192
	dispatchPathHere    = "attached"      // the node's session is on this gateway replica
	dispatchPathReplica = "other_replica" // the node's session is on another replica of this gateway
)

// Reasons a member is not in the ranked list. Fixed words, the whole vocabulary.
const (
	dispatchOffline      = "offline"        // no node with this device key is attached here
	dispatchOutOfService = "out_of_service" // expired, quarantined or draining
	dispatchStandby      = "standby"        // the node says its main upstream is busy
	dispatchBusy         = "busy"           // the node's own job limit is reached
	dispatchModelMissing = "model_missing"  // the node does not list the model
	dispatchVRAMTooSmall = "vram_too_small" // less GPU memory than asked for
)

// dispatchNotKnown is what the ranking would want and this gateway does not hold. It is part of every answer, so
// nobody reads more into the order than is there.
var dispatchNotKnown = []string{
	"network path quality: the gateway knows only the kind of session a node has with it, not round-trip time, " +
		"relay or direct path, or LAN or internet",
	"free GPU memory right now: vram_gb is the node's total claim",
	"machines of the fleet that are not attached to this gateway as nodes: they are listed as offline",
	"verified hardware: hardware values are the nodes' own claims",
}

// dispatchCandidate is one machine of the fleet as the ranking sees it. Built by fleetCandidates, or by a test.
type dispatchCandidate struct {
	DeviceID, Label, Node string
	Attached              bool   // a node with this device key is registered here
	InService             bool   // the scheduler would use it
	Standby               bool   // its own upstream report says standby
	Path                  string // dispatchPathHere or dispatchPathReplica
	Inflight              int
	Free                  int // jobs the node says it can still take; -1 = it reported no limit
	VRAMGB, RAMGB         float64
	CPUCores              int
	HasModel              bool
	DecodeTPS             float64 // fit rate for the asked model; 0 = none
	FitSource             string  // "measured", "signed", "card", "node" or ""
}

// freeSlots is the number of jobs the machine says it can still take, or -1 when it reported no limit.
func (c dispatchCandidate) freeSlots() int { return max(-1, c.Free) }

// dispatchRow is one ranked machine in the answer.
type dispatchRow struct {
	Rank      int      `json:"rank"`
	DeviceID  string   `json:"device_id"`
	Label     string   `json:"label,omitempty"`
	Node      string   `json:"node"`
	FreeSlots *int     `json:"free_slots"` // null = the node reported no limit
	Inflight  int      `json:"inflight"`
	VRAMGB    float64  `json:"vram_gb"`
	RAMGB     float64  `json:"ram_gb"`
	CPUCores  int      `json:"cpu_cores"`
	HasModel  bool     `json:"has_model"`
	DecodeTPS float64  `json:"decode_tps"`
	FitSource string   `json:"fit_source,omitempty"`
	Path      string   `json:"path"`
	Why       []string `json:"why"`
}

// dispatchOut is one member that cannot take the job now.
type dispatchOut struct {
	DeviceID string `json:"device_id"`
	Label    string `json:"label,omitempty"`
	Reason   string `json:"reason"`
}

// dispatchReason says why c cannot take the job now ("" = it can).
func dispatchReason(c dispatchCandidate, model string, minVRAMGB int) string {
	switch {
	case !c.Attached:
		return dispatchOffline
	case !c.InService:
		return dispatchOutOfService
	case c.Standby:
		return dispatchStandby
	case model != "" && !c.HasModel:
		return dispatchModelMissing
	case minVRAMGB > 0 && c.VRAMGB < float64(minVRAMGB):
		return dispatchVRAMTooSmall
	case c.freeSlots() == 0:
		return dispatchBusy
	}
	return ""
}

// idleClass orders by free capacity: 0 = says it has a free slot, 1 = no limit reported and nothing running,
// 2 = no limit reported and something running.
func idleClass(c dispatchCandidate) int {
	switch {
	case c.freeSlots() > 0:
		return 0
	case c.Inflight == 0:
		return 1
	}
	return 2
}

// rankDispatch orders the machines that can take the job, best first, and lists the others with a reason.
//
// The order is a plain list of rules, applied one after the other, so a person can see why a machine came first:
//  1. free capacity: a reported free slot, then no limit and idle, then no limit and busy;
//  2. fit: the higher decode rate for the asked model (machines without a rate after those with one);
//  3. network path: a session on this replica before one on another replica;
//  4. load: fewer jobs in flight, then more free slots;
//  5. hardware claims: more GPU memory, then more RAM, then more CPU cores;
//  6. the device id, so equal machines always come in the same order.
//
// Security: a pure function of its arguments. It reads nothing else, so it cannot bring a machine into the answer
// that the caller did not pass in (CWE-200).
func rankDispatch(cands []dispatchCandidate, model string, minVRAMGB int) ([]dispatchRow, []dispatchOut) {
	var can []dispatchCandidate
	out := []dispatchOut{}
	for _, c := range cands {
		if r := dispatchReason(c, model, minVRAMGB); r != "" {
			out = append(out, dispatchOut{DeviceID: c.DeviceID, Label: c.Label, Reason: r})
			continue
		}
		can = append(can, c)
	}
	sort.SliceStable(can, func(i, j int) bool {
		a, b := can[i], can[j]
		if x, y := idleClass(a), idleClass(b); x != y {
			return x < y
		}
		if a.DecodeTPS != b.DecodeTPS {
			return a.DecodeTPS > b.DecodeTPS
		}
		if (a.Path == dispatchPathHere) != (b.Path == dispatchPathHere) {
			return a.Path == dispatchPathHere
		}
		if a.Inflight != b.Inflight {
			return a.Inflight < b.Inflight
		}
		if a.freeSlots() != b.freeSlots() {
			return a.freeSlots() > b.freeSlots()
		}
		if a.VRAMGB != b.VRAMGB {
			return a.VRAMGB > b.VRAMGB
		}
		if a.RAMGB != b.RAMGB {
			return a.RAMGB > b.RAMGB
		}
		if a.CPUCores != b.CPUCores {
			return a.CPUCores > b.CPUCores
		}
		return a.DeviceID < b.DeviceID
	})
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	rows := make([]dispatchRow, 0, len(can))
	for i, c := range can {
		row := dispatchRow{Rank: i + 1, DeviceID: c.DeviceID, Label: c.Label, Node: c.Node, Inflight: c.Inflight,
			VRAMGB: round2(c.VRAMGB), RAMGB: round2(c.RAMGB), CPUCores: c.CPUCores, HasModel: c.HasModel,
			DecodeTPS: round2(c.DecodeTPS), FitSource: c.FitSource, Path: c.Path, Why: []string{}}
		if f := c.freeSlots(); f >= 0 {
			row.FreeSlots = &f
		}
		// Fixed words that name the facts behind the place (never free text from a node, CWE-117).
		switch idleClass(c) {
		case 0:
			row.Why = append(row.Why, "free_slot")
		case 1:
			row.Why = append(row.Why, "idle_no_limit_reported")
		default:
			row.Why = append(row.Why, "running_no_limit_reported")
		}
		if c.DecodeTPS > 0 {
			row.Why = append(row.Why, "fit_"+c.FitSource)
		} else if model != "" {
			row.Why = append(row.Why, "no_fit_rate")
		}
		if c.Path != dispatchPathHere {
			row.Why = append(row.Why, "via_other_replica")
		}
		rows = append(rows, row)
	}
	return rows, out
}

// fleetAsks remembers the nonces of recent asks (replay protection, CWE-294).
type fleetAsks struct {
	mu   sync.Mutex
	seen map[string]int64 // signer + nonce -> unix time after which it may be forgotten
}

var fleetAskBooks sync.Map // *Gateway -> *fleetAsks

func (g *Gateway) fleetAsks() *fleetAsks {
	if b, has := fleetAskBooks.Load(g); has {
		return b.(*fleetAsks)
	}
	b, _ := fleetAskBooks.LoadOrStore(g, &fleetAsks{seen: map[string]int64{}})
	return b.(*fleetAsks)
}

// use records the ask's nonce. It returns "replay" for a nonce seen before, "full" when the table has no room
// (fail closed, CWE-770), or "".
func (f *fleetAsks) use(a fleet.Ask, now time.Time) string {
	key := a.Signer + a.Nonce
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seen) >= fleetAskMaxNonces/2 {
		for k, until := range f.seen {
			if until < now.Unix() {
				delete(f.seen, k)
			}
		}
	}
	if _, dup := f.seen[key]; dup {
		return "replay"
	}
	if len(f.seen) >= fleetAskMaxNonces {
		return "full"
	}
	// An ask is accepted until issued_at + window, so its nonce is kept a little longer than that.
	f.seen[key] = a.IssuedAt + 2*int64(fleet.AskWindow/time.Second)
	return ""
}

// fleetCandidates builds the candidates for members from the registry: one per member, and nothing else.
//
// Security: the loop reads only nodes whose peer id is a member's device id; every other node of this gateway is
// skipped before any field of it is used (CWE-200).
func (g *Gateway) fleetCandidates(members []fleet.Member, model string) []dispatchCandidate {
	byID := make(map[string]int, len(members))
	cands := make([]dispatchCandidate, len(members))
	for i, m := range members {
		byID[m.ID] = i
		cands[i] = dispatchCandidate{DeviceID: m.ID, Label: m.Label, Free: -1}
	}
	g.Reg.View(func(v RegView) {
		for _, n := range v.Nodes() {
			// Only a node that proved a device key at attach has a peer id; federation members and HTTP nodes have none.
			if !n.Attached || n.attachPeer == "" || n.fedMember != "" {
				continue
			}
			i, mine := byID[n.attachPeer]
			if !mine {
				continue
			}
			c := &cands[i]
			if c.Attached && c.Path == dispatchPathHere {
				continue // already found on this replica; a second entry for the same key adds nothing
			}
			c.Attached, c.Node, c.InService = true, n.Name, v.InService(n)
			c.Path = dispatchPathHere
			if n.relayHome != "" {
				c.Path = dispatchPathReplica
			}
			// Free slots from the node's own reports: its job limit (capabilities) and its upstream report for this
			// gateway (upstream_load.go); the smaller one counts. Neither reported = unknown (-1).
			c.Inflight, c.Free = n.Inflight, -1
			if n.JobLimit > 0 {
				c.Free = max(0, n.JobLimit-n.Inflight)
			}
			if n.upKnown {
				c.Standby = n.upStandby
				if up := max(0, n.upSlotLimit-n.Inflight); c.Free < 0 || up < c.Free {
					c.Free = up
				}
			}
			c.VRAMGB, c.RAMGB, c.CPUCores = n.VRAMGB, n.RAMGB, n.CPUCores
			if model != "" {
				c.HasModel = len(n.Models) > 0 && n.hasModel(model)
				c.DecodeTPS, _, c.FitSource, _ = fitRates(n, model)
				if c.DecodeTPS <= 0 {
					c.DecodeTPS, c.FitSource = 0, ""
				}
			}
		}
	})
	return cands
}

// fleetDispatch handles POST /v1/fleet/dispatch. The caller (handleFleet) already checked that fleet logs are on
// and that k is a user or admin key.
func (g *Gateway) fleetDispatch(w http.ResponseWriter, r *http.Request, b *fleetBook, k *APIKey) *apiErr {
	if e := g.enforce(k); e != nil { // SECURITY: rate limited per key like writes (CWE-770)
		return e
	}
	r.Body = http.MaxBytesReader(w, r.Body, fleetAskBodyLimit) // SECURITY: CWE-770
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // SECURITY: strict body (CWE-20)
	var body struct {
		Ask *fleet.Ask `json:"ask"`
	}
	if err := dec.Decode(&body); err != nil || body.Ask == nil {
		return newErr(400, "body must be {\"ask\": {...}} with a signed ask", "invalid_request")
	}
	if _, err := dec.Token(); err != io.EOF {
		return newErr(400, "one JSON object only", "invalid_request")
	}
	ask := *body.Ask
	now := time.Now()
	if err := ask.Check(now); err != nil {
		return newErr(400, "ask refused: "+fleet.ErrCode(err), "invalid_request") // a fixed code, never the input
	}
	// The log is the caller's own: the key id is the only selector (CWE-639).
	b.mu.Lock()
	var st fleet.State
	has := false
	if l := b.logs[k.ID]; l != nil {
		st, has = l.State(), true
	}
	b.mu.Unlock()
	// SECURITY: one answer for "this key has no log", "the ask names another fleet" and "the signer is not a live
	// member": a caller learns nothing about fleets or devices that are not its own (CWE-203, CWE-639).
	notMember := newErr(403, "the ask must be signed by a live member of this key's fleet", "forbidden")
	if !has || st.FleetID != ask.Fleet || st.Locked {
		return notMember
	}
	asker := fleet.DeviceID(ask.Signer)
	members := make([]fleet.Member, 0, len(st.Members))
	live := false
	for _, m := range st.Members {
		if m.Device == ask.Signer {
			live = true
		}
		if ask.Label == "" || m.Label == ask.Label {
			members = append(members, m)
		}
	}
	if !live || asker == "" {
		return notMember
	}
	switch g.fleetAsks().use(ask, now) {
	case "replay":
		return newErr(409, "this ask was already used; sign a new one", "ask_replayed")
	case "full":
		return newErr(429, "too many asks right now; try again in a few minutes", "rate_limit_exceeded")
	}
	ranked, out := rankDispatch(g.fleetCandidates(members, ask.Model), ask.Model, ask.MinVRAMGB)
	// SECURITY: audit with ids and counts only (NIST AU-2, CWE-532).
	log.Printf("fleet: key %s asked where to run in fleet %s (%d ranked, %d unavailable)", k.ID, fleetShort(st.FleetID),
		len(ranked), len(out))
	return ok(w, Map{"object": "fleet.dispatch", "fleet_id": st.FleetID, "asked_by": asker, "model": ask.Model,
		"label": ask.Label, "min_vram_gb": ask.MinVRAMGB, "ranked": ranked, "unavailable": out,
		"read_only": true, "not_known": dispatchNotKnown})
}
