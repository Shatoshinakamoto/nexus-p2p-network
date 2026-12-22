package gateway

// fleet_log.go — SHP-N1 "My fleet: a signed membership log" (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md section 4.7;
// feature page docs/features/fleet-membership-log.md). The gateway is one CARRIER of a person's fleet log: it keeps a
// copy, merges what each device sends, and answers fleet views. It cannot forge, change or reorder ops: the rules
// and the verification live in internal/fleet, which every op passes before it is stored. Opt-in:
// GATEWAY_FLEET_LOG=on|bound (default off).
//
// Routes (user or admin key; the log is always the CALLER's own, there is no account id in any route):
//
//	GET    /v1/fleet/log                 -> {fleet_id, head, ops[], state}: every op, parents first, for a device to sync
//	GET    /v1/fleet/log?removes=1       -> the same, but ops[] holds only the remove ops and the ops they stand on
//	                                        (fleet.RemovalOps): what a device fetches and applies first (rule 4)
//	POST   /v1/fleet/log {ops:[...]}     -> per-op outcome (accepted | duplicate | rejected + reason) and the new state
//	DELETE /v1/fleet/log                 -> forget this key's copy (the devices still hold the log; a new genesis may
//	                                        then start a new fleet, for example after a "locked" fleet)
//	GET    /v1/fleet/devices[?label=L]   -> live members (optionally only label L), removed device keys, locked flag
//	POST   /v1/fleet/dispatch {ask}      -> SHP-N6: this fleet's machines ranked for a job, read-only (fleet_dispatch.go)
//
// Trust boundaries and controls:
//   - Callers are untrusted. A log belongs to the API key that sent its genesis (a contributor account's gateway key
//     when the caller signed in with an account). Another key's log is never reachable: the key id is the only
//     selector (NIST AC-3, CWE-639). Admin keys get their own log like anyone else, never another key's.
//   - GATEWAY_FLEET_LOG=bound: the genesis device must be a node bound to the caller's contributor account
//     (contributor_accounts.go: proven Ed25519 possession + MFA sign-in), so a fleet starts from a device the person
//     proved they hold (NIST IA-2(1)). Without contributor accounts the route fails closed (503).
//   - Every op: strict JSON (unknown fields refused), body capped, at most fleet.MaxBatch ops per request, then
//     internal/fleet checks format allow-lists, the Ed25519 signature, the prev-hash chain and membership (CWE-20,
//     CWE-347, CWE-345). Carrier policy on top: an op signed by a device already removed on any branch is refused
//     (removals win, rule 3) even before it would be voided.
//   - Bounded state (CWE-400, CWE-770): at most fleetMaxLogs logs and fleetMaxTotalOps ops on the gateway, and
//     internal/fleet bounds per log; a full gateway still takes remove ops (removals travel first).
//   - In memory only: a restart forgets every copy; devices hold the log and send it again. A carrier can delay, so
//     the feature page tells devices to push removals to every carrier they can reach (rule 4).
//   - Logs carry key ids, fleet id prefixes, counts and removed device ids only (no labels, no bodies: CWE-532).
//     Writes are rate limited per key like other writes (g.enforce).
//
// Dependencies: Go standard library and internal/fleet (standard library only).

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/fleet"
)

const (
	fleetLogRoute     = "/v1/fleet/log"
	fleetDevicesRoute = "/v1/fleet/devices"
	fleetMaxLogs      = 4096
	fleetMaxTotalOps  = 200000
	fleetBodyLimit    = 256 << 10 // fleet.MaxBatch ops of ~500 bytes each, with room to spare
)

// fleetBook is one gateway's copies of fleet logs, by API key id.
type fleetBook struct {
	mu   sync.Mutex
	logs map[string]*fleet.Log
	ops  int // total ops over all logs
}

var fleetBooks sync.Map // *Gateway -> *fleetBook (tests with several gateways stay apart)

func (g *Gateway) fleetBook() *fleetBook {
	if b, has := fleetBooks.Load(g); has {
		return b.(*fleetBook)
	}
	b, _ := fleetBooks.LoadOrStore(g, &fleetBook{logs: map[string]*fleet.Log{}})
	return b.(*fleetBook)
}

// fleetMode is off, on or bound (validated at start-up in nexus_fabric_config.go).
func (g *Gateway) fleetMode() string {
	if m := g.Cfg.Fabric.FleetLog; m == "on" || m == "bound" {
		return m
	}
	return "off"
}

// isFleetRoute reports whether p is one of this file's routes.
func isFleetRoute(p string) bool {
	return p == fleetLogRoute || p == fleetDevicesRoute || p == fleetDispatchRoute
}

// fleetShort is a fleet id prefix for logs (an id, never a secret).
func fleetShort(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// handleFleet serves the fleet routes.
//
// Security: off by default (404); a user or admin key is required and selects the log (CWE-639); writes are rate
// limited; all decisions fail closed.
func (g *Gateway) handleFleet(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	mode := g.fleetMode()
	if mode == "off" {
		return newErr(404, "fleet logs are off on this gateway", "not_found")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if k.Role != "user" && k.Role != "admin" {
		return newErr(403, "a user key is required", "forbidden") // SECURITY: scoped/limited key roles are refused
	}
	b := g.fleetBook()
	p, m := r.URL.Path, r.Method
	switch {
	case p == fleetLogRoute && m == http.MethodGet:
		// SECURITY: CWE-20; the only query is removes=1 (rule 4: a device fetches the removals, with the ops they
		// stand on, before the rest). Anything else is refused, not ignored.
		q := r.URL.Query()
		removes := q.Get("removes")
		if len(q) > 1 || (len(q) == 1 && !q.Has("removes")) || len(q["removes"]) > 1 || (q.Has("removes") && removes != "1") {
			return newErr(400, "the only query is removes=1", "invalid_request")
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		l := b.logs[k.ID]
		if l == nil {
			return ok(w, Map{"object": "fleet.log", "fleet_id": "", "ops": []fleet.Op{}, "state": fleet.New().State()})
		}
		st := l.State()
		ops := l.Ops()
		if removes == "1" {
			ops = l.RemovalOps()
		}
		return ok(w, Map{"object": "fleet.log", "fleet_id": st.FleetID, "head": st.Head, "ops": ops, "state": st})
	case p == fleetLogRoute && m == http.MethodPost:
		if e := g.enforce(k); e != nil {
			return e
		}
		return g.fleetPost(w, r, b, k, mode)
	case p == fleetLogRoute && m == http.MethodDelete:
		if e := g.enforce(k); e != nil {
			return e
		}
		b.mu.Lock()
		l := b.logs[k.ID]
		if l != nil {
			b.ops -= l.Len()
			delete(b.logs, k.ID)
		}
		b.mu.Unlock()
		if l == nil {
			return newErr(404, "this key has no fleet log here", "not_found")
		}
		log.Printf("fleet: key %s dropped its copy of fleet %s (%d ops)", k.ID, fleetShort(l.ID()), l.Len()) // SECURITY: audit (NIST AU-2)
		return ok(w, Map{"deleted": true, "fleet_id": l.ID()})
	case p == fleetDispatchRoute && m == http.MethodPost:
		return g.fleetDispatch(w, r, b, k) // SHP-N6: read-only "where should this run?" (fleet_dispatch.go)
	case p == fleetDevicesRoute && m == http.MethodGet:
		label := r.URL.Query().Get("label")
		// SECURITY: CWE-20; the filter is allow-listed like the labels themselves.
		if label != "" && !fleet.ValidLabel(label) {
			return newErr(400, "label must be one of "+strings.Join(fleet.Labels, ", "), "invalid_request")
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		st := fleet.New().State()
		if l := b.logs[k.ID]; l != nil {
			st = l.State()
		}
		out := make([]fleet.Member, 0, len(st.Members))
		for _, mb := range st.Members {
			if label == "" || mb.Label == label {
				out = append(out, mb)
			}
		}
		return ok(w, Map{"object": "list", "fleet_id": st.FleetID, "label": label, "data": out,
			"removed": st.Removed, "locked": st.Locked, "head_seq": st.HeadSeq})
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// fleetPost handles POST /v1/fleet/log: strict body, then every op through internal/fleet under the book lock.
func (g *Gateway) fleetPost(w http.ResponseWriter, r *http.Request, b *fleetBook, k *APIKey, mode string) *apiErr {
	r.Body = http.MaxBytesReader(w, r.Body, fleetBodyLimit) // SECURITY: CWE-770
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // SECURITY: CWE-20; a typo or a smuggled field is refused, not ignored
	var body struct {
		Ops []fleet.Op `json:"ops"`
	}
	if err := dec.Decode(&body); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return newErr(413, "request too large", "too_large")
		}
		return newErr(400, "body must be {\"ops\": [...]} with only the documented op fields", "invalid_request")
	}
	if _, err := dec.Token(); err != io.EOF {
		return newErr(400, "one JSON object only", "invalid_request")
	}
	if len(body.Ops) == 0 || len(body.Ops) > fleet.MaxBatch {
		return newErr(400, "ops must hold 1 to 256 operations", "invalid_request")
	}
	if mode == "bound" && g.contrib == nil {
		// SECURITY: fail closed; "bound" without contributor accounts cannot check anything (CWE-636).
		return newErr(503, "GATEWAY_FLEET_LOG=bound needs GATEWAY_CONTRIBUTOR_ACCOUNTS=on or require", "unavailable")
	}
	now := time.Now()

	b.mu.Lock()
	defer b.mu.Unlock()
	l := b.logs[k.ID]
	isNew := l == nil
	if isNew {
		if len(b.logs) >= fleetMaxLogs {
			ae := newErr(503, "this gateway carries the most fleet logs it can", "unavailable") // SECURITY: CWE-770
			ae.retry = 60
			return ae
		}
		l = fleet.New()
	}
	before := l.Len()
	var bindErr bool
	outs := l.AddBatch(body.Ops, now, func(o fleet.Op) error {
		// SECURITY (rule 3, carrier policy): a device removed on any branch signs nothing new here.
		if o.Seq > 0 && l.IsRemoved(o.Signer) {
			return &fleet.Error{Code: "signer_removed", Msg: "the signer was removed from this fleet"}
		}
		// SECURITY (CWE-770): the gateway-wide op budget; removes may use it to the end (rule 4).
		if b.ops+(l.Len()-before) >= fleetMaxTotalOps && o.Kind != fleet.KindRemove {
			return &fleet.Error{Code: "full", Msg: "this gateway carries the most fleet ops it can"}
		}
		if o.Seq == 0 && mode == "bound" && l.ID() == "" {
			// SECURITY (NIST IA-2(1)): the first device must be a node this account proved it holds (MFA + Ed25519).
			owner, err := g.boundContributor(fleet.DeviceID(o.Device))
			if err != nil {
				bindErr = true
				return &fleet.Error{Code: "unavailable", Msg: "contributor bindings unavailable"}
			}
			if owner == "" || owner != k.ID {
				return &fleet.Error{Code: "genesis_not_bound", Msg: "the first device must be a node bound to your contributor account"}
			}
		}
		return nil
	})
	added := l.Len() - before
	if added > 0 {
		if isNew {
			b.logs[k.ID] = l
		}
		b.ops += added
	}
	if bindErr && added == 0 {
		return newErr(503, "contributor bindings unavailable", "unavailable") // SECURITY: fail closed (CWE-636)
	}
	st := l.State()
	if added > 0 {
		// SECURITY: audit with ids and counts only (NIST AU-2, CWE-532).
		log.Printf("fleet: key %s fleet %s +%d ops (members %d, removed %d, locked %v)", k.ID, fleetShort(st.FleetID),
			added, len(st.Members), len(st.Removed), st.Locked)
		for i, out := range outs {
			if out.Status == fleet.Accepted && body.Ops[i].Kind == fleet.KindRemove {
				log.Printf("fleet: key %s fleet %s device %s removed", k.ID, fleetShort(st.FleetID), fleet.DeviceID(body.Ops[i].Device))
			}
		}
	}
	return ok(w, Map{"object": "fleet.result", "results": outs, "added": added, "state": st})
}
