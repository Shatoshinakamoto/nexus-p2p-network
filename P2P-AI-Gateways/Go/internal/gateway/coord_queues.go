package gateway

// coord_queues.go — CWF-11 (nexus-engine docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md): shared-resource queues on the
// gateway, so threads and agent loops on DIFFERENT machines can wait their turn for one scarce thing (the owner's
// PC, a GPU, a licence seat) without polling each other. Opt-in: GATEWAY_COORD_QUEUES=on (default off).
// It is the network form of the desktop coordinator's resource queues (nexus-engine claude-rust/core/src/coord.rs).
//
// Flow:
//
//	admin  --POST /v1/admin/coord/resources {name, capacity, lease_s, order}--> resource
//	client --POST /v1/coord/resources/{id}/join {units, note}--> ticket (granted at once when it fits)
//	client --GET  /v1/coord/tickets/{id}/wait?timeout_s=N (<=50)--> returns the moment the ticket is granted or ends
//	                                                        (long poll on a channel; no repeated checks)
//	client --POST /v1/coord/tickets/{id}/renew--> lease extended; DELETE /v1/coord/tickets/{id}--> release / leave
//	client --POST /v1/foreman/grants {..., coord_ticket}--> an NR-10 run grant tied to a HELD ticket: its expiry is
//	                                                        capped at the lease, and releasing or losing the ticket
//	                                                        revokes the grant (foreman.go)
//
// Ordering: fifo (join order) or fair (least total held time per key first, then join order). A waiter that fits
// may jump a head that does not fit (backfill) at most coordMaxSkips times in a row, so a big request is never
// starved. A lease that is not renewed ends at its expiry; every request sweeps expired leases first.
//
// Trust boundaries and controls:
//   - Every caller is untrusted. Resources are created and removed by full admins only (NIST AC-3, AC-6); joining,
//     waiting, renewing and releasing need a user or admin key, and a ticket belongs to the key that joined: another
//     key's ticket id answers 404 like a missing one (CWE-639). Ids come from crypto/rand (CWE-330).
//   - Strict allow-list bodies, bounded names and notes (printable, no control characters: CWE-20, CWE-117), whole
//     numbers in range only.
//   - Bounded state (CWE-770): at most coordMaxResources resources, coordMaxTickets live tickets, coordMaxPerKey
//     per key; ended tickets are pruned after coordKeepEnded; a wait lasts at most 50 s and ends with the request.
//   - The public resource list shows counts only, never other keys' ids or notes (CWE-200). Logs carry ids and
//     counts only (CWE-532).
//   - In memory by default: a restart empties every queue (fail closed: nobody keeps a turn they cannot prove).
//     CWF-16: with GATEWAY_COORD_QUEUES_FILE set, resources and live tickets survive a restart
//     (coord_queues_file.go: owner-only atomic file, every field re-checked on load, tickets of deleted keys dropped).
// Dependencies: standard library only.

import (
	"context"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	coordMaxResources = 64
	coordMaxTickets   = 1024
	coordMaxPerKey    = 16
	coordMaxCapacity  = 64
	coordMinLease     = 60
	coordMaxLease     = 86400
	coordDefaultLease = 3600
	coordMaxSkips     = 3
	coordMaxWait      = 50 * time.Second // under the server's 60 s write timeout (server.go)
	coordKeepEnded    = 10 * time.Minute
	coordMaxName      = 80
	coordMaxNote      = 200
	coordMaxGrants    = 8 // foreman grants tied to one ticket
	coordAdminRoute   = "/v1/admin/coord/resources"
)

var (
	coordResourceRe = regexp.MustCompile(`^cr_[0-9a-f]{12}$`)
	coordTicketRe   = regexp.MustCompile(`^ct_[0-9a-f]{24}$`)
)

// coordTicket is one place in one resource's queue.
type coordTicket struct {
	ID, OwnerKey, Resource, Note string
	Units                        int
	State                        string // waiting | held | released | expired | removed
	Joined, Granted, Expires     time.Time
	Ended                        time.Time
	Grants                       []string      // foreman grant ids tied to this ticket
	LastSeen                     time.Time     // CWF-17: member-held tickets ("fm:" owners) end when idle (coord_federation.go)
	Class                        string        // SHP-N5: human | agent | automation (coord_priority.go); "" = agent
	Preempted                    int           // SHP-N5: times a human take-over sent this ticket back to waiting
	changed                      chan struct{} // closed and replaced on every state change (wakes waiters)
}

// coordResource is one shared thing with a capacity in units.
type coordResource struct {
	ID, Name, Order string
	Capacity, Lease int
	Created         time.Time
	Shared          bool           // CWF-17: trusted federation members may join (admin sets it; default false)
	queue           []*coordTicket // waiting tickets, join order
	holders         []*coordTicket
	held            map[string]time.Duration // total held time per key (fair order)
	skips           int                      // backfills past the current head in a row
	skipHead        string                   // the head ticket those skips passed
	// SHP-N5 person-first leases (coord_priority.go).
	HumanKeys []string      // key ids allowed to join as "human" (admin sets; at most coordMaxHumanKeys)
	Takeover  bool          // a human ticket that does not fit sends lower-class holders back to waiting
	Paused    bool          // emergency disconnect: no grants until resumed
	version   int64         // bumped on every change; watchers wait for it to move
	watch     chan struct{} // closed and replaced on every change (wakes read-only watchers)
}

func (cr *coordResource) used() int {
	n := 0
	for _, t := range cr.holders {
		n += t.Units
	}
	return n
}

// coordBook is one gateway's queues.
type coordBook struct {
	mu        sync.Mutex
	resources map[string]*coordResource
	tickets   map[string]*coordTicket
	// CWF-16 persistence (coord_queues_file.go); all zero without GATEWAY_COORD_QUEUES_FILE.
	file        string
	loadErr     error // the file could not be read: every route answers 503 and nothing is written (fail closed)
	dirty       bool  // changed since the last save
	saveFailing bool
}

// coordBooks keys a book by gateway, so tests with several gateways stay apart.
var coordBooks sync.Map // *Gateway -> *coordBook

func (g *Gateway) coordBook() *coordBook {
	if b, has := coordBooks.Load(g); has {
		return b.(*coordBook)
	}
	b, _ := coordBooks.LoadOrStore(g, g.newCoordBook())
	return b.(*coordBook)
}

// coordQueuesOn reports whether GATEWAY_COORD_QUEUES=on.
func (g *Gateway) coordQueuesOn() bool { return g.Cfg.Fabric.CoordQueues == "on" }

// isCoordRoute reports whether p is one of this file's routes.
func isCoordRoute(p string) bool {
	return p == coordAdminRoute || strings.HasPrefix(p, coordAdminRoute+"/") || p == "/v1/coord/resources" ||
		strings.HasPrefix(p, "/v1/coord/resources/") || strings.HasPrefix(p, "/v1/coord/tickets/") ||
		strings.HasPrefix(p, coordHubPrefix)
}

// coordText checks a name or note: trimmed, at most max bytes, printable, no control characters.
// Security: CWE-20, CWE-117 (no line breaks or escapes reach logs or views).
func coordText(v any, max int, required bool) (string, bool) {
	if v == nil {
		return "", !required
	}
	s, isStr := v.(string)
	s = strings.TrimSpace(s)
	if !isStr || len(s) > max || (required && s == "") {
		return "", false
	}
	for _, c := range s {
		if !unicode.IsPrint(c) {
			return "", false
		}
	}
	return s, true
}

// coordWhole reads an optional whole number in [lo, hi].
func coordWhole(b Map, name string, def, lo, hi int) (int, bool) {
	v, has := b[name]
	if !has {
		return def, true
	}
	f, isNum := v.(float64)
	return int(f), isNum && f == float64(int(f)) && int(f) >= lo && int(f) <= hi
}

// touch wakes everyone waiting on t.
func (t *coordTicket) touch() {
	close(t.changed)
	t.changed = make(chan struct{})
}

func (t *coordTicket) view(now time.Time, cr *coordResource) Map {
	v := Map{"object": "coord.ticket", "id": t.ID, "resource": t.Resource, "units": t.Units, "state": t.State,
		"joined_at": t.Joined.Unix(), "note": t.Note, "class": coordClassName(t.Class)}
	if t.Preempted > 0 {
		v["preempted"] = t.Preempted
	}
	if cr != nil {
		v["resource_name"] = cr.Name
		if t.State == "waiting" {
			for i, q := range cr.ordered() {
				if q == t {
					v["position"] = i + 1
					break
				}
			}
		}
	}
	if !t.Granted.IsZero() {
		v["granted_at"] = t.Granted.Unix()
	}
	if t.State == "held" {
		v["expires_at"] = t.Expires.Unix()
		v["lease_left_s"] = int(t.Expires.Sub(now).Seconds())
	}
	if len(t.Grants) > 0 {
		v["foreman_grants"] = append([]string(nil), t.Grants...)
	}
	return v
}

// view shows a resource. admin adds the holders' and waiters' ticket ids (never to other keys: CWE-200).
func (cr *coordResource) view(admin bool) Map {
	v := Map{"object": "coord.resource", "id": cr.ID, "name": cr.Name, "capacity": cr.Capacity, "used": cr.used(),
		"waiting": len(cr.queue), "holders": len(cr.holders), "lease_s": cr.Lease, "order": cr.Order, "shared": cr.Shared,
		"takeover": cr.Takeover, "paused": cr.Paused, "version": cr.version}
	// SHP-N5: the visible wait queue shows classes in grant order, never key ids or notes (CWE-200).
	classes := func(ts []*coordTicket) []string {
		out := make([]string, 0, len(ts))
		for _, t := range ts {
			out = append(out, coordClassName(t.Class))
		}
		return out
	}
	v["holder_classes"], v["queue_classes"] = classes(cr.holders), classes(cr.ordered())
	if admin {
		v["human_keys"] = append([]string{}, cr.HumanKeys...)
		ids := func(ts []*coordTicket) []string {
			out := make([]string, 0, len(ts))
			for _, t := range ts {
				out = append(out, t.ID)
			}
			return out
		}
		v["holder_tickets"], v["waiting_tickets"] = ids(cr.holders), ids(cr.ordered())
	}
	return v
}

// ordered is the waiting queue in grant order: join order (fifo) or least held time first (fair).
func (cr *coordResource) ordered() []*coordTicket {
	out := append([]*coordTicket(nil), cr.queue...)
	if cr.Order == "fair" {
		sort.SliceStable(out, func(i, j int) bool { return cr.held[out[i].OwnerKey] < cr.held[out[j].OwnerKey] })
	}
	// SHP-N5: Human > Agent > Automation; within a class the fifo/fair order above stands (stable sort).
	sort.SliceStable(out, func(i, j int) bool { return coordClassRank(out[i].Class) < coordClassRank(out[j].Class) })
	return out
}

// endLocked ends a ticket (released, expired or removed), takes it off its resource and returns the foreman grants
// to revoke. Caller holds b.mu and must call grantLocked on the resource afterwards.
func (b *coordBook) endLocked(t *coordTicket, state string, now time.Time) []string {
	cr := b.resources[t.Resource]
	if cr != nil {
		if t.State == "held" {
			cr.held[t.OwnerKey] += now.Sub(t.Granted)
		}
		drop := func(ts []*coordTicket) []*coordTicket {
			out := ts[:0]
			for _, x := range ts {
				if x != t {
					out = append(out, x)
				}
			}
			return out
		}
		cr.holders, cr.queue = drop(cr.holders), drop(cr.queue)
		cr.bump()
	}
	t.State, t.Ended = state, now
	b.dirty = true
	t.touch()
	grants := t.Grants
	t.Grants = nil
	return grants
}

// grantLocked hands free units to waiters: the head first; a later waiter that fits may jump a head that does not,
// at most coordMaxSkips times in a row (no starvation). Caller holds b.mu.
func (b *coordBook) grantLocked(cr *coordResource, now time.Time) {
	for {
		free := cr.Capacity - cr.used()
		order := cr.ordered()
		if cr.Paused || len(order) == 0 || free <= 0 { // SHP-N5: a disconnected resource grants nothing
			return
		}
		var pick *coordTicket
		if order[0].ID != cr.skipHead { // a new head starts with no skips against it
			cr.skipHead, cr.skips = order[0].ID, 0
		}
		if order[0].Units <= free {
			pick, cr.skips = order[0], 0
		} else if cr.skips < coordMaxSkips {
			for _, t := range order[1:] {
				if t.Units <= free {
					pick = t
					cr.skips++
					break
				}
			}
		}
		if pick == nil {
			return
		}
		for i, t := range cr.queue {
			if t == pick {
				cr.queue = append(cr.queue[:i], cr.queue[i+1:]...)
				break
			}
		}
		pick.State, pick.Granted, pick.Expires = "held", now, now.Add(time.Duration(cr.Lease)*time.Second)
		b.dirty = true
		cr.holders = append(cr.holders, pick)
		cr.bump()
		pick.touch()
		log.Printf("coord: ticket %s granted %d unit(s) of %s", pick.ID, pick.Units, cr.ID)
	}
}

// sweepLocked ends expired leases, re-grants and prunes old ended tickets. Returns foreman grants to revoke.
func (b *coordBook) sweepLocked(now time.Time) []string {
	var revoke []string
	for _, cr := range b.resources {
		changed := false
		for _, t := range append([]*coordTicket(nil), cr.queue...) {
			if coordRemoteOwner(t.OwnerKey) && now.Sub(t.LastSeen) > coordRemoteIdle {
				// CWF-17: a member that stopped waiting (left, lost its link) must not block the queue.
				revoke = append(revoke, b.endLocked(t, "expired", now)...)
				log.Printf("coord: member ticket %s on %s idle, ended", t.ID, cr.ID)
				changed = true
			}
		}
		for _, t := range append([]*coordTicket(nil), cr.holders...) {
			if !now.Before(t.Expires) {
				revoke = append(revoke, b.endLocked(t, "expired", now)...)
				log.Printf("coord: ticket %s lease on %s expired", t.ID, cr.ID)
				changed = true
			}
		}
		if changed {
			b.grantLocked(cr, now)
		}
	}
	for id, t := range b.tickets {
		if !t.Ended.IsZero() && now.Sub(t.Ended) > coordKeepEnded {
			delete(b.tickets, id)
			b.dirty = true
		}
	}
	return revoke
}

// revokeGrants ends foreman grants tied to a ticket that ended. Called WITHOUT b.mu held (lock order: never hold
// the coord lock while taking foremen.mu).
func (g *Gateway) coordRevokeGrants(ids []string) {
	for _, id := range ids {
		foremen.mu.Lock()
		fg := foremen.grants[id]
		release := fg != nil && !fg.Revoked && fg.Report == nil
		peer := ""
		if fg != nil {
			fg.Revoked = true // SECURITY: no turn, no run (fail closed); the gateway refuses the grant's calls
			peer = fg.PeerID
		}
		foremen.mu.Unlock()
		if !release {
			continue
		}
		g.foremanBoardResult(fg, "revoked")
		if a := g.attach; a != nil {
			a.mu.Lock()
			if pp := a.peers[peer]; pp != nil {
				// Best effort, as DELETE /v1/foreman/grants/{id} does: the node stops its loop.
				_, _, _ = a.enqueueLocked(pp, "run_grant_revoke", Map{"grant_id": id}, false)
			}
			a.mu.Unlock()
		}
		log.Printf("coord: foreman grant %s revoked with its ticket", id)
	}
}

// coordSweep runs the sweep and revokes what it ended.
func (g *Gateway) coordSweep(b *coordBook, now time.Time) {
	b.mu.Lock()
	revoke := b.sweepLocked(now)
	b.mu.Unlock()
	g.coordRevokeGrants(revoke)
}

// handleCoord serves every coordinator-queue route. Admin routes also passed adminGuard in route().
func (g *Gateway) handleCoord(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.coordQueuesOn() {
		return newErr(404, "coordinator queues are off on this gateway", "not_found")
	}
	p := r.URL.Path
	admin := p == coordAdminRoute || strings.HasPrefix(p, coordAdminRoute+"/")
	k, e := g.auth(ip, r, admin) // SECURITY: second check on admin routes (defence in depth, NIST AC-3)
	if e != nil {
		return e
	}
	if !admin && k.Role != "user" && k.Role != "admin" {
		return newErr(403, "a user key is required", "forbidden")
	}
	if admin && k.Role != "admin" {
		return newErr(403, "a full admin key is required", "forbidden") // SECURITY: scoped admins only observe elsewhere
	}
	b := g.coordBook()
	if b.loadErr != nil {
		// SECURITY: fail closed; serving an empty book would hand out turns others still hold (CWE-636).
		return newErr(503, "coordinator queue file could not be read; fix GATEWAY_COORD_QUEUES_FILE and restart", "unavailable")
	}
	defer g.coordSave(b) // CWF-16: persist whatever this request changed (no-op without a file)
	now := time.Now()
	g.coordSweep(b, now)
	switch {
	case admin:
		return g.coordAdmin(w, r, b, now)
	case p == "/v1/coord/resources":
		if r.Method != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		b.mu.Lock()
		out := make([]Map, 0, len(b.resources))
		for _, cr := range b.resources {
			out = append(out, cr.view(false))
		}
		b.mu.Unlock()
		sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
		return ok(w, Map{"object": "list", "data": out})
	case strings.HasPrefix(p, "/v1/coord/resources/") && coordResourceAction(p) != "":
		return g.coordResourceOp(w, r, b, k, p, now) // SHP-N5: watch, disconnect, resume (coord_priority.go)
	case strings.HasPrefix(p, "/v1/coord/resources/") && strings.HasSuffix(p, "/join"):
		if r.Method != http.MethodPost {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		return g.coordJoin(w, r, b, k, strings.TrimSuffix(strings.TrimPrefix(p, "/v1/coord/resources/"), "/join"), now)
	case strings.HasPrefix(p, "/v1/coord/tickets/"):
		return g.coordTicketRoute(w, r, b, k, strings.TrimPrefix(p, "/v1/coord/tickets/"), now)
	case strings.HasPrefix(p, coordHubPrefix):
		return g.coordHubProxy(w, r, k, strings.TrimPrefix(p, coordHubPrefix)) // CWF-17 (coord_federation.go)
	}
	return newErr(404, "not found", "not_found")
}

// coordAdmin: list (with ticket ids), create and remove resources.
func (g *Gateway) coordAdmin(w http.ResponseWriter, r *http.Request, b *coordBook, now time.Time) *apiErr {
	p := r.URL.Path
	if p == coordAdminRoute {
		switch r.Method {
		case http.MethodGet:
			b.mu.Lock()
			out := make([]Map, 0, len(b.resources))
			for _, cr := range b.resources {
				out = append(out, cr.view(true))
			}
			b.mu.Unlock()
			sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
			return ok(w, Map{"object": "list", "data": out})
		case http.MethodPost:
			body, e := g.readBody(w, r)
			if e != nil {
				return e
			}
			for key := range body {
				switch key {
				case "name", "capacity", "lease_s", "order", "shared", "human_keys", "takeover":
				default:
					return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
				}
			}
			name, okN := coordText(body["name"], coordMaxName, true)
			capacity, okC := coordWhole(body, "capacity", 1, 1, coordMaxCapacity)
			lease, okL := coordWhole(body, "lease_s", coordDefaultLease, coordMinLease, coordMaxLease)
			order := "fifo"
			if v, has := body["order"]; has {
				order, _ = v.(string)
			}
			shared, okS := false, true
			if v, has := body["shared"]; has {
				shared, okS = v.(bool)
			}
			humans, okH := coordHumanKeys(body["human_keys"])
			takeover, okT := false, true
			if v, has := body["takeover"]; has {
				takeover, okT = v.(bool)
			}
			if !okN || !okC || !okL || !okS || !okH || !okT || (order != "fifo" && order != "fair") {
				return newErr(400, "name (1..80 printable characters), capacity 1..64, lease_s 60..86400, order fifo|fair, shared and takeover true|false, human_keys up to 16 key ids", "invalid_request")
			}
			b.mu.Lock()
			if len(b.resources) >= coordMaxResources {
				b.mu.Unlock()
				return newErr(409, "too many resources; remove one first", "conflict")
			}
			for _, cr := range b.resources {
				if strings.EqualFold(cr.Name, name) {
					b.mu.Unlock()
					return newErr(409, "a resource with this name exists", "conflict")
				}
			}
			cr := &coordResource{ID: "cr_" + randHex(6), Name: name, Order: order, Capacity: capacity, Lease: lease,
				Created: now, Shared: shared, held: map[string]time.Duration{}, HumanKeys: humans, Takeover: takeover}
			b.resources[cr.ID] = cr
			b.dirty = true
			v := cr.view(true)
			b.mu.Unlock()
			log.Printf("coord: resource %s created (capacity %d)", cr.ID, capacity)
			send(w, http.StatusCreated, v, nil)
			return nil
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	id := strings.TrimPrefix(p, coordAdminRoute+"/")
	if !coordResourceRe.MatchString(id) {
		return newErr(404, "not found", "not_found")
	}
	if r.Method == http.MethodPatch {
		return g.coordPatchResource(w, r, b, id) // SHP-N5 (coord_priority.go)
	}
	if r.Method != http.MethodDelete {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	b.mu.Lock()
	cr := b.resources[id]
	if cr == nil {
		b.mu.Unlock()
		return newErr(404, "not found", "not_found")
	}
	var revoke []string
	for _, t := range append(append([]*coordTicket(nil), cr.holders...), cr.queue...) {
		revoke = append(revoke, b.endLocked(t, "removed", now)...) // wakes every waiter with state "removed"
	}
	delete(b.resources, id)
	cr.bump() // read-only watchers wake and see the resource is gone
	b.dirty = true
	b.mu.Unlock()
	g.coordRevokeGrants(revoke)
	log.Printf("coord: resource %s removed", id)
	return ok(w, Map{"object": "coord.resource", "id": id, "deleted": true})
}

// coordJoin puts the caller's key in a resource's queue; granted at once when it fits.
func (g *Gateway) coordJoin(w http.ResponseWriter, r *http.Request, b *coordBook, k *APIKey, id string, now time.Time) *apiErr {
	if !coordResourceRe.MatchString(id) {
		return newErr(404, "not found", "not_found")
	}
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	for key := range body {
		switch key {
		case "units", "note", "class":
		default:
			return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
		}
	}
	units, okU := coordWhole(body, "units", 1, 1, coordMaxCapacity)
	note, okN := coordText(body["note"], coordMaxNote, false)
	class, okK := "agent", true
	if v, has := body["class"]; has {
		class, _ = v.(string)
		okK = coordClassRank(class) >= 0 && class != ""
	}
	if !okU || !okN || !okK {
		return newErr(400, "units 1..64, note at most 200 printable characters and class human|agent|automation", "invalid_request")
	}
	b.mu.Lock()
	cr := b.resources[id]
	if cr == nil {
		b.mu.Unlock()
		return newErr(404, "not found", "not_found")
	}
	// SECURITY: only keys the admin listed may claim the human class; anyone may lower their own priority
	// (NIST AC-6, CWE-269).
	if class == "human" && !coordListed(cr.HumanKeys, k.ID) {
		b.mu.Unlock()
		return newErr(403, "this key may not join as human on this resource", "forbidden")
	}
	t, e := b.joinClassLocked(cr, k.ID, units, note, class, now)
	if e != nil {
		b.mu.Unlock()
		return e
	}
	revoke := b.takeoverLocked(cr, t, now) // SHP-N5: immediate human take-over when the resource allows it
	v := t.view(now, cr)
	b.mu.Unlock()
	g.coordRevokeGrants(revoke)
	send(w, http.StatusCreated, v, nil)
	return nil
}

// joinLocked adds a ticket for owner (a local key id, or "fm:<member>:<key>" for a federation member) and grants
// it at once when it fits. Caller holds b.mu and has checked units and note.
// Security: per-owner and total caps (CWE-770); ids from crypto/rand (CWE-330).
func (b *coordBook) joinLocked(cr *coordResource, owner string, units int, note string, now time.Time) (*coordTicket, *apiErr) {
	return b.joinClassLocked(cr, owner, units, note, "agent", now)
}

// joinClassLocked is joinLocked with a priority class (SHP-N5). Caller has checked the class is allowed.
func (b *coordBook) joinClassLocked(cr *coordResource, owner string, units int, note, class string, now time.Time) (*coordTicket, *apiErr) {
	if units > cr.Capacity {
		return nil, newErr(400, "units exceed the resource's capacity", "invalid_request")
	}
	mine, live, member := 0, 0, 0
	prefix := coordMemberPrefix(owner)
	for _, t := range b.tickets {
		if t.Ended.IsZero() {
			live++
			if t.OwnerKey == owner {
				mine++
			}
			if prefix != "" && strings.HasPrefix(t.OwnerKey, prefix) {
				member++
			}
		}
	}
	if live >= coordMaxTickets || mine >= coordMaxPerKey || member >= coordMaxPerMember {
		e := newErr(429, "too many open tickets; release one first", "rate_limit_exceeded")
		e.retry = 60
		return nil, e
	}
	t := &coordTicket{ID: "ct_" + randHex(12), OwnerKey: owner, Resource: cr.ID, Note: note, Units: units,
		State: "waiting", Joined: now, LastSeen: now, changed: make(chan struct{}), Class: class}
	b.tickets[t.ID] = t
	cr.queue = append(cr.queue, t)
	cr.bump()
	b.dirty = true
	b.grantLocked(cr, now)
	log.Printf("coord: ticket %s joined %s (%d unit(s))", t.ID, cr.ID, units)
	return t, nil
}

// coordTicketRoute: GET view, GET .../wait (long poll), POST .../renew, DELETE (release or leave). Owner only.
func (g *Gateway) coordTicketRoute(w http.ResponseWriter, r *http.Request, b *coordBook, k *APIKey, rest string, now time.Time) *apiErr {
	id, action, _ := strings.Cut(rest, "/")
	if !coordTicketRe.MatchString(id) || (action != "" && action != "wait" && action != "renew") {
		return newErr(404, "not found", "not_found")
	}
	timeout := 30
	if s := r.URL.Query().Get("timeout_s"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > int(coordMaxWait/time.Second) {
			return newErr(400, "timeout_s must be 0..50", "invalid_request")
		}
		timeout = n
	}
	op := ""
	switch {
	case action == "" && r.Method == http.MethodGet:
		op = "view"
	case action == "" && r.Method == http.MethodDelete:
		op = "release"
	case action == "renew" && r.Method == http.MethodPost:
		op = "renew"
	case action == "wait" && r.Method == http.MethodGet:
		op = "wait"
	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	return g.coordTicketOp(w, r.Context(), b, k.ID, k.Role == "admin", id, op, timeout, now)
}

// coordTicketOp runs one ticket operation (view | release | renew | wait) for owner; admin may act on any local
// ticket. Shared by local keys and federation members (coord_federation.go).
// Security: owner-only; someone else's ticket id answers 404 like a missing one (CWE-639). Waits are bounded.
func (g *Gateway) coordTicketOp(w http.ResponseWriter, ctx context.Context, b *coordBook, owner string, admin bool, id, op string, timeout int, now time.Time) *apiErr {
	b.mu.Lock()
	t := b.tickets[id]
	if t == nil || (t.OwnerKey != owner && !(admin && !coordRemoteOwner(owner))) {
		b.mu.Unlock()
		return newErr(404, "not found", "not_found")
	}
	if t.OwnerKey == owner {
		t.LastSeen = now // a member that keeps asking is still there
	}
	cr := b.resources[t.Resource]
	switch op {
	case "view":
		v := t.view(now, cr)
		b.mu.Unlock()
		return ok(w, v)
	case "release":
		var revoke []string
		if t.Ended.IsZero() {
			revoke = b.endLocked(t, "released", now)
			if cr != nil {
				b.grantLocked(cr, now) // the next waiters get their turn and their waits return at once
			}
			log.Printf("coord: ticket %s released", t.ID)
		}
		v := t.view(now, cr)
		b.mu.Unlock()
		g.coordRevokeGrants(revoke)
		return ok(w, v)
	case "renew":
		if t.State != "held" || cr == nil {
			b.mu.Unlock()
			return newErr(409, "only a held ticket can be renewed", "conflict")
		}
		t.Expires = now.Add(time.Duration(cr.Lease) * time.Second)
		b.dirty = true
		v := t.view(now, cr)
		b.mu.Unlock()
		return ok(w, v)
	case "wait":
		if t.State != "waiting" { // already granted or ended: answer at once
			v := t.view(now, cr)
			b.mu.Unlock()
			return ok(w, v)
		}
		ch := t.changed
		b.mu.Unlock()
		return g.coordWait(w, ctx, b, t, ch, time.Duration(timeout)*time.Second)
	}
	b.mu.Unlock()
	return newErr(405, "method not allowed", "method_not_allowed")
}

// coordWait blocks until the ticket changes, the timeout passes or the client goes away (bounded: CWE-400). The
// wake is a closed channel, so a granted waiter answers in the same instant as the release that freed it.
func (g *Gateway) coordWait(w http.ResponseWriter, ctx context.Context, b *coordBook, t *coordTicket, ch chan struct{}, d time.Duration) *apiErr {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	case <-ctx.Done():
		return nil // the client left; nothing to write
	}
	now := time.Now()
	g.coordSweep(b, now) // a lease may have ended while we waited
	b.mu.Lock()
	v := t.view(now, b.resources[t.Resource])
	b.mu.Unlock()
	return ok(w, v)
}

// coordTicketForGrant checks an optional coord_ticket field of a foreman grant request: the ticket must be the
// key's own and HELD. Returns the ticket id ("" without the field) and the lease expiry that caps the grant.
// Security: a grant cannot run without the turn it claims (CWE-639, NIST AC-3).
func (g *Gateway) coordTicketForGrant(body Map, k *APIKey) (string, time.Time, *apiErr) {
	v, has := body["coord_ticket"]
	if !has {
		return "", time.Time{}, nil
	}
	id, _ := v.(string)
	if !g.coordQueuesOn() || !coordTicketRe.MatchString(id) {
		return "", time.Time{}, newErr(400, "coord_ticket must be a held ticket id (GATEWAY_COORD_QUEUES=on)", "invalid_request")
	}
	b := g.coordBook()
	g.coordSweep(b, time.Now())
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.tickets[id]
	if t == nil || t.OwnerKey != k.ID {
		return "", time.Time{}, newErr(404, "ticket not found", "not_found")
	}
	if t.State != "held" {
		return "", time.Time{}, newErr(409, "the ticket is not held yet; wait for its turn", "conflict")
	}
	if len(t.Grants) >= coordMaxGrants {
		return "", time.Time{}, newErr(429, "too many grants on this ticket", "rate_limit_exceeded")
	}
	return id, t.Expires, nil
}

// coordLinkGrant ties a new foreman grant to its ticket. If the ticket ended in between, the grant is revoked at
// once (fail closed).
func (g *Gateway) coordLinkGrant(ticketID, grantID string) {
	if ticketID == "" {
		return
	}
	b := g.coordBook()
	b.mu.Lock()
	t := b.tickets[ticketID]
	alive := t != nil && t.State == "held"
	if alive {
		t.Grants = append(t.Grants, grantID)
	}
	b.mu.Unlock()
	if !alive {
		g.coordRevokeGrants([]string{grantID})
	}
}
