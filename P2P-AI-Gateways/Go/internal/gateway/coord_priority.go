package gateway

// coord_priority.go — SHP-N5 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md section 4.7): person-first machine leases on top of
// the CWF-11 coordinator queues (coord_queues.go). One machine (the owner's PC, a sandbox session, a borrowed GPU,
// a remote-hands scope) is a coordinator resource; this file adds what a machine driven by people AND agents needs:
//
//   - Priority classes Human > Agent > Automation. A ticket's class sorts the wait queue before fifo/fair order.
//     Any key may join as agent (the default) or lower itself to automation; only key ids the admin lists in the
//     resource's human_keys may join as human.
//   - Immediate human take-over (resource option takeover): a human ticket that does not fit sends lower-class
//     holders (newest grant first) back to the FRONT of their class in the queue, revokes their foreman grants, and
//     is granted at once. Nothing is taken when even all lower-class holders together would not make room.
//   - Emergency disconnect: POST /v1/coord/resources/{id}/disconnect (admin or a listed human key) ends every holder
//     with state "disconnected" and pauses the resource; POST .../resume lets it grant again. Waiters keep their place.
//   - Read-only watchers: GET /v1/coord/resources/{id}/watch?since=V&timeout_s=N (any user key) returns the
//     resource view (counts and classes only) the moment its version moves past V (long poll, no repeated checks).
//   - PATCH /v1/admin/coord/resources/{id} {human_keys, takeover} changes the options of a live resource.
//
// Idea credited to Sheprd's machine broker (Apache-2.0, behaviour read from its docs, no code copied; CREDITS.md).
//
// Trust boundaries and controls:
//   - Class is a privilege only upward: claiming human needs an admin-made allow-list entry (NIST AC-6, CWE-269).
//     Federation members always join as agent (coord_federation.go uses joinLocked).
//   - Disconnect and resume are refused (404, like an unknown id: CWE-639) to keys that are neither admin nor listed.
//   - Watch views carry counts, classes, flags and a version, never key ids or notes (CWE-200). Waits are bounded
//     (coordMaxWait) and end with the request (CWE-400). human_keys is capped and allow-listed (CWE-20, CWE-770).
//   - Logs carry resource/ticket ids and counts only (CWE-532).
// Dependencies: standard library only.

import (
	"context"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// coordMaxHumanKeys caps human_keys; ids are checked with coordKeyIDRe (coord_federation.go).
const coordMaxHumanKeys = 16

// coordClassRank orders classes: human 0, agent 1 ("" too, for tickets made before SHP-N5), automation 2; -1 = unknown.
func coordClassRank(c string) int {
	switch c {
	case "human":
		return 0
	case "agent", "":
		return 1
	case "automation":
		return 2
	}
	return -1
}

// coordClassName shows "" as "agent".
func coordClassName(c string) string {
	if c == "" {
		return "agent"
	}
	return c
}

func coordListed(list []string, id string) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}

// coordHumanKeys reads an optional human_keys list: at most coordMaxHumanKeys distinct key ids.
// Security: allow-listed characters and a cap (CWE-20, CWE-770).
func coordHumanKeys(v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	arr, isArr := v.([]any)
	if !isArr || len(arr) > coordMaxHumanKeys {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		s, isStr := x.(string)
		if !isStr || !coordKeyIDRe.MatchString(s) || coordListed(out, s) {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// bump marks a change of the resource and wakes its watchers. Caller holds b.mu.
func (cr *coordResource) bump() {
	cr.version++
	if cr.watch != nil {
		close(cr.watch)
	}
	cr.watch = make(chan struct{})
}

// takeoverLocked makes room for a human ticket t that is still waiting, when the resource allows take-over.
// Lower-class holders go back to waiting (newest grant first) only if that frees enough units. Returns the foreman
// grants to revoke (call coordRevokeGrants after unlocking). Caller holds b.mu.
func (b *coordBook) takeoverLocked(cr *coordResource, t *coordTicket, now time.Time) []string {
	if !cr.Takeover || cr.Paused || t.Class != "human" || t.State != "waiting" {
		return nil
	}
	need := t.Units - (cr.Capacity - cr.used())
	if need <= 0 {
		return nil
	}
	lower := make([]*coordTicket, 0, len(cr.holders))
	can := 0
	for _, h := range cr.holders {
		if coordClassRank(h.Class) > 0 {
			lower = append(lower, h)
			can += h.Units
		}
	}
	if can < need {
		return nil // other humans hold the rest: wait like everyone else
	}
	// Automation gives way before agents; within a class the newest grant goes first.
	sort.SliceStable(lower, func(i, j int) bool {
		ri, rj := coordClassRank(lower[i].Class), coordClassRank(lower[j].Class)
		if ri != rj {
			return ri > rj
		}
		return lower[i].Granted.After(lower[j].Granted)
	})
	var revoke []string
	var back []*coordTicket
	for _, h := range lower {
		if need <= 0 {
			break
		}
		cr.held[h.OwnerKey] += now.Sub(h.Granted)
		for i, x := range cr.holders {
			if x == h {
				cr.holders = append(cr.holders[:i], cr.holders[i+1:]...)
				break
			}
		}
		h.State, h.Granted, h.Expires = "waiting", time.Time{}, time.Time{}
		h.Preempted++
		revoke = append(revoke, h.Grants...)
		h.Grants = nil
		back = append(back, h)
		need -= h.Units
		h.touch()
		log.Printf("coord: ticket %s on %s sent back to waiting by a human take-over", h.ID, cr.ID)
	}
	// Front of the queue: within their class they get the machine back first.
	cr.queue = append(back, cr.queue...)
	cr.skips, cr.skipHead = 0, ""
	b.dirty = true
	cr.bump()
	b.grantLocked(cr, now)
	return revoke
}

// coordResourceAction returns "watch", "disconnect" or "resume" for /v1/coord/resources/{id}/<action>, else "".
func coordResourceAction(p string) string {
	rest := strings.TrimPrefix(p, "/v1/coord/resources/")
	_, action, _ := strings.Cut(rest, "/")
	switch action {
	case "watch", "disconnect", "resume":
		return action
	}
	return ""
}

// coordResourceOp serves watch (GET, any user key), disconnect and resume (POST, admin or a listed human key).
func (g *Gateway) coordResourceOp(w http.ResponseWriter, r *http.Request, b *coordBook, k *APIKey, p string, now time.Time) *apiErr {
	id, action, _ := strings.Cut(strings.TrimPrefix(p, "/v1/coord/resources/"), "/")
	if !coordResourceRe.MatchString(id) {
		return newErr(404, "not found", "not_found")
	}
	if action == "watch" {
		if r.Method != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		q := r.URL.Query()
		since := int64(-1)
		if s := q.Get("since"); s != "" {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || n < 0 {
				return newErr(400, "since must be a version number", "invalid_request")
			}
			since = n
		}
		timeout := 30
		if s := q.Get("timeout_s"); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 || n > int(coordMaxWait/time.Second) {
				return newErr(400, "timeout_s must be 0..50", "invalid_request")
			}
			timeout = n
		}
		return g.coordWatch(w, r.Context(), b, id, since, time.Duration(timeout)*time.Second)
	}
	if r.Method != http.MethodPost {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	b.mu.Lock()
	cr := b.resources[id]
	// SECURITY: only an admin or a listed human may pull the plug or restart grants (NIST AC-3); others get 404.
	if cr == nil || (k.Role != "admin" && !coordListed(cr.HumanKeys, k.ID)) {
		b.mu.Unlock()
		return newErr(404, "not found", "not_found")
	}
	var revoke []string
	if action == "disconnect" {
		ended := 0
		for _, t := range append([]*coordTicket(nil), cr.holders...) {
			revoke = append(revoke, b.endLocked(t, "disconnected", now)...)
			ended++
		}
		cr.Paused = true
		log.Printf("coord: resource %s emergency disconnect (%d holder(s) ended)", cr.ID, ended)
	} else {
		cr.Paused = false
		b.grantLocked(cr, now)
		log.Printf("coord: resource %s resumed", cr.ID)
	}
	cr.bump()
	b.dirty = true
	v := cr.view(k.Role == "admin")
	b.mu.Unlock()
	g.coordRevokeGrants(revoke)
	return ok(w, v)
}

// coordWatch answers at once when the resource's version differs from since (or since is -1), else waits until it
// changes, the timeout passes or the client leaves. Bounded (CWE-400); view without ids (CWE-200).
func (g *Gateway) coordWatch(w http.ResponseWriter, ctx context.Context, b *coordBook, id string, since int64, d time.Duration) *apiErr {
	b.mu.Lock()
	cr := b.resources[id]
	if cr == nil {
		b.mu.Unlock()
		return newErr(404, "not found", "not_found")
	}
	if since >= 0 && cr.version == since {
		if cr.watch == nil {
			cr.watch = make(chan struct{})
		}
		ch := cr.watch
		b.mu.Unlock()
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ch:
		case <-timer.C:
		case <-ctx.Done():
			return nil
		}
		g.coordSweep(b, time.Now())
		b.mu.Lock()
		if b.resources[id] == nil {
			b.mu.Unlock()
			return ok(w, Map{"object": "coord.resource", "id": id, "deleted": true})
		}
	}
	v := b.resources[id].view(false)
	b.mu.Unlock()
	return ok(w, v)
}

// coordPatchResource changes human_keys and/or takeover of a live resource (full admin; adminGuard ran in route()).
func (g *Gateway) coordPatchResource(w http.ResponseWriter, r *http.Request, b *coordBook, id string) *apiErr {
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	humans, okH, setH := []string(nil), true, false
	takeover, okT, setT := false, true, false
	for key, v := range body {
		switch key {
		case "human_keys":
			humans, okH = coordHumanKeys(v)
			setH = true
		case "takeover":
			takeover, okT = v.(bool)
			setT = true
		default:
			return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
		}
	}
	if !okH || !okT || (!setH && !setT) {
		return newErr(400, "human_keys (up to 16 key ids) and/or takeover true|false", "invalid_request")
	}
	b.mu.Lock()
	cr := b.resources[id]
	if cr == nil {
		b.mu.Unlock()
		return newErr(404, "not found", "not_found")
	}
	if setH {
		cr.HumanKeys = humans
	}
	if setT {
		cr.Takeover = takeover
	}
	cr.bump()
	b.dirty = true
	v := cr.view(true)
	b.mu.Unlock()
	log.Printf("coord: resource %s options changed", id)
	return ok(w, v)
}
