package gateway

// coord_queues_test.go — tests for CWF-11 (coord_queues.go): off by default, admin-only resources, strict bodies,
// a waiter wakes the moment a holder releases (no polling), tickets are owner-only (CWE-639), capacity sharing with
// bounded backfill, fair order, lease expiry, resource removal wakes waiters, and foreman grants tied to a held
// ticket (capped expiry, revoked with the ticket).

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func coordOnCfg(c *Config) { c.Fabric = defaultFabric(); c.Fabric.CoordQueues = "on" }

func mkCoordResource(t *testing.T, e *env, name string, capacity int, order string) string {
	t.Helper()
	r := e.call("POST", coordAdminRoute, adminKey, Map{"name": name, "capacity": capacity, "order": order})
	if r.status != 201 {
		t.Fatalf("create resource: %d %s", r.status, r.text)
	}
	return r.json["id"].(string)
}

func coordJoin(t *testing.T, e *env, key, res string, units int) Map {
	t.Helper()
	r := e.call("POST", "/v1/coord/resources/"+res+"/join", key, Map{"units": units, "note": "test run"})
	if r.status != 201 {
		t.Fatalf("join: %d %s", r.status, r.text)
	}
	return r.json
}

func TestCoordQueuesOffByDefaultAndAdminOnly(t *testing.T) {
	off := setup(t, nil)
	if r := off.call("GET", "/v1/coord/resources", off.userKey(-1), nil); r.status != 404 {
		t.Fatalf("off: %d", r.status)
	}
	e := setup(t, coordOnCfg)
	user := e.userKey(-1)
	if r := e.call("GET", "/v1/coord/resources", "", nil); r.status != 401 && r.status != 403 {
		t.Fatalf("no key: %d", r.status)
	}
	if r := e.call("POST", coordAdminRoute, user, Map{"name": "PC"}); r.status != 401 && r.status != 403 {
		t.Fatalf("user created a resource: %d", r.status)
	}
	for name, body := range map[string]Map{
		"unknown field": {"name": "PC", "owner": "x"},
		"no name":       {"capacity": 1},
		"control chars": {"name": "PC\nX"},
		"capacity 0":    {"name": "PC", "capacity": 0},
		"capacity frac": {"name": "PC", "capacity": 1.5},
		"lease short":   {"name": "PC", "lease_s": 5},
		"bad order":     {"name": "PC", "order": "random"},
	} {
		if r := e.call("POST", coordAdminRoute, adminKey, body); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
	}
	mkCoordResource(t, e, "Owner PC", 1, "fifo")
	if r := e.call("POST", coordAdminRoute, adminKey, Map{"name": "owner pc"}); r.status != 409 {
		t.Fatalf("duplicate name: %d", r.status)
	}
	// The public list shows counts only (CWE-200).
	r := e.call("GET", "/v1/coord/resources", user, nil)
	if r.status != 200 || strings.Contains(r.text, "holder_tickets") || !strings.Contains(r.text, "Owner PC") {
		t.Fatalf("public list: %d %s", r.status, r.text)
	}
}

func TestCoordWaiterWakesOnReleaseWithoutPolling(t *testing.T) {
	e := setup(t, coordOnCfg)
	res := mkCoordResource(t, e, "Owner PC", 1, "fifo")
	a, b := e.userKey(-1), e.userKey(-1)
	ta := coordJoin(t, e, a, res, 1)
	tb := coordJoin(t, e, b, res, 1)
	if ta["state"] != "held" || tb["state"] != "waiting" || fmt.Sprint(tb["position"]) != "1" {
		t.Fatalf("join states: %v / %v", ta, tb)
	}
	idA, idB := ta["id"].(string), tb["id"].(string)
	// SECURITY: B cannot see, renew or release A's ticket (CWE-639).
	for _, c := range []struct{ m, p string }{{"GET", ""}, {"DELETE", ""}, {"POST", "/renew"}} {
		if r := e.call(c.m, "/v1/coord/tickets/"+idA+c.p, b, nil); r.status != 404 {
			t.Fatalf("%s %s by other key: %d", c.m, c.p, r.status)
		}
	}
	if r := e.call("POST", "/v1/coord/tickets/"+idB+"/renew", b, nil); r.status != 409 {
		t.Fatalf("renew while waiting: %d", r.status)
	}
	if r := e.call("GET", "/v1/coord/tickets/"+idB+"/wait?timeout_s=99", b, nil); r.status != 400 {
		t.Fatalf("long timeout: %d", r.status)
	}
	type result struct {
		r       resp
		elapsed time.Duration
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		r := e.call("GET", "/v1/coord/tickets/"+idB+"/wait?timeout_s=30", b, nil)
		done <- result{r, time.Since(start)}
	}()
	time.Sleep(300 * time.Millisecond) // the waiter is parked on its channel
	released := time.Now()
	if r := e.call("DELETE", "/v1/coord/tickets/"+idA, a, nil); r.status != 200 || r.json["state"] != "released" {
		t.Fatalf("release: %d %s", r.status, r.text)
	}
	got := <-done
	wake := time.Since(released)
	if got.r.status != 200 || got.r.json["state"] != "held" {
		t.Fatalf("wait: %d %s", got.r.status, got.r.text)
	}
	if wake > 2*time.Second {
		t.Fatalf("waiter woke %v after the release (should be at once)", wake)
	}
	t.Logf("waiter woke %v after the release (one request, no polling)", wake.Round(time.Millisecond))
	// A held ticket's wait answers at once; renew works for the holder.
	if r := e.call("GET", "/v1/coord/tickets/"+idB+"/wait?timeout_s=30", b, nil); r.status != 200 || r.json["state"] != "held" {
		t.Fatalf("held wait: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/coord/tickets/"+idB+"/renew", b, nil); r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.text)
	}
	// Admin sees ticket ids.
	if r := e.call("GET", coordAdminRoute, adminKey, nil); !strings.Contains(r.text, idB) {
		t.Fatalf("admin list: %s", r.text)
	}
}

func TestCoordCapacityBackfillAndBoundedSkips(t *testing.T) {
	e := setup(t, coordOnCfg)
	res := mkCoordResource(t, e, "GPU", 2, "fifo")
	k := e.userKey(-1)
	if r := e.call("POST", "/v1/coord/resources/"+res+"/join", k, Map{"units": 3}); r.status != 400 {
		t.Fatalf("units over capacity: %d", r.status)
	}
	if r := e.call("POST", "/v1/coord/resources/"+res+"/join", k, Map{"units": 1, "extra": 1}); r.status != 400 {
		t.Fatalf("unknown field: %d", r.status)
	}
	first := coordJoin(t, e, k, res, 1) // held, 1 of 2 used
	big := coordJoin(t, e, k, res, 2)   // head, does not fit
	if first["state"] != "held" || big["state"] != "waiting" {
		t.Fatalf("states: %v %v", first["state"], big["state"])
	}
	// Small waiters may jump the big head at most coordMaxSkips times in a row.
	var small []string
	for i := 0; i < coordMaxSkips+1; i++ {
		s := coordJoin(t, e, k, res, 1)
		small = append(small, s["id"].(string))
		if s["state"] == "held" {
			// release it at once so the next one has room to jump too
			e.call("DELETE", "/v1/coord/tickets/"+s["id"].(string), k, nil)
		}
	}
	b := e.gw.coordBook()
	b.mu.Lock()
	skips := b.resources[res].skips
	last := b.tickets[small[len(small)-1]].State
	b.mu.Unlock()
	if skips != coordMaxSkips || last != "waiting" {
		t.Fatalf("skips %d, last small %s (want %d, waiting)", skips, last, coordMaxSkips)
	}
	// Releasing the first holder lets the big head in.
	e.call("DELETE", "/v1/coord/tickets/"+first["id"].(string), k, nil)
	if r := e.call("GET", "/v1/coord/tickets/"+big["id"].(string), k, nil); r.json["state"] != "held" {
		t.Fatalf("big head not granted: %s", r.text)
	}
}

func TestCoordFairOrderAndLeaseExpiry(t *testing.T) {
	e := setup(t, coordOnCfg)
	res := mkCoordResource(t, e, "PC", 1, "fair")
	heavy, light := e.userKey(-1), e.userKey(-1)
	h := coordJoin(t, e, heavy, res, 1)
	b := e.gw.coordBook()
	// The heavy key held the PC for an hour before (fair order counts held time per key).
	b.mu.Lock()
	b.tickets[h["id"].(string)].Granted = time.Now().Add(-time.Hour)
	b.mu.Unlock()
	h2 := coordJoin(t, e, heavy, res, 1) // waiting, joined first
	l := coordJoin(t, e, light, res, 1)  // waiting, joined second
	if l["position"] == nil || fmt.Sprint(l["position"]) != "2" {
		t.Fatalf("before release: light %v", l)
	}
	e.call("DELETE", "/v1/coord/tickets/"+h["id"].(string), heavy, nil)
	if r := e.call("GET", "/v1/coord/tickets/"+l["id"].(string), light, nil); r.json["state"] != "held" {
		t.Fatalf("fair: light key should go first: %s", r.text)
	}
	// Lease expiry: the light key's lease runs out, the heavy key gets its turn on the next request.
	b.mu.Lock()
	b.tickets[l["id"].(string)].Expires = time.Now().Add(-time.Second)
	b.mu.Unlock()
	if r := e.call("GET", "/v1/coord/tickets/"+l["id"].(string), light, nil); r.json["state"] != "expired" {
		t.Fatalf("expired: %s", r.text)
	}
	if r := e.call("GET", "/v1/coord/tickets/"+h2["id"].(string), heavy, nil); r.json["state"] != "held" {
		t.Fatalf("next after expiry: %s", r.text)
	}
}

func TestCoordRemoveResourceWakesWaiters(t *testing.T) {
	e := setup(t, coordOnCfg)
	res := mkCoordResource(t, e, "PC", 1, "fifo")
	k := e.userKey(-1)
	coordJoin(t, e, k, res, 1)
	w := coordJoin(t, e, k, res, 1)
	done := make(chan resp, 1)
	go func() { done <- e.call("GET", "/v1/coord/tickets/"+w["id"].(string)+"/wait?timeout_s=30", k, nil) }()
	time.Sleep(200 * time.Millisecond)
	if r := e.call("DELETE", coordAdminRoute+"/"+res, adminKey, nil); r.status != 200 {
		t.Fatalf("remove: %d %s", r.status, r.text)
	}
	select {
	case r := <-done:
		if r.json["state"] != "removed" {
			t.Fatalf("waiter state: %s", r.text)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter not woken by removal")
	}
}

func TestCoordTicketLimitsPerKey(t *testing.T) {
	e := setup(t, coordOnCfg)
	res := mkCoordResource(t, e, "PC", 1, "fifo")
	k := e.userKey(-1)
	for i := 0; i < coordMaxPerKey; i++ {
		coordJoin(t, e, k, res, 1)
	}
	if r := e.call("POST", "/v1/coord/resources/"+res+"/join", k, Map{}); r.status != 429 {
		t.Fatalf("over the per-key cap: %d", r.status)
	}
}

func TestCoordForemanGrantTiedToTicket(t *testing.T) {
	ae, _, _, grants := foremanEnv(t, true)
	ae.gw.Cfg.Fabric.CoordQueues = "on"
	res := mkCoordResource(t, ae.env, "Owner PC", 1, "fifo")
	key, other := ae.userKey(-1), ae.userKey(-1)
	held := coordJoin(t, ae.env, key, res, 1)
	waiting := coordJoin(t, ae.env, key, res, 1)
	grant := func(k, ticket string) resp {
		return ae.call("POST", "/v1/foreman/grants", k, Map{"model": "m", "goal": "run the PC check", "ttl_s": 21600, "coord_ticket": ticket})
	}
	if r := grant(key, waiting["id"].(string)); r.status != 409 {
		t.Fatalf("grant on a waiting ticket: %d %s", r.status, r.text)
	}
	if r := grant(other, held["id"].(string)); r.status != 404 {
		t.Fatalf("grant on another key's ticket: %d", r.status)
	}
	if r := grant(key, "ct_nope"); r.status != 400 {
		t.Fatalf("bad ticket id: %d", r.status)
	}
	r := grant(key, held["id"].(string))
	if r.status != 201 {
		t.Fatalf("grant: %d %s", r.status, r.text)
	}
	gid := r.json["id"].(string)
	if exp, lease := r.json["expires_at"].(float64), held["expires_at"].(float64); exp > lease+1 {
		t.Fatalf("grant expiry %v past lease %v", exp, lease)
	}
	waitFor(t, func() bool { return grants.len() == 1 }, "the tools node gets the run_grant")
	// Releasing the ticket revokes the grant and tells the node.
	ae.call("DELETE", "/v1/coord/tickets/"+held["id"].(string), key, nil)
	if v := ae.call("GET", "/v1/foreman/grants/"+gid, key, nil); v.json["state"] != "revoked" {
		t.Fatalf("grant after release: %s", v.text)
	}
	waitFor(t, func() bool { return grants.len() == 2 && grants.at(1)["type"] == "run_grant_revoke" }, "the node gets the revoke")
}
