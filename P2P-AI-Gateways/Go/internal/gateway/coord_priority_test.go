package gateway

// coord_priority_test.go — tests for SHP-N5 (coord_priority.go): priority classes order the queue, only listed keys
// may join as human, human take-over sends agents back to waiting and revokes nothing it should keep, emergency
// disconnect and resume, read-only watchers wake on change without polling and see no ids, options persist.

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newKeyWithID makes a user key and returns its secret and id.
func newKeyWithID(t *testing.T, e *env) (string, string) {
	t.Helper()
	r := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "u"})
	if r.status != 201 && r.status != 200 {
		t.Fatalf("key: %d %s", r.status, r.text)
	}
	return r.json["key"].(string), r.json["id"].(string)
}

func coordJoinClass(t *testing.T, e *env, key, res, class string, units int) Map {
	t.Helper()
	r := e.call("POST", "/v1/coord/resources/"+res+"/join", key, Map{"units": units, "class": class})
	if r.status != 201 {
		t.Fatalf("join %s: %d %s", class, r.status, r.text)
	}
	return r.json
}

func TestCoordPriorityClassesOrderTheQueue(t *testing.T) {
	e := setup(t, coordOnCfg)
	human, humanID := newKeyWithID(t, e)
	r := e.call("POST", coordAdminRoute, adminKey, Map{"name": "Owner PC", "human_keys": []string{humanID}})
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.text)
	}
	res := r.json["id"].(string)
	holder, auto, agent := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	h := coordJoinClass(t, e, holder, res, "agent", 1)
	a1 := coordJoinClass(t, e, auto, res, "automation", 1)
	a2 := coordJoinClass(t, e, agent, res, "agent", 1)
	// SECURITY: an unlisted key cannot claim human (NIST AC-6); a bad class is refused.
	if r := e.call("POST", "/v1/coord/resources/"+res+"/join", agent, Map{"class": "human"}); r.status != 403 {
		t.Fatalf("unlisted human: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/coord/resources/"+res+"/join", agent, Map{"class": "root"}); r.status != 400 {
		t.Fatalf("bad class: %d", r.status)
	}
	hu := coordJoinClass(t, e, human, res, "human", 1)
	if h["state"] != "held" || hu["state"] != "waiting" || fmt.Sprint(hu["position"]) != "1" {
		t.Fatalf("human should be first in line: %v / %v", h, hu)
	}
	view := e.call("GET", "/v1/coord/tickets/"+a1["id"].(string), auto, nil).json
	if fmt.Sprint(view["position"]) != "3" || view["class"] != "automation" {
		t.Fatalf("automation should be last: %v", view)
	}
	// The visible queue shows classes in grant order, never ids (CWE-200).
	list := e.call("GET", "/v1/coord/resources", agent, nil)
	if !strings.Contains(list.text, `"queue_classes":["human","agent","automation"]`) || strings.Contains(list.text, humanID) {
		t.Fatalf("public queue: %s", list.text)
	}
	e.call("DELETE", "/v1/coord/tickets/"+h["id"].(string), holder, nil)
	if s := e.call("GET", "/v1/coord/tickets/"+hu["id"].(string), human, nil).json["state"]; s != "held" {
		t.Fatalf("human not granted next: %v", s)
	}
	_ = a2
}

func TestCoordHumanTakeoverAndEmergencyDisconnect(t *testing.T) {
	e := setup(t, coordOnCfg)
	human, humanID := newKeyWithID(t, e)
	r := e.call("POST", coordAdminRoute, adminKey, Map{"name": "GPU box", "capacity": 2, "human_keys": []string{humanID}, "takeover": true})
	res := r.json["id"].(string)
	agent, auto, other := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	ta := coordJoinClass(t, e, agent, res, "agent", 1)
	tz := coordJoinClass(t, e, auto, res, "automation", 1)
	if ta["state"] != "held" || tz["state"] != "held" {
		t.Fatalf("both should hold: %v %v", ta, tz)
	}
	// The human needs 1 unit: automation gives way before the agent, at once, and goes first in its class.
	hu := coordJoinClass(t, e, human, res, "human", 1)
	if hu["state"] != "held" {
		t.Fatalf("take-over not immediate: %v", hu)
	}
	z := e.call("GET", "/v1/coord/tickets/"+tz["id"].(string), auto, nil).json
	a := e.call("GET", "/v1/coord/tickets/"+ta["id"].(string), agent, nil).json
	if z["state"] != "waiting" || fmt.Sprint(z["preempted"]) != "1" || a["state"] != "held" {
		t.Fatalf("wrong holder sent back: auto %v agent %v", z, a)
	}
	// Emergency disconnect: only admin or a listed human; others see 404 (CWE-639).
	if r := e.call("POST", "/v1/coord/resources/"+res+"/disconnect", other, nil); r.status != 404 {
		t.Fatalf("stranger disconnect: %d", r.status)
	}
	d := e.call("POST", "/v1/coord/resources/"+res+"/disconnect", human, nil)
	if d.status != 200 || d.json["paused"] != true || fmt.Sprint(d.json["used"]) != "0" {
		t.Fatalf("disconnect: %d %s", d.status, d.text)
	}
	if s := e.call("GET", "/v1/coord/tickets/"+ta["id"].(string), agent, nil).json["state"]; s != "disconnected" {
		t.Fatalf("holder after disconnect: %v", s)
	}
	// Paused: a new joiner waits, the waiter keeps its place.
	if s := coordJoinClass(t, e, other, res, "agent", 1)["state"]; s != "waiting" {
		t.Fatalf("granted while paused: %v", s)
	}
	if r := e.call("POST", "/v1/coord/resources/"+res+"/resume", adminKey, nil); r.status != 200 || r.json["paused"] != false {
		t.Fatalf("resume: %d %s", r.status, r.text)
	}
	if s := e.call("GET", "/v1/coord/tickets/"+tz["id"].(string), auto, nil).json["state"]; s != "held" {
		t.Fatalf("waiter not granted after resume: %v", s)
	}
	// No take-over when other humans hold the rest.
	r = e.call("POST", coordAdminRoute, adminKey, Map{"name": "Solo", "human_keys": []string{humanID}, "takeover": true})
	solo := r.json["id"].(string)
	coordJoinClass(t, e, human, solo, "human", 1)
	if s := coordJoinClass(t, e, human, solo, "human", 1)["state"]; s != "waiting" {
		t.Fatalf("human took from a human: %v", s)
	}
}

func TestCoordWatchWakesOnChangeWithoutPolling(t *testing.T) {
	e := setup(t, coordOnCfg)
	res := mkCoordResource(t, e, "Owner PC", 1, "fifo")
	watcher, a := e.userKey(-1), e.userKey(-1)
	first := e.call("GET", "/v1/coord/resources/"+res+"/watch", watcher, nil)
	if first.status != 200 {
		t.Fatalf("watch: %d %s", first.status, first.text)
	}
	v := fmt.Sprint(first.json["version"])
	done := make(chan resp, 1)
	go func() {
		done <- e.call("GET", "/v1/coord/resources/"+res+"/watch?since="+v+"&timeout_s=20", watcher, nil)
	}()
	time.Sleep(150 * time.Millisecond)
	start := time.Now()
	coordJoin(t, e, a, res, 1)
	select {
	case r := <-done:
		if r.status != 200 || fmt.Sprint(r.json["version"]) == v || fmt.Sprint(r.json["used"]) != "1" {
			t.Fatalf("woken view: %d %s", r.status, r.text)
		}
		if strings.Contains(r.text, "ct_") || strings.Contains(r.text, "human_keys") {
			t.Fatalf("watch leaks ids: %s", r.text) // SECURITY: CWE-200
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("watch woke late")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("watch did not wake on change")
	}
	if r := e.call("GET", "/v1/coord/resources/"+res+"/watch?timeout_s=99", watcher, nil); r.status != 400 {
		t.Fatalf("timeout cap: %d", r.status)
	}
	if r := e.call("GET", "/v1/coord/resources/"+res+"/watch?since=-3", watcher, nil); r.status != 400 {
		t.Fatalf("bad since: %d", r.status)
	}
	if r := e.call("POST", "/v1/coord/resources/"+res+"/watch", watcher, nil); r.status != 405 {
		t.Fatalf("watch method: %d", r.status)
	}
}

func TestCoordPriorityOptionsPatchAndPersist(t *testing.T) {
	file := filepath.Join(t.TempDir(), "coord.json")
	cfg := func(c *Config) { coordOnCfg(c); c.Fabric.CoordQueuesFile = file }
	e := setup(t, cfg)
	_, humanID := newKeyWithID(t, e)
	res := mkCoordResource(t, e, "Owner PC", 1, "fifo")
	for name, body := range map[string]Map{
		"unknown":    {"owner": "x"},
		"empty":      {},
		"bad id":     {"human_keys": []string{"k 1"}},
		"duplicate":  {"human_keys": []string{"k1", "k1"}},
		"not a bool": {"takeover": "yes"},
	} {
		if r := e.call("PATCH", coordAdminRoute+"/"+res, adminKey, body); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
	}
	if r := e.call("PATCH", coordAdminRoute+"/"+res, e.userKey(-1), Map{"takeover": true}); r.status != 401 && r.status != 403 {
		t.Fatalf("user patched: %d", r.status)
	}
	r := e.call("PATCH", coordAdminRoute+"/"+res, adminKey, Map{"human_keys": []string{humanID}, "takeover": true})
	if r.status != 200 || r.json["takeover"] != true || !strings.Contains(r.text, humanID) {
		t.Fatalf("patch: %d %s", r.status, r.text)
	}
	e.call("POST", "/v1/coord/resources/"+res+"/disconnect", adminKey, nil)
	auto := e.userKey(-1)
	coordJoinClass(t, e, auto, res, "automation", 1)
	// A second gateway on the same file sees the options, the pause and the ticket's class.
	b := e.gw.newCoordBook()
	if b.loadErr != nil {
		t.Fatalf("load: %v", b.loadErr)
	}
	cr := b.resources[res]
	if cr == nil || !cr.Takeover || !cr.Paused || len(cr.HumanKeys) != 1 || len(cr.queue) != 1 || cr.queue[0].Class != "automation" {
		t.Fatalf("persisted: %+v", cr)
	}
}
