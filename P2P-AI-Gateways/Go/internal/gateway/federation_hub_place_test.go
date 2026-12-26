package gateway

// federation_hub_place_test.go -- tests of slice 7f (federation_hub_place.go): project placement.
//
// What it checks: the pure function against decentralized/protocol/vectors/placement.json (the
// vectors the site's TypeScript mirror uses too) and the worked example of federation-design.md
// 9.4; the bounded, expiring active-project set; the X-P2P-Project header rules; routing to the
// placed member first and the fallback when the placed members are busy; the placement view and
// its sampling bound; and that no pseudonym appears in any admin answer or log line.
// SECURITY: CWE-20, CWE-400, CWE-770, NIST AC-4, NIST SC-5.

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// placeVectors is the layout of placement.json.
type placeVectors struct {
	Tag string `json:"tag"`
	U   []struct {
		Project  string  `json:"project"`
		MemberID string  `json:"member_id"`
		U        float64 `json:"u"`
	} `json:"u"`
	Cases []struct {
		Name    string `json:"name"`
		Members []struct {
			MemberID    string  `json:"member_id"`
			Slots       int     `json:"slots"`
			Reliability float64 `json:"reliability"`
			Online      bool    `json:"online"`
			Approved    bool    `json:"approved"`
			Cluster     string  `json:"cluster"`
		} `json:"members"`
		Projects   int    `json:"projects"`
		Pin        string `json:"pin"`
		Placements []struct {
			Project string `json:"project"`
			Order   []struct {
				MemberID string  `json:"member_id"`
				Score    float64 `json:"score"`
			} `json:"order"`
			Placed []string `json:"placed"`
		} `json:"placements"`
	} `json:"cases"`
}

func placeNear(a, b float64) bool { return math.Abs(a-b) <= 1e-12*math.Max(1, math.Abs(b)) }

func TestPlacementVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "decentralized", "protocol", "vectors", "placement.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v placeVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	eq(t, v.Tag, placeTag, "tag")
	for _, c := range v.U {
		if got := placeU(c.Project, c.MemberID); !placeNear(got, c.U) {
			t.Fatalf("u(%s, %s) = %v, want %v", c.Project, c.MemberID, got, c.U)
		}
	}
	if len(v.Cases) < 8 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		ms := make([]placeMember, 0, len(c.Members))
		for _, m := range c.Members {
			ms = append(ms, placeMember{ID: m.MemberID, Slots: m.Slots, Rel: m.Reliability, Online: m.Online,
				Approved: m.Approved, Cluster: m.Cluster, Gateways: 1})
		}
		for _, p := range c.Placements {
			order := placeOrder(p.Project, placeEligible(ms, c.Pin))
			eq(t, len(order), len(p.Order), c.Name+": order length")
			for i, o := range p.Order {
				if order[i].Member().ID != o.MemberID || !placeNear(order[i].Score(), o.Score) {
					t.Fatalf("%s %s #%d: got %s %v, want %s %v", c.Name, p.Project, i, order[i].Member().ID, order[i].Score(), o.MemberID, o.Score)
				}
			}
			got := place(p.Project, c.Pin, ms, c.Projects)
			eq(t, strings.Join(got, ","), strings.Join(p.Placed, ","), c.Name+" "+p.Project)
		}
	}
}

// TestPlacementWorkedExample is section 9.4's example, written out so the doc and the code agree.
func TestPlacementWorkedExample(t *testing.T) {
	ms := []placeMember{
		{ID: "gw-a", Slots: 8, Rel: 1.0, Online: true, Approved: true},
		{ID: "gw-b", Slots: 4, Rel: 0.5, Online: true, Approved: true},
		{ID: "gw-c", Slots: 6, Rel: 1.0, Online: true, Approved: true},
		{ID: "gw-d", Slots: 2, Rel: 0.9, Online: true, Approved: true},
		{ID: "gw-e", Slots: 8, Rel: 0.1, Online: true, Approved: true},
		{ID: "gw-f", Slots: 8, Rel: 1.0, Online: false, Approved: true},
	}
	want4 := []string{"gw-a,gw-b", "gw-b,gw-c", "gw-c,gw-a", "gw-d,gw-a"}
	for i, w := range want4 {
		eq(t, strings.Join(place(fmt.Sprintf("proj-%d", i+1), "", ms, 4), ","), w, "4 projects")
	}
	// proj-1's first score is 0.1036 as the doc's table says.
	eq(t, math.Round(placeOrder("proj-1", placeEligible(ms, ""))[0].Score()*1e4)/1e4, 0.1036, "doc score")
	counts := map[string]int{}
	for i := 1; i <= 12; i++ {
		got := place(fmt.Sprintf("proj-%d", i), "", ms, 12)
		eq(t, len(got), 2, "k_min with 12 projects")
		for _, id := range got {
			counts[id]++
		}
	}
	eq(t, fmt.Sprint(counts), "map[gw-a:11 gw-b:3 gw-c:7 gw-d:3]", "12-project counts")
	eq(t, strings.Join(place("proj-1", "", ms, 1), ","), "gw-a,gw-b,gw-c,gw-d", "1 project gets the pool")
	eq(t, len(place("proj-1", "nowhere", ms, 1)), 0, "pin to an empty cluster")
	eq(t, len(place("proj-1", "", nil, 0)), 0, "no members")
}

func TestHubProjectsSet(t *testing.T) {
	var s hubProjects
	t0 := time.Unix(1800000000, 0)
	eq(t, s.touch("p-old", t0), 1, "first")
	for i := 0; i < hubMaxProjects-1; i++ {
		s.touch(fmt.Sprintf("p-%d", i), t0.Add(time.Second))
	}
	eq(t, s.touch("p-old", t0.Add(2*time.Second)), hubMaxProjects, "full, p-old seen again")
	// At the bound the least recently seen goes: p-0, not p-old.
	eq(t, s.touch("p-new", t0.Add(3*time.Second)), hubMaxProjects, "still at the bound")
	if s.idx["p-0"] != nil || s.idx["p-old"] == nil || s.idx["p-new"] == nil {
		t.Fatal("eviction is not least recently seen")
	}
	// After 30 days without a request a project no longer counts.
	later := t0.Add(2*time.Second + hubProjectTTL + time.Second)
	got := s.snapshot(later)
	eq(t, len(got), 1, "only p-new is left")
	eq(t, got[0], "p-new", "survivor")
}

func TestHubProjectHeader(t *testing.T) {
	good := "0123456789abcdef0123456789abcdef"
	for _, c := range []struct {
		vals []string
		want string
		bad  bool
	}{
		{nil, "", false}, {[]string{good}, good, false},
		{[]string{strings.ToUpper(good)}, "", true}, {[]string{good[:31]}, "", true}, {[]string{good + "0"}, "", true},
		{[]string{""}, "", true}, {[]string{good, good}, "", true}, {[]string{"../" + good[3:]}, "", true},
	} {
		r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		for _, v := range c.vals {
			r.Header.Add("X-P2P-Project", v)
		}
		got, e := hubProjectHeader(r)
		if got != c.want || (e != nil) != c.bad {
			t.Fatalf("%q: %q %v", c.vals, got, e)
		}
	}
	// Through the API: refused with a fixed message that does not echo the value (CWE-117).
	he := newHubEnv(t, nil)
	r := he.call("POST", "/v1/chat/completions", he.userKey(-1), chat("x", nil), "X-P2P-Project", "EVIL-VALUE")
	eq(t, r.status, 400, "bad header refused")
	if strings.Contains(r.text, "EVIL") {
		t.Fatal("the bad value was echoed")
	}
	// A gateway without the hub ignores the header.
	plain := setup(t, nil)
	plain.addNode("n1", 24, nil)
	eq(t, plain.call("POST", "/v1/chat/completions", plain.userKey(-1), chat("x", nil), "X-P2P-Project", "EVIL-VALUE").status, 200, "ignored without the hub")
}

// serve heartbeats the members until one gets a fed_infer, answers it and returns its index.
func serveOne(t *testing.T, rms []*rawMember, rec Map) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for i, rm := range rms {
			if _, cmds := rm.beat(rec); len(cmds) > 0 && cmds[0]["type"] == "fed_infer" {
				eq(t, rm.result(okResult(cmds[0], "hi", 1, 1)), 200, "result")
				return i
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no member got the request")
	return -1
}

func TestHubPlacementRouting(t *testing.T) {
	he := newHubEnv(t, nil)
	rec := capRec(Map{"trusted": 1}, Map{"max_concurrent": 2})
	rms := []*rawMember{}
	for i := 0; i < 3; i++ {
		rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
		rm.beat(rec)
		rms = append(rms, rm)
	}
	idx := map[string]int{}
	for i, rm := range rms {
		idx[rm.id] = i
	}
	// Other active projects shrink the share, so a project places the two-member minimum.
	now := he.h.now()
	for i := 0; i < 9; i++ {
		he.h.projects.touch(fmt.Sprintf("%032x", i+1), now)
	}
	user := he.userKey(-1)
	proj := "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	he.h.projects.touch(proj, now)
	he.h.mu.Lock()
	placed := place(proj, "", he.h.placeMembersLocked(now, TrustPublic), 10)
	he.h.mu.Unlock()
	eq(t, len(placed), 2, "two placed")
	for round := 0; round < 3; round++ {
		done := make(chan resp, 1)
		go func() {
			done <- he.call("POST", "/v1/chat/completions", user, chat("x", nil), "X-P2P-Project", proj)
		}()
		eq(t, serveOne(t, rms, rec), idx[placed[0]], "the first placed member answers")
		eq(t, (<-done).status, 200, "answer")
	}
	// Fallback: both placed members are busy, so the request goes to the third member.
	he.h.mu.Lock()
	for _, id := range placed {
		he.h.links[id].inflight = he.h.links[id].capacity.maxConc
	}
	he.h.mu.Unlock()
	done := make(chan resp, 1)
	go func() { done <- he.call("POST", "/v1/chat/completions", user, chat("x", nil), "X-P2P-Project", proj) }()
	got := serveOne(t, rms, rec)
	if got == idx[placed[0]] || got == idx[placed[1]] {
		t.Fatal("a busy placed member was used")
	}
	eq(t, (<-done).status, 200, "fallback answer")
	he.h.mu.Lock()
	for _, id := range placed {
		he.h.links[id].inflight = 0
	}
	he.h.mu.Unlock()

	// The view counts the 10 projects; every pseudonym stays out of every admin answer and log.
	mon := he.monitorKey(t)
	v := he.call("GET", "/v1/admin/federation/placement", mon, nil)
	eq(t, v.status, 200, "monitor reads placement")
	eq(t, v.json["projects"], 10.0, "projects")
	eq(t, v.json["gateways_total"], 3.0, "gateways")
	eq(t, v.json["sampled"], false, "not sampled")
	sum := 0.0
	for _, x := range v.json["members"].([]any) {
		m := x.(Map)
		eq(t, m["eligible"], true, "eligible")
		sum += m["projects"].(float64)
	}
	if sum < 20 || sum > 30 {
		t.Fatalf("placements counted %v", sum)
	}
	texts := []string{v.text, he.logs.String()}
	for _, p := range []string{"/v1/admin/federation/hub", "/v1/admin/federation/members", "/v1/admin/federation/clusters",
		"/v1/admin/federation/placement", "/v1/admin/federation/tokens", "/v1/admin/usage"} {
		texts = append(texts, he.call("GET", p, adminKey, nil).text)
	}
	for _, s := range texts {
		for i := 0; i < 9; i++ {
			if strings.Contains(s, fmt.Sprintf("%032x", i+1)) {
				t.Fatal("a project pseudonym appears in an admin answer or log")
			}
		}
		if strings.Contains(s, proj) {
			t.Fatal("the project pseudonym appears in an admin answer or log")
		}
	}
	// Without the header the planner's order is untouched (no project recorded).
	eq(t, len(he.h.projects.snapshot(he.h.now())), 10, "no new project")
}

// TestHubPlacementViewBound fills the set to the bound with 30 members: the view samples within
// its budget and caches the expensive answer (CWE-400).
func TestHubPlacementViewBound(t *testing.T) {
	he := newHubEnv(t, nil)
	h := he.h
	now := h.now()
	h.mu.Lock()
	for i := 0; i < 30; i++ {
		id := fmt.Sprintf("%040x", i+1)
		h.members[id] = hubMember{MemberID: id, Status: "approved", Trust: "trusted"}
		h.links[id] = &hubLink{memberID: id, lastSeen: now, software: "p2p-gateway-go/test",
			capacity: &hubCapacity{maxConc: 1 + i%4, gateways: 1}, nodes: map[Trust]*Node{TrustPublic: {}}}
	}
	h.mu.Unlock()
	for i := 0; i < hubMaxProjects; i++ {
		h.projects.touch(fmt.Sprintf("%032x", i), now)
	}
	began := time.Now()
	v := h.placementView()
	eq(t, v["projects"], hubMaxProjects, "projects")
	eq(t, v["sampled"], true, "sampled")
	eq(t, v["gateways_total"], 30, "gateways")
	total := 0
	for _, m := range v["members"].([]Map) {
		total += m["projects"].(int)
		eq(t, m["kind"], "go", "kind")
	}
	// Each project places at least two members; scaled counts stay near 2 per project or more.
	if total < 2*hubMaxProjects-100 {
		t.Fatalf("scaled placements %d", total)
	}
	t.Logf("view over %d projects x 30 members took %v", hubMaxProjects, time.Since(began))
	h.mu.Lock()
	delete(h.links, fmt.Sprintf("%040x", 1))
	h.mu.Unlock()
	eq(t, h.placementView()["gateways_total"], 30, "cached answer within 30 s")
}

// TestHubPlacementTrust: a member the hub routes only at public is not placed for a request that
// needs trusted, and placement reads the hub's own facts (offline, unapproved, no record).
func TestHubPlacementTrust(t *testing.T) {
	he := newHubEnv(t, nil)
	h := he.h
	now := h.now()
	add := func(id, status string, nodes map[Trust]*Node, seen time.Time, capRec *hubCapacity) {
		h.members[id] = hubMember{MemberID: id, Status: status}
		h.links[id] = &hubLink{memberID: id, lastSeen: seen, capacity: capRec, nodes: nodes}
	}
	h.mu.Lock()
	add("pub", "approved", map[Trust]*Node{TrustPublic: {}}, now, &hubCapacity{maxConc: 4})
	add("tru", "approved", map[Trust]*Node{TrustTrusted: {}, TrustPublic: {}}, now, &hubCapacity{maxConc: 4})
	add("old", "approved", map[Trust]*Node{TrustTrusted: {}}, now.Add(-time.Hour), &hubCapacity{maxConc: 4})
	add("pen", "pending", map[Trust]*Node{TrustTrusted: {}}, now, &hubCapacity{maxConc: 4})
	add("rec", "approved", map[Trust]*Node{TrustTrusted: {}}, now, nil)
	add("non", "approved", map[Trust]*Node{}, now, &hubCapacity{maxConc: 4})
	trusted := eligibleAt(h, now, TrustTrusted)
	public := eligibleAt(h, now, TrustPublic)
	h.mu.Unlock()
	eq(t, strings.Join(placeIDs(trusted), ","), "tru", "trusted request")
	eq(t, strings.Join(placeIDs(public), ","), "pub,tru", "public request")
}

func eligibleAt(h *fedHub, now time.Time, need Trust) []placeMember {
	return placeEligible(h.placeMembersLocked(now, need), "")
}

func placeIDs(ms []placeMember) []string {
	out := []string{}
	for _, m := range ms {
		out = append(out, m.ID)
	}
	sort.Strings(out)
	return out
}

// TestHubPlacementPin: X-P2P-Project-Cluster pins a project's placement to one cluster; a pin to
// an empty cluster falls back to the planner's order; a bad pin is refused without echo.
func TestHubPlacementPin(t *testing.T) {
	he := newHubEnv(t, nil)
	rec := capRec(Map{"trusted": 1}, Map{"max_concurrent": 2})
	rms := []*rawMember{}
	for i := 0; i < 3; i++ {
		rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
		rm.beat(rec)
		rms = append(rms, rm)
	}
	proj := "0123456789abcdef0123456789abcdef"
	now := he.h.now()
	he.h.projects.touch(proj, now)
	he.h.mu.Lock()
	placed := place(proj, "", he.h.placeMembersLocked(now, TrustPublic), 1)
	he.h.mu.Unlock()
	// Put the member the project likes least alone in cluster "eu" and pin the project there.
	last := placed[len(placed)-1]
	want := -1
	for i, rm := range rms {
		if rm.id == last {
			want = i
		}
	}
	eq(t, he.call("POST", "/v1/admin/federation/clusters", adminKey, Map{"name": "eu", "label": "EU"}).status, 201, "cluster")
	eq(t, he.call("POST", "/v1/admin/federation/members/cluster", adminKey, Map{"member_id": last, "cluster": "eu"}).status, 200, "move")
	user := he.userKey(-1)
	for _, c := range []struct {
		pin  string
		want int
	}{{"eu", want}, {"nowhere", -1}} {
		done := make(chan resp, 1)
		go func() {
			done <- he.call("POST", "/v1/chat/completions", user, chat("x", nil), "X-P2P-Project", proj, "X-P2P-Project-Cluster", c.pin)
		}()
		got := serveOne(t, rms, rec)
		if c.want >= 0 {
			eq(t, got, c.want, "pinned member answers")
		}
		eq(t, (<-done).status, 200, "answer with pin "+c.pin)
	}
	for _, bad := range []string{"EU", "-eu", strings.Repeat("a", 33), "eu west"} {
		r := he.call("POST", "/v1/chat/completions", user, chat("x", nil), "X-P2P-Project", proj, "X-P2P-Project-Cluster", bad)
		eq(t, r.status, 400, "bad pin "+bad)
		if strings.Contains(r.text, bad) {
			t.Fatal("the bad pin was echoed")
		}
	}
}
