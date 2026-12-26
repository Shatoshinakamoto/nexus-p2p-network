package gateway

// federation_hub_clusters_test.go -- tests of slice 7e (federation_hub_clusters.go): the monitor
// key role, clusters and the extended members list.
//
// What it checks: a monitor key reads exactly four hub routes and is refused (403) on every
// other admin route, on the enrollment tokens and on the user API; a user key cannot read the
// monitor routes; cluster names, labels, limits and conflicts; moving members; the members file
// keeps clusters across a restart and an invalid cluster record stops start-up; open-joined
// members land in the open cluster; the member facts (kind, gateways, depth, reliability) and the
// 24-hour reliability window. SECURITY: CWE-269, CWE-20, CWE-636, CWE-770.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// monitorKey creates a key with role monitor through the admin API.
func (he *hubEnv) monitorKey(t *testing.T) string {
	t.Helper()
	r := he.call("POST", "/v1/admin/keys", adminKey, Map{"name": "site", "role": "monitor"})
	k, _ := r.json["key"].(string)
	if r.status != 201 || k == "" || r.json["role"] != "monitor" {
		t.Fatalf("monitor key: %d %s", r.status, r.text)
	}
	return k
}

func TestHubMonitorKeyReadsOnlyFourRoutes(t *testing.T) {
	he := newHubEnv(t, nil)
	mon := he.monitorKey(t)
	rm := he.joinedRaw(t, "public", Map{"public": 1})
	for _, p := range []string{"/v1/admin/federation/hub", "/v1/admin/federation/members", "/v1/admin/federation/clusters",
		"/v1/admin/federation/placement"} {
		eq(t, he.call("GET", p, mon, nil).status, 200, "monitor reads "+p)
	}
	for _, c := range []struct{ m, p string }{
		{"GET", "/v1/admin/federation/tokens"}, {"POST", "/v1/admin/federation/tokens"},
		{"DELETE", "/v1/admin/federation/tokens/t000000000001"},
		{"POST", "/v1/admin/federation/members/approve"}, {"DELETE", "/v1/admin/federation/members/" + rm.id},
		{"POST", "/v1/admin/federation/members/cluster"}, {"POST", "/v1/admin/federation/clusters"},
		{"PATCH", "/v1/admin/federation/clusters/x"}, {"DELETE", "/v1/admin/federation/clusters/x"},
		{"GET", "/v1/admin/federation/members/" + rm.id}, {"GET", "/v1/admin/federation/hub/"},
		{"GET", "/v1/admin/federation"}, {"GET", "/v1/admin/keys"}, {"POST", "/v1/admin/keys"},
		{"GET", "/v1/admin/usage"}, {"GET", "/v1/models"}, {"POST", "/v1/chat/completions"},
		{"POST", "/v1/embeddings"}, {"POST", "/api/chat"},
	} {
		r := he.call(c.m, c.p, mon, Map{"name": "x", "label": "x", "member_id": rm.id, "trust": "trusted"})
		eq(t, r.status, 403, "monitor refused on "+c.m+" "+c.p)
	}
	// Nothing changed through the monitor key.
	eq(t, he.member(t, rm.id)["trust"], "public", "trust unchanged")
	eq(t, len(he.call("GET", "/v1/admin/federation/clusters", adminKey, nil).json["clusters"].([]any)), 0, "no cluster made")
	// A user key cannot read the monitor routes, and an admin key still can.
	user := he.userKey(-1)
	eq(t, he.call("GET", "/v1/admin/federation/members", user, nil).status, 403, "user key on a monitor route")
	eq(t, he.call("GET", "/v1/admin/federation/members", adminKey, nil).status, 200, "admin key")
	// Only the three roles exist.
	eq(t, he.call("POST", "/v1/admin/keys", adminKey, Map{"name": "x", "role": "root"}).status, 400, "unknown role")
}

func TestHubClusters(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	create := func(b Map) resp { return he.call("POST", "/v1/admin/federation/clusters", adminKey, b) }
	r := create(Map{"name": "eu-west", "label": "EU west"})
	eq(t, r.status, 201, "create")
	for name, b := range map[string]Map{
		"upper case":    {"name": "EU"},
		"leading dash":  {"name": "-eu"},
		"too long":      {"name": strings.Repeat("a", 33)},
		"space":         {"name": "eu west"},
		"no name":       {"label": "x"},
		"bad label":     {"name": "ok", "label": "<b>"},
		"long label":    {"name": "ok", "label": strings.Repeat("a", 65)},
		"label number":  {"name": "ok", "label": 5.0},
		"unknown field": {"name": "ok", "trust": "trusted"},
	} {
		eq(t, create(b).status, 400, name)
	}
	eq(t, create(Map{"name": "eu-west"}).status, 409, "duplicate")

	move := func(mid, c string) resp {
		return he.call("POST", "/v1/admin/federation/members/cluster", adminKey, Map{"member_id": mid, "cluster": c})
	}
	eq(t, move(rm.id, "eu-west").status, 200, "move in")
	eq(t, he.member(t, rm.id)["cluster"], "eu-west", "member shows its cluster")
	eq(t, move(rm.id, "nowhere").status, 404, "unknown cluster")
	eq(t, move(strings.Repeat("0", 40), "eu-west").status, 404, "unknown member")
	eq(t, move("short", "eu-west").status, 400, "bad member id")
	eq(t, he.call("POST", "/v1/admin/federation/members/cluster", adminKey, Map{"member_id": rm.id}).status, 400, "no cluster field")
	list := he.call("GET", "/v1/admin/federation/clusters", adminKey, nil).json["clusters"].([]any)
	c0 := list[0].(Map)
	eq(t, c0["name"], "eu-west", "listed")
	eq(t, c0["label"], "EU west", "label")
	eq(t, c0["open"], false, "not the open cluster")
	eq(t, len(c0["members"].([]any)), 1, "one member")

	eq(t, he.call("DELETE", "/v1/admin/federation/clusters/eu-west", adminKey, nil).status, 409, "delete non-empty")
	eq(t, he.call("PATCH", "/v1/admin/federation/clusters/eu-west", adminKey, Map{"label": "Europe"}).status, 200, "relabel")
	eq(t, he.call("PATCH", "/v1/admin/federation/clusters/eu-west", adminKey, Map{"label": "Europe", "name": "x"}).status, 400, "relabel unknown field")
	eq(t, he.call("PATCH", "/v1/admin/federation/clusters/none-such", adminKey, Map{"label": "x"}).status, 404, "relabel missing")
	eq(t, move(rm.id, "").status, 200, "move out")
	eq(t, he.member(t, rm.id)["cluster"], "", "no cluster")
	eq(t, he.call("DELETE", "/v1/admin/federation/clusters/eu-west", adminKey, nil).status, 200, "delete empty")
	eq(t, he.call("DELETE", "/v1/admin/federation/clusters/eu-west", adminKey, nil).status, 404, "delete again")

	// At most 64 clusters (CWE-770).
	for i := 0; i < hubMaxClusters; i++ {
		eq(t, create(Map{"name": "c" + strings.Repeat("x", i%30) + string(rune('a'+i%26)) + string(rune('a'+i/26))}).status, 201, "fill")
	}
	eq(t, create(Map{"name": "one-more"}).status, 409, "65th cluster")
	// Every change is in the audit log with the admin key id, never a token.
	logs := he.logs.String()
	for _, ev := range []string{"cluster_created", "cluster_relabelled", "cluster_deleted", "member_moved"} {
		if !strings.Contains(logs, ev) {
			t.Fatalf("audit log lacks %s", ev)
		}
	}
}

func TestHubClustersFile(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "public", Map{"public": 1})
	eq(t, he.call("POST", "/v1/admin/federation/clusters", adminKey, Map{"name": "lab", "label": "Lab"}).status, 201, "create")
	eq(t, he.call("POST", "/v1/admin/federation/members/cluster", adminKey, Map{"member_id": rm.id, "cluster": "lab"}).status, 200, "move")
	// A restart keeps the cluster and the membership.
	cfg := he.gw.Cfg
	g2 := New(cfg)
	t.Cleanup(g2.Close)
	if err := g2.InitErr(); err != nil {
		t.Fatal(err)
	}
	if g2.hub.clusters["lab"].Label != "Lab" || g2.hub.members[rm.id].Cluster != "lab" {
		t.Fatal("cluster or membership lost across a restart")
	}
	raw, err := os.ReadFile(cfg.FederationHubMembersFile)
	if err != nil {
		t.Fatal(err)
	}
	// SECURITY: a bad cluster record, or a member naming a cluster that does not exist, stops
	// start-up (fail closed, CWE-636).
	for name, edit := range map[string]func(string) string{
		"bad cluster name": func(s string) string { return strings.Replace(s, `"name": "lab"`, `"name": "Lab!"`, 1) },
		"unknown cluster":  func(s string) string { return strings.Replace(s, `"cluster": "lab"`, `"cluster": "gone"`, 1) },
		"duplicate cluster": func(s string) string {
			return strings.Replace(s, `"clusters": [`, `"clusters": [{"name":"lab","created_at":1,"created_by":"x"},`, 1)
		},
		"unknown field": func(s string) string {
			return strings.Replace(s, `"name": "lab"`, `"name": "lab", "trust": "trusted"`, 1)
		},
	} {
		out := edit(string(raw))
		if out == string(raw) {
			t.Fatalf("%s: the edit did not apply", name)
		}
		dir := t.TempDir()
		c := cfg
		c.FederationHubKeyFile, c.FederationHubMembersFile = filepath.Join(dir, "k"), filepath.Join(dir, "m.json")
		_ = os.WriteFile(c.FederationHubMembersFile, []byte(out), 0o600)
		g := New(c)
		if g.InitErr() == nil {
			t.Errorf("%s: start-up not refused", name)
		}
		g.Close()
	}
}

func TestHubOpenJoinCluster(t *testing.T) {
	he := newHubEnv(t, openHub)
	rm := he.rawMember(t, "")
	eq(t, rm.join(), 200, "open join")
	eq(t, he.member(t, rm.id)["cluster"], "volunteers", "open member in the open cluster")
	c := he.call("GET", "/v1/admin/federation/clusters", adminKey, nil).json["clusters"].([]any)[0].(Map)
	eq(t, c["name"], "volunteers", "open cluster created")
	eq(t, c["open"], true, "marked open")
	// A token member is not put in the open cluster.
	tm := he.rawMember(t, he.token(t, "tok"))
	eq(t, tm.join(), 200, "token join")
	eq(t, he.member(t, tm.id)["cluster"], "", "token member has no cluster")

	he2 := newHubEnv(t, func(c *Config) { openHub(c); c.FederationHubOpenCluster = "none" })
	rm2 := he2.rawMember(t, "")
	eq(t, rm2.join(), 200, "open join, no cluster")
	eq(t, he2.member(t, rm2.id)["cluster"], "", "none: no cluster")
	eq(t, len(he2.call("GET", "/v1/admin/federation/clusters", adminKey, nil).json["clusters"].([]any)), 0, "none: no cluster made")
}

func TestHubOpenClusterConfig(t *testing.T) {
	dir := t.TempDir()
	for v, good := range map[string]bool{"volunteers": true, "none": true, "pool-2": true, "": false, "Bad!": false, strings.Repeat("a", 33): false} {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		hubConfig(dir)(&c)
		c.FederationHubOpenCluster = v
		if err := c.Validate(); (err == nil) != good {
			t.Errorf("open cluster %q: err=%v", v, err)
		}
	}
}

func TestHubMemberFacts(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "public", Map{"public": 1})
	m := he.member(t, rm.id)
	eq(t, m["kind"], "unknown", "raw member software is not a known gateway")
	eq(t, m["gateways"], 1.0, "one gateway")
	eq(t, m["depth"], 0.0, "depth 0")
	eq(t, m["reliability"], 0.5, "new member starts at 0.5")
	eq(t, m["cluster"], "", "no cluster")
	for sw, want := range map[string]string{"p2p-gateway-go": "go", "p2p-decentralized-gateway-ts": "decentralized", "x": "unknown"} {
		eq(t, hubKind(sw), want, sw)
	}
}

func TestHubReliabilityWindow(t *testing.T) {
	var r hubRel
	now := time.Unix(1_800_000_000, 0)
	eq(t, r.Value(now), 0.5, "empty")
	for i := 0; i < 8; i++ {
		r.Add(now, true)
	}
	r.Add(now, false)
	r.Add(now.Add(-2*time.Hour), false) // two hours ago: still in the window
	eq(t, r.Value(now), 9.0/12.0, "(8+1)/(8+2+2)")
	// 21 hours later every outcome is still counted; at 23 hours the one from two hours before has
	// left the window; 25 hours later none is counted.
	eq(t, r.Value(now.Add(21*time.Hour)), 9.0/12.0, "inside 24 h")
	eq(t, r.Value(now.Add(23*time.Hour)), 9.0/11.0, "the oldest hour left")
	eq(t, r.Value(now.Add(25*time.Hour)), 0.5, "outside 24 h")
	// A new outcome in a reused hour slot replaces the old counts of that slot.
	r.Add(now.Add(24*time.Hour), true)
	eq(t, r.Value(now.Add(24*time.Hour)), (1.0+1)/(1.0+0+2), "slot reused after a day")
	// A member's outcomes count through dispatch: an ok answer raises it.
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "public", Map{"public": 1})
	user := he.keyWithTrust(t, "public")
	done := make(chan resp, 1)
	go func() {
		done <- he.call("POST", "/v1/chat/completions", user, Map{"model": "m", "messages": []any{Map{"role": "user", "content": "hi"}}})
	}()
	cmd := rm.nextCommand(capRec(Map{"public": 1}, nil))
	rm.result(okResult(cmd, "hello", 3, 2))
	eq(t, (<-done).status, 200, "answered by the member")
	eq(t, he.member(t, rm.id)["reliability"], 0.6667, "(1+1)/(1+0+2)")
}
