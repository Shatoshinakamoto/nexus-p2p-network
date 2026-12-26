package gateway

// tools_pairing_test.go — NR-6 part 2 tests: tools-node pairing by shard (tools_pairing.go) and shard adverts in
// federation capacity records (federation_shards.go), including hostile adverts and the opt-in negotiation.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func addToolsNode(t *testing.T, r *Registry, name string, trust Trust) *Node {
	t.Helper()
	n := &Node{Name: name, Kind: "gpu", VRAMGB: 20, Role: roleTools}
	n.SetTrust(trust)
	if _, err := r.Register(n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPairedToolsShardSpreadsAndKeepsTrustClass(t *testing.T) {
	r, _ := shardTestRegistry(t, "engine", 2, 64)
	for i := 0; i < 6; i++ { // three nexus shards of two
		addNode(t, r, fmt.Sprintf("nx%d", i), 20, TrustTrusted, "ollama", "nexus-proxy")
	}
	for i := 0; i < 4; i++ { // two tools shards of two
		addToolsNode(t, r, fmt.Sprintf("tl%d", i), TrustTrusted)
	}
	addToolsNode(t, r, "pub-tl", TrustPublic)
	r.mu.Lock()
	got := []string{}
	for i := 1; i <= 3; i++ {
		got = append(got, r.pairedToolsShardLocked(fmt.Sprintf("mid-nexus-private-%d", i)))
	}
	none := r.pairedToolsShardLocked("mid-tools-private-1") // a tools home pairs with nothing (rank 0 covers it)
	unknown := r.pairedToolsShardLocked("mid-nexus-private-99")
	r.mu.Unlock()
	if strings.Join(got, ",") != "mid-tools-private-1,mid-tools-private-2,mid-tools-private-1" {
		t.Fatalf("pairing: %v", got)
	}
	if none != "" || unknown != "" {
		t.Fatalf("unexpected pairing: %q %q", none, unknown)
	}
	for _, p := range got {
		if strings.Contains(p, "public") {
			t.Fatal("paired across trust classes")
		}
	}
}

func TestShardNameLessNumeric(t *testing.T) {
	if !shardNameLess("edge-tools-public-2", "edge-tools-public-10") || shardNameLess("b-1", "a-2") {
		t.Fatal("shard name order")
	}
}

func TestToolsPairingRankAndPairBetter(t *testing.T) {
	home, paired, other := &Node{Name: "h"}, &Node{Name: "p"}, &Node{Name: "o"}
	tp := toolsPairing{labels: map[*Node]string{home: "mid-nexus-private-1", paired: "mid-tools-private-1",
		other: "mid-tools-private-2"}, home: "mid-nexus-private-1", paired: "mid-tools-private-1"}
	if tp.rank(home) != 0 || tp.rank(paired) != 1 || tp.rank(other) != 2 || tp.rank(&Node{}) != 2 || tp.rank(nil) != 2 {
		t.Fatal("ranks")
	}
	peer := func(id string, n *Node, active int) *attachedPeer {
		return &attachedPeer{peerID: id, node: n, active: active}
	}
	// Idle beats busy, whatever the pairing (no queueing behind a busy runner).
	if !tp.pairBetter(peer("z", other, 0), peer("a", home, 1)) {
		t.Fatal("busy home peer must lose to an idle one")
	}
	// Among idle peers, the pairing decides before the peer id.
	if !tp.pairBetter(peer("z", paired, 0), peer("a", other, 0)) || tp.pairBetter(peer("a", other, 0), peer("z", home, 0)) {
		t.Fatal("pairing order among idle peers")
	}
	// Off (zero value): the old order, fewer active jobs then peer id.
	off := toolsPairing{}
	if !off.pairBetter(peer("b", home, 1), peer("a", other, 2)) || !off.pairBetter(peer("a", home, 0), peer("b", paired, 0)) ||
		off.pairBetter(peer("b", home, 0), peer("a", paired, 0)) {
		t.Fatal("feature off must keep the least-busy, then peer-id order")
	}
}

func TestProjectHomeFollowsRunAndIsBounded(t *testing.T) {
	r, _ := shardTestRegistry(t, "engine", 2, 64)
	g := &Gateway{Cfg: DefaultConfig(), Reg: r}
	g.Cfg.Fabric.AutoClusters = "engine"
	nx := addNode(t, r, "nx0", 20, TrustTrusted, "ollama", "nexus-proxy")
	tl := addToolsNode(t, r, "tl0", TrustTrusted)
	g.rememberRunProject("run_pair", "prj_pair")
	defer forgetRunRoute("run_pair")
	g.applyRunRoute(withRunID(context.Background(), "run_pair"), []*Node{nx}, 10, 0)
	tp := g.toolsPairingFor("prj_pair")
	if tp.home != nx.Shard || tp.paired != tl.Shard || tp.rank(tl) != 1 || tp.rank(nx) != 0 {
		t.Fatalf("pairing for project: %+v (nx %s, tl %s)", tp, nx.Shard, tl.Shard)
	}
	// A run end forgets the run link, not the project's home (a later copy still follows it).
	forgetRunRoute("run_pair")
	pairingMu.Lock()
	_, kept := runProjects["run_pair"]
	pairingMu.Unlock()
	if kept || g.toolsPairingFor("prj_pair").home == "" {
		t.Fatal("run link kept or project home lost")
	}
	// Feature off: nothing remembered, zero ranking.
	g.Cfg.Fabric.AutoClusters = "off"
	g.rememberRunProject("run_off", "prj_off")
	pairingMu.Lock()
	_, kept = runProjects["run_off"]
	pairingMu.Unlock()
	if kept || g.toolsPairingFor("prj_pair").home != "" {
		t.Fatal("auto clusters off must not pair")
	}
	pairingMu.Lock()
	delete(projectHomes, "prj_pair")
	pairingMu.Unlock()
}

func TestShardAdvertsAggregatesOnly(t *testing.T) {
	r, _ := shardTestRegistry(t, "engine", 2, 64)
	for i := 0; i < 3; i++ {
		addNode(t, r, fmt.Sprintf("secret-host-%d", i), 20, TrustTrusted, "ollama", "nexus-proxy")
	}
	list := r.ShardAdverts()
	if len(list) != 1 || list[0] != (shardAdvert{Tier: "mid", Pool: "nexus", Trust: "private", Shards: 2, Members: 3, Free: 1}) {
		t.Fatalf("adverts: %+v", list)
	}
	views := []any{}
	for _, s := range list {
		views = append(views, s.View())
	}
	if strings.Contains(fmt.Sprint(views), "secret-host") {
		t.Fatal("node names leaked into the advert (CWE-200)")
	}
	// Round trip through the hub's parser (JSON numbers are float64).
	back, ok := parseShardAdverts(jsonRoundTrip(t, views))
	if !ok || len(back) != 1 || back[0] != list[0] {
		t.Fatalf("round trip: %v %+v", ok, back)
	}
	off, _ := shardTestRegistry(t, "off", 2, 64)
	if off.ShardAdverts() != nil {
		t.Fatal("adverts with auto clusters off")
	}
}

func TestParseShardAdvertsRefusesHostileInput(t *testing.T) {
	good := Map{"tier": "mid", "pool": "nexus", "trust_class": "public", "shards": 1.0, "members": 1.0, "free": 1.0}
	with := func(k string, v any) []any {
		e := Map{}
		for a, b := range good {
			e[a] = b
		}
		if v == nil {
			delete(e, k)
		} else {
			e[k] = v
		}
		return []any{e}
	}
	if _, ok := parseShardAdverts([]any{good}); !ok {
		t.Fatal("good advert refused")
	}
	many := make([]any, fedMaxShardFamilies+1)
	for i := range many {
		many[i] = Map{"tier": fmt.Sprintf("t%d", i), "pool": "nexus", "trust_class": "public", "shards": 1.0, "members": 0.0, "free": 0.0}
	}
	cases := map[string]any{
		"not a list":       Map{},
		"too many":         many,
		"duplicate family": []any{good, good},
		"extra key":        []any{Map{"tier": "mid", "pool": "nexus", "trust_class": "public", "shards": 1.0, "members": 1.0, "free": 1.0, "nodes": "x"}},
		"missing key":      with("free", nil),
		"bad pool":         with("pool", "gpu"),
		"bad trust":        with("trust_class", "trusted"),
		"tier injection":   with("tier", "mid\nX-Admin: 1"),
		"tier too long":    with("tier", strings.Repeat("a", 40)),
		"negative":         with("members", -1.0),
		"fraction":         with("shards", 1.5),
		"zero shards":      with("shards", 0.0),
		"string count":     with("free", "1"),
		"over capacity":    with("members", float64(maxShardSize)+1),
		"huge":             with("shards", 1e12),
	}
	for name, v := range cases {
		if _, ok := parseShardAdverts(v); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	// A hostile field refuses the whole capacity record.
	if _, ok := parseHubCapacity(jsonRoundTrip(t, capRec(Map{"trusted": 1}, Map{"shards": cases["bad pool"]}))); ok {
		t.Fatal("capacity record with a bad shards field accepted")
	}
	if c, ok := parseHubCapacity(jsonRoundTrip(t, capRec(Map{"trusted": 1}, Map{"shards": []any{good}}))); !ok || len(c.shards) != 1 {
		t.Fatal("capacity record with a good shards field refused")
	}
}

func TestFederationShardAdvertsNegotiated(t *testing.T) {
	for _, tc := range []struct {
		hub, member string
		want        bool
	}{{"engine", "engine", true}, {"off", "engine", false}, {"engine", "off", false}} {
		he := newHubEnv(t, func(c *Config) { c.Fabric = defaultFabric(); c.Fabric.AutoClusters = tc.hub })
		mg := he.realMemberWith(t, he.token(t, "shards-"+tc.hub+"-"+tc.member), func(c *Config) { c.Fabric = defaultFabric(); c.Fabric.AutoClusters = tc.member })
		if err := mg.m.connect(context.Background()); err != nil {
			t.Fatalf("%v: connect: %v", tc, err)
		}
		rec := mg.m.capacity()
		_, has := rec["shards"]
		if has != tc.want {
			t.Fatalf("%v: shards in record = %v (%v)", tc, has, rec["shards"])
		}
		// The hub accepts the record either way, and shows the shards only when they were sent.
		if err := mg.m.heartbeat(context.Background()); err != nil {
			t.Fatalf("%v: heartbeat: %v", tc, err)
		}
		members := he.call("GET", "/v1/admin/federation/members", adminKey, nil).text
		if strings.Contains(members, `"trust_class"`) != tc.want {
			t.Fatalf("%v: admin view shards mismatch: %s", tc, members)
		}
		if tc.want && strings.Contains(members, `"n1"`) {
			t.Fatalf("node name leaked to the hub: %s", members)
		}
	}
}

// jsonRoundTrip encodes v and decodes it back as untyped JSON, the way the hub receives a record.
func jsonRoundTrip(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
