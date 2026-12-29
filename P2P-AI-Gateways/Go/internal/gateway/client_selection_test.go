// Tests for what a client may choose and see (client_selection.go, NSR-9 to NSR-14): the tier and combo lists, the tier
// and peer headers, the model "auto", and the "served" record. The refusal cases matter most: a choice that can't be
// met must be an error and must never move the prompt to another node (CWE-636).
package gateway

import (
	"encoding/json"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// callH is e.call with request headers. A repeated name in h is sent as a repeated header.
func (e *env) callH(path, token string, body Map, h http.Header) (*http.Response, Map, string) {
	e.t.Helper()
	b, _ := json.Marshal(body)
	r, _ := http.NewRequest("POST", e.srv.URL+path, strings.NewReader(string(b)))
	r.Header = h.Clone()
	if r.Header == nil {
		r.Header = http.Header{}
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	var m Map
	json.Unmarshal([]byte(sb.String()), &m)
	return res, m, sb.String()
}

func one(name, v string) http.Header { return http.Header{name: {v}} }

func refusalCode(m Map) string {
	x, _ := m["error"].(Map)
	c, _ := x["code"].(string)
	return c
}

// setTrust gives the node called name a trust level, as an admin would.
func (e *env) setTrust(name string, tr Trust) *Node {
	e.t.Helper()
	var found *Node
	e.gw.Reg.View(func(v RegView) {
		for _, n := range v.Nodes() {
			if n.Name == name {
				found = n
			}
		}
	})
	if found == nil {
		e.t.Fatalf("no node %s", name)
	}
	found.SetTrust(tr)
	return found
}

func TestTierListForAnyKey(t *testing.T) {
	e := setup(t, nil)
	e.addNode("small-box", 8, nil)
	e.addNode("mid-one", 24, nil)
	e.addNode("mid-two", 24, nil)
	k := e.userKey(-1)
	r := e.call("GET", "/v1/tiers", k, nil)
	eq(t, r.status, 200, r.text)
	got := map[string]float64{}
	for i, x := range r.json["data"].([]any) {
		m := x.(Map)
		got[m["id"].(string)] = m["peers"].(float64)
		if m["kind"] == "ladder" {
			eq(t, m["order"], float64(i), "ladder order")
		}
	}
	if len(got) != 4 || got["edge"] != 1 || got["mid"] != 2 || got["apex"] != 0 || got["distributed"] != 0 {
		t.Fatalf("tiers: %v", got)
	}
	if strings.Contains(r.text, "small-box") || strings.Contains(r.text, "mid-one") {
		t.Fatalf("node name leaked: %s", r.text)
	}
	eq(t, e.call("GET", "/v1/tiers", "", nil).status, 401, "no key")
	eq(t, e.call("POST", "/v1/tiers", k, Map{}).status, 404, "read only")

	// A key that needs private nodes counts none of these.
	pk := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "p", "min_trust": "private"}).json["key"].(string)
	for _, x := range e.call("GET", "/v1/tiers", pk, nil).json["data"].([]any) {
		eq(t, x.(Map)["peers"], 0.0, "peers under the key's level are not counted")
	}
}

func TestComboListForAnyKey(t *testing.T) {
	plain := setup(t, nil)
	if d := plain.call("GET", "/v1/combos", plain.userKey(-1), nil).json["data"].([]any); len(d) != 0 {
		t.Fatalf("combos without a setup: %v", d)
	}
	f := filepath.Join(t.TempDir(), "setup.json")
	os.WriteFile(f, []byte(`{"version":1,"picker":{"default":"fast"},"ollama":{"combos":[`+
		`{"name":"fast","description":"Quick","models":["m","x"]},{"name":"secret","models":["hidden"]}]},"nexus":{"combos":[]}}`), 0o600)
	e := setup(t, func(c *Config) { c.Fabric.RoutingSetupFile = f })
	r := e.call("GET", "/v1/combos", e.userKey(-1), nil)
	d := r.json["data"].([]any)
	if len(d) != 2 || d[0].(Map)["id"] != "combo:fast" || d[0].(Map)["models"] != 2.0 {
		t.Fatalf("combos: %s", r.text)
	}
	// SECURITY: a model-limited key sees only what it can use (CWE-639).
	lk := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "l", "models": []string{"m"}})
	if lk.json["key"] == nil {
		t.Fatalf("limited key: %s", lk.text)
	}
	r = e.call("GET", "/v1/combos", lk.json["key"].(string), nil)
	d = r.json["data"].([]any)
	if len(d) != 1 || d[0].(Map)["models"] != 1.0 || strings.Contains(r.text, "secret") {
		t.Fatalf("limited key's combos: %s", r.text)
	}
}

func TestClusterHeaderKeepsTheTier(t *testing.T) {
	for _, mode := range []string{"climb", "tiered"} {
		e := setup(t, nil)
		small, mid := e.addNode("small-box", 8, nil), e.addNode("mid-one", 24, nil)
		k := e.userKey(-1)
		h := http.Header{"X-P2p-Cluster": {"mid"}, "X-P2p-Mode": {mode}}
		res, m, txt := e.callH("/v1/chat/completions", k, chat("hello", nil), h)
		eq(t, res.StatusCode, 200, txt)
		eq(t, res.Header.Get("X-P2P-Served-Tier"), "mid", mode)
		eq(t, m["served"].(Map)["tier"], "mid", mode)
		if n := small.count(); n != 0 || mid.count() != 1 {
			t.Fatalf("%s: small got %d requests, mid %d", mode, n, mid.count())
		}
		// No apex node: an error, not another tier.
		res, m, txt = e.callH("/v1/chat/completions", k, chat("hello", nil), one("X-P2p-Cluster", "apex"))
		eq(t, res.StatusCode, 503, txt)
		eq(t, refusalCode(m), "tier_not_available", txt)
		for _, bad := range []http.Header{one("X-P2p-Cluster", "nope<script>"), {"X-P2p-Cluster": {"mid", "edge"}}} {
			res, _, txt = e.callH("/v1/chat/completions", k, chat("hello", nil), bad)
			eq(t, res.StatusCode, 400, txt)
			if strings.Contains(txt, "script") {
				t.Fatalf("header echoed: %s", txt)
			}
		}
		if small.count() != 0 || mid.count() != 1 {
			t.Fatal("a refused request reached a node")
		}
	}
}

// peerIDs lists name -> peer_id from the capability list of key k.
func (e *env) peerIDs(k string) map[string]string {
	out := map[string]string{}
	for _, x := range e.call("GET", "/v1/peers/capabilities", k, nil).json["data"].([]any) {
		m := x.(Map)
		id, _ := m["peer_id"].(string)
		out[m["name"].(string)] = id
	}
	return out
}

func TestPeerPick(t *testing.T) {
	build := func(mode string) (*env, map[string]*mockNode, string) {
		e := setup(t, func(c *Config) { c.Fabric.PeerPick = mode })
		ns := map[string]*mockNode{"pub": e.addNode("pub", 24, nil), "tru": e.addNode("tru", 24, nil), "pri": e.addNode("pri", 24, nil)}
		e.setTrust("pub", TrustPublic)
		e.setTrust("tru", TrustTrusted)
		e.setTrust("pri", TrustPrivate)
		// Keys need trusted nodes by default (GATEWAY_DEFAULT_MIN_TRUST), so "all" only matters for a key that allows public.
		return e, ns, e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "u", "min_trust": "public"}).json["key"].(string)
	}
	for mode, want := range map[string][]string{"off": {}, "trusted": {"tru"}, "all": {"pub", "tru"}} {
		e, nodes, k := build(mode)
		listed := 0
		for name, id := range e.peerIDs(k) {
			if id == "" {
				continue
			}
			listed++
			if !strings.Contains(strings.Join(want, " "), name) {
				t.Fatalf("%s: %s must not be offered", mode, name)
			}
		}
		eq(t, listed, len(want), mode)
		// Every node is asked for by its true id, offered or not.
		for name := range nodes {
			id := publicPeerID(e.setTrust(name, map[string]Trust{"pub": TrustPublic, "tru": TrustTrusted, "pri": TrustPrivate}[name]))
			res, m, txt := e.callH("/v1/chat/completions", k, chat("hello", nil), one("X-P2p-Peer", id))
			allowed := strings.Contains(strings.Join(want, " "), name)
			switch {
			case mode == "off":
				eq(t, res.StatusCode, 403, txt)
				eq(t, refusalCode(m), "peer_pick_off", txt)
			case allowed:
				eq(t, res.StatusCode, 200, txt)
				eq(t, nodes[name].count(), 1, mode+" "+name)
			default:
				eq(t, res.StatusCode, 503, txt)
				eq(t, refusalCode(m), "peer_not_available", txt)
			}
		}
		total := 0
		for _, n := range nodes {
			total += n.count()
		}
		eq(t, total, len(want), mode+": no refused request reached any node")
	}

	e, nodes, k := build("all")
	unknown := "peer-" + strings.Repeat("0", 24)
	_, _, a := e.callH("/v1/chat/completions", k, chat("hello", nil), one("X-P2p-Peer", unknown))
	_, _, b := e.callH("/v1/chat/completions", k, chat("hello", nil), one("X-P2p-Peer", publicPeerID(e.setTrust("pri", TrustPrivate))))
	eq(t, a, b, "an unknown and a private peer look the same (CWE-204)")
	for _, bad := range []string{"tru", "peer-xyz", unknown + "0", "../x"} {
		res, _, txt := e.callH("/v1/chat/completions", k, chat("hello", nil), one("X-P2p-Peer", bad))
		eq(t, res.StatusCode, 400, txt)
	}
	// The chosen peer fails: the job must not move to another one.
	id := publicPeerID(e.setTrust("tru", TrustTrusted))
	nodes["tru"].srv.Close()
	res, _, txt := e.callH("/v1/chat/completions", k, chat("hello", nil), one("X-P2p-Peer", id))
	if res.StatusCode < 500 || nodes["pub"].count()+nodes["pri"].count() != 0 {
		t.Fatalf("after a fault: %d %s", res.StatusCode, txt)
	}
	// A key's own trust level still wins over the choice.
	pk := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "p", "min_trust": "trusted"}).json["key"].(string)
	if e.peerIDs(pk)["pub"] != "" {
		t.Fatal("a public peer was offered to a key that needs trusted ones")
	}
	res, _, txt = e.callH("/v1/chat/completions", pk, chat("hello", nil), one("X-P2p-Peer", publicPeerID(e.setTrust("pub", TrustPublic))))
	eq(t, res.StatusCode, 503, txt)
}

func TestPeerNotPickable(t *testing.T) {
	n := &Node{ID: "n"}
	n.SetTrust(TrustTrusted)
	eq(t, peerPickable(n, "trusted"), true, "trusted")
	for _, m := range []string{"", "off", "ALL"} {
		eq(t, peerPickable(n, m), false, "mode "+m)
	}
	eq(t, peerPickable(&Node{ID: "n", openEnrolled: true}, "all"), false, "joined without a token")
	eq(t, peerPickable(&Node{ID: "n", fedMember: "g"}, "all"), false, "federation member")
	x, y := &Node{ID: "1", Attached: true, attachPeer: "p"}, &Node{ID: "2", Attached: true, attachPeer: "p"}
	eq(t, publicPeerID(x), publicPeerID(y), "the id survives a reconnect")
	cfg := DefaultConfig()
	cfg.Fabric.PeerPick = "yes"
	if cfg.Fabric.validate() == nil {
		t.Fatal("a bad GATEWAY_PEER_PICK must stop the start")
	}
}

func TestBestAuto(t *testing.T) {
	nan := math.NaN()
	for _, c := range []struct {
		why, want string
		opts      []autoOption
	}{
		{"the larger model inside the limit", "big", []autoOption{{"small", 3, 1}, {"big", 20, 25}}},
		{"a model that is too slow loses", "small", []autoOption{{"big", 20, 31}, {"small", 3, 1}}},
		{"all too slow: the fastest", "mid", []autoOption{{"big", 20, 90}, {"mid", 9, 40}, {"small", 3, 50}}},
		{"unknown speed counts as inside", "new", []autoOption{{"small", 3, 1}, {"new", 9, nan}}},
		{"same size: the faster one", "b", []autoOption{{"a", 9, 9}, {"b", 9, 2}}},
		{"same everything: by name", "a", []autoOption{{"b", 9, 2}, {"a", 9, 2}}},
	} {
		eq(t, bestAuto(c.opts, 30).model, c.want, c.why)
		for i, j := 0, len(c.opts)-1; i < j; i, j = i+1, j-1 { // the order of the options must not matter
			c.opts[i], c.opts[j] = c.opts[j], c.opts[i]
		}
		eq(t, bestAuto(c.opts, 30).model, c.want, c.why+" (reversed)")
	}
}

func TestModelAuto(t *testing.T) {
	e := setup(t, nil)
	k := e.userKey(-1)
	auto := func(x Map) Map {
		b := chat("hello", x)
		b["model"] = "auto"
		return b
	}
	res, m, txt := e.callH("/v1/chat/completions", k, auto(nil), nil)
	eq(t, res.StatusCode, 503, txt)
	eq(t, refusalCode(m), "no_capacity", txt)
	e.addNode("one", 24, Map{"models": []string{"tiny:1b", "good:8b", "nomic-embed-text:70b", "bge-m3:30b", "huge:671b-cloud"}})
	e.addNode("two", 8, Map{"models": []string{"tiny:1b"}})
	for _, p := range []string{"/v1/chat/completions", "/v1/messages"} {
		b := auto(Map{"max_tokens": 16})
		res, m, txt = e.callH(p, k, b, nil)
		eq(t, res.StatusCode, 200, txt)
		eq(t, m["model"], "good:8b", p+": the largest chat model")
		eq(t, m["served"].(Map)["model"], "good:8b", p)
		eq(t, res.Header.Get("X-P2P-Served-Model"), "good:8b", p)
	}
	_, m, txt = e.callH("/v1/completions", k, Map{"model": "auto", "prompt": "hi"}, nil)
	eq(t, m["model"], "good:8b", txt)
	_, m, txt = e.callH("/v1/chat/completions", k, auto(nil), one("X-P2p-Cluster", "edge"))
	eq(t, m["model"], "tiny:1b", "on the edge tier only the small model runs: "+txt)

	// A key limited to one model gets that one (CWE-639); a paid request must name its model.
	lk := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "l", "models": []string{"tiny:1b"}}).json["key"].(string)
	_, m, txt = e.callH("/v1/chat/completions", lk, auto(nil), nil)
	eq(t, m["model"], "tiny:1b", txt)
	res, _, txt = e.callH("/v1/chat/completions", k, auto(nil), one("X-P2p-Pay", "paid"))
	eq(t, res.StatusCode, 400, txt)

	// A model that is really called "auto" is used as it is.
	e.addNode("three", 24, Map{"models": []string{"auto"}})
	_, m, txt = e.callH("/v1/chat/completions", k, auto(nil), nil)
	eq(t, m["model"], "auto", txt)
}

func TestServedOnEveryDialect(t *testing.T) {
	e := setup(t, nil)
	e.addNode("secret-name", 24, nil)
	k := adminKey // no per-key rate limit: this test sends twelve requests at once
	bodies := map[string]Map{
		"/v1/chat/completions": chat("a b", nil), "/api/chat": chat("a b", nil),
		"/api/generate": {"model": "m", "prompt": "a b"}, "/v1/completions": {"model": "m", "prompt": "a b"},
		"/v1/messages": chat("a b", Map{"max_tokens": 16}), "/v1/responses": {"model": "m", "input": "a b"},
	}
	want := `"served":{"cost_micro_usd":0,"engine":"ollama","model":"m","paid":false,"tier":"mid"}`
	for p, b := range bodies {
		for _, stream := range []bool{false, true} {
			b["stream"] = stream
			res, _, txt := e.callH(p, k, b, nil)
			eq(t, res.StatusCode, 200, p+txt)
			eq(t, strings.Count(txt, want), 1, p+": one served record in "+txt)
			eq(t, res.Header.Get("X-P2P-Served-Model"), "m", p)
			eq(t, res.Header.Get("X-P2P-Served-Tier"), "mid", p)
			if strings.Contains(txt, "secret-name") {
				t.Fatalf("%s: node name leaked", p)
			}
		}
	}
	m := Map{}
	servedInfo{Model: "m", Tier: "mid", Engine: "ollama", Paid: true, CostMicroUSD: 1234}.stamp(m)
	eq(t, m["served"].(Map)["cost_micro_usd"], uint64(1234), "price of a paid job")
	h := http.Header{}
	servedInfo{Model: "m\r\nX-Evil: 1"}.setHeaders(h)
	eq(t, len(h), 0, "an odd model name never reaches a header (CWE-113)")
}

// count is how many requests reached the node.
func (m *mockNode) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hits
}

func (e *env) nodeByName(name string) *Node {
	e.t.Helper()
	var found *Node
	e.gw.Reg.View(func(v RegView) {
		for _, n := range v.Nodes() {
			if n.Name == name {
				found = n
			}
		}
	})
	if found == nil {
		e.t.Fatalf("missing node %s", name)
	}
	return found
}

func TestExcludePeersHeader(t *testing.T) {
	// Default GATEWAY_PEER_PICK=off: exclusions must still work because they only narrow.
	e := setup(t, nil)
	n1 := e.addNode("peer-one", 24, Map{"models": []string{"m"}})
	n2 := e.addNode("peer-two", 24, Map{"models": []string{"m"}})
	id1 := publicPeerID(e.nodeByName("peer-one"))
	id2 := publicPeerID(e.nodeByName("peer-two"))
	if id1 == id2 {
		t.Fatal("distinct nodes must have distinct public peer ids")
	}
	k := adminKey // no per-key rate limit: this test sends a dozen requests at once

	// Excluding peer-one routes strictly to peer-two (and deduplicates repeated valid ids).
	for i := 0; i < 3; i++ {
		res, _, txt := e.callH("/v1/chat/completions", k, chat("hi", nil), one("X-P2P-Exclude-Peers", id1+", "+id1))
		eq(t, res.StatusCode, 200, txt)
	}
	eq(t, n1.count(), 0, "excluded peer-one must receive zero requests")
	eq(t, n2.count(), 3, "non-excluded peer-two must serve all three requests")

	// Excluding both fails closed with uniform 503 no_eligible_peer (CWE-636, CWE-204).
	res, m, txt := e.callH("/v1/chat/completions", k, chat("hi", nil), one("X-P2P-Exclude-Peers", id1+","+id2))
	eq(t, res.StatusCode, 503, txt)
	eq(t, refusalCode(m), "no_eligible_peer", txt)
	if strings.Contains(txt, id1) || strings.Contains(txt, "peer-one") {
		t.Fatalf("refusal leaked peer id or node name: %s", txt)
	}

	// Model "auto" honors exclusions too.
	auto := chat("hi", nil)
	auto["model"] = "auto"
	res, m, txt = e.callH("/v1/chat/completions", k, auto, one("X-P2P-Exclude-Peers", id1+","+id2))
	eq(t, res.StatusCode, 503, txt)
	eq(t, refusalCode(m), "no_eligible_peer", txt)

	// Negative input validation cases (CWE-20, CWE-113, CWE-400, CWE-444).
	tooMany := strings.TrimSuffix(strings.Repeat(id1+",", maxExcludedPeers+1), ",")
	for _, bad := range []string{
		"not-a-peer-id",
		id1 + ",",
		"," + id1,
		tooMany,
		strings.Repeat("a", maxExcludedPeers*32+1),
	} {
		res, _, txt = e.callH("/v1/chat/completions", k, chat("hi", nil), one("X-P2P-Exclude-Peers", bad))
		eq(t, res.StatusCode, 400, "bad header should fail 400: "+txt)
		if strings.Contains(txt, "not-a-peer-id") || strings.Contains(txt, "X-Evil") {
			t.Fatalf("400 response echoed untrusted input: %s", txt)
		}
	}
	// Go's HTTP client refuses CRLF on the wire, so verify parseExcludePeers directly as defense in depth.
	crlfReq, _ := http.NewRequest("POST", "/v1/chat/completions", nil)
	crlfReq.Header = http.Header{"X-P2p-Exclude-Peers": {"peer-000000000000000000000000\r\nX-Evil: 1"}}
	if _, pe := parseExcludePeers(crlfReq); pe == nil || pe.status != 400 || strings.Contains(pe.msg, "X-Evil") {
		t.Fatalf("CRLF header value must fail closed 400 without echoing input, got %+v", pe)
	}
	dupHdr := http.Header{"X-P2p-Exclude-Peers": {id1, id2}}
	res, _, txt = e.callH("/v1/chat/completions", k, chat("hi", nil), dupHdr)
	eq(t, res.StatusCode, 400, "repeated header must fail 400: "+txt)

	// Conflicting X-P2P-Peer + X-P2P-Exclude-Peers fails closed (503 peer_not_available).
	e2 := setup(t, func(c *Config) { c.Fabric.PeerPick = "all" })
	only := e2.addNode("only", 24, Map{"models": []string{"m"}})
	onlyID := publicPeerID(e2.nodeByName("only"))
	hdr := http.Header{"X-P2p-Peer": {onlyID}, "X-P2p-Exclude-Peers": {onlyID}}
	res, m, txt = e2.callH("/v1/chat/completions", e2.userKey(-1), chat("hi", nil), hdr)
	eq(t, res.StatusCode, 503, txt)
	eq(t, refusalCode(m), "peer_not_available", txt)
	eq(t, only.count(), 0, "conflicting peer exclusion must never hit node")
}
