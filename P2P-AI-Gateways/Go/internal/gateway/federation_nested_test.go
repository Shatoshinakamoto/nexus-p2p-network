package gateway

// federation_nested_test.go -- tests of slice 7g (federation_nested.go): nested Federation Hubs.
//
// What it checks: three levels end to end over TLS (a root hub, a child gateway that is a hub and
// a member of the root, and a grandchild member of the child): the child reports kind hub,
// gateways and depth upward, a root user's request reaches the grandchild with hub_path
// [root, child] and comes back; the loop rules (a hub refuses work that crossed it or crossed
// four hubs, never joins itself, and does not route a member deeper than 3); the hub_path and
// record field checks; and that an older-style member gets no new fields.
// SECURITY: CWE-835, CWE-400, CWE-20, NIST AC-4.

import (
	"context"
	"encoding/pem"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// nestedRec is capRec with the slice 7g fields.
func nestedRec(nodes Map, gateways, depth int, kind string) Map {
	return capRec(nodes, Map{"gateways": gateways, "depth": depth, "kind": kind})
}

// childHub is a gateway that is a hub (id hub-2) and a member of root.
func childHub(t *testing.T, root *hubEnv) *hubEnv {
	t.Helper()
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.srv.Certificate().Raw})
	caFile := writeFile0600(t, dir, "hub-ca.pem", string(ca))
	tokFile := writeFile0600(t, dir, "fed-token", root.token(t, "child hub")+"\n")
	child := newHubEnv(t, func(c *Config) {
		c.GatewayID = "hub-2"
		c.Federation, c.FederationURL, c.FederationHubKeys = "on", root.srv.URL, []string{root.pubHex()}
		c.FederationTokenFile, c.FederationKeyFile, c.FederationCAFile = tokFile, filepath.Join(dir, "fed-key"), caFile
	})
	if child.gw.fed == nil {
		t.Fatal("the child hub has no member side")
	}
	return child
}

func TestNestedHubsThreeLevels(t *testing.T) {
	root := newHubEnv(t, nil)
	child := childHub(t, root)
	// The grandchild: a member of the child that speaks the nested record.
	gc := child.rawMember(t, child.token(t, "grandchild"))
	if st := gc.join(); st != 200 {
		t.Fatalf("grandchild join: %d", st)
	}
	gcRec := nestedRec(Map{"trusted": 1}, 1, 0, "go")
	gc.beat(gcRec)
	child.approve(t, gc.id, "trusted")
	eq(t, child.member(t, gc.id)["kind"], "go", "grandchild kind from its record")
	// The child joins the root and reports its pool upward.
	m := child.gw.fed
	if err := m.connect(context.Background()); err != nil {
		t.Fatalf("child connect: %v", err)
	}
	if err := m.heartbeat(context.Background()); err != nil {
		t.Fatalf("child heartbeat: %v", err)
	}
	m.mu.Lock()
	nested, rec := m.hubNested, m.lastCapacity
	m.mu.Unlock()
	if !nested || rec["kind"] != "hub" || rec["gateways"] != 2 || rec["depth"] != 1 {
		t.Fatalf("child record: nested %v %v", nested, rec)
	}
	root.approve(t, m.memberID, "trusted")
	if err := m.heartbeat(context.Background()); err != nil {
		t.Fatalf("child heartbeat: %v", err)
	}
	cm := root.member(t, m.memberID)
	if cm["kind"] != "hub" || cm["gateways"] != 2.0 || cm["depth"] != 1.0 || len(cm["entries"].([]any)) != 1 {
		t.Fatalf("root's view of the child: %v", cm)
	}
	// A root user's request crosses the child and runs on the grandchild.
	ch := root.chatAsync(root.userKey(-1), chat("deep", nil))
	var cmd Map
	deadline := time.Now().Add(5 * time.Second)
	for cmd == nil && time.Now().Before(deadline) {
		if err := m.heartbeat(context.Background()); err != nil {
			t.Fatalf("child heartbeat: %v", err)
		}
		if _, cmds := gc.beat(gcRec); len(cmds) > 0 {
			cmd = cmds[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cmd == nil {
		t.Fatal("the grandchild got no request")
	}
	body := cmd["fed_infer"].(Map)
	path, _ := body["hub_path"].([]any)
	if len(path) != 2 || path[0] != "hub-1" || path[1] != "hub-2" {
		t.Fatalf("hub_path at the grandchild: %v", body["hub_path"])
	}
	// The grandchild sees the root user as one pseudonymous user, not as the child's federation key.
	if u, _ := body["user"].(string); !strings.HasPrefix(u, "u") || len(u) != 33 || u == child.h.pseudonym(fedKeyID) {
		t.Fatalf("user pseudonym: %q", u)
	}
	eq(t, gc.result(okResult(cmd, "from the grandchild", 3, 2)), 200, "grandchild result")
	var r resp
	for r.status == 0 && time.Now().Before(deadline) {
		select {
		case r = <-ch:
		default:
			_ = m.heartbeat(context.Background())
			time.Sleep(10 * time.Millisecond)
		}
	}
	if r.status != 200 || !strings.Contains(r.text, "from the grandchild") {
		t.Fatalf("answer at the root: %d %s", r.status, r.text)
	}
	// The root's placement view counts the child's gateways.
	eq(t, root.call("GET", "/v1/admin/federation/placement", adminKey, nil).json["gateways_total"], 2.0, "gateways in the view")

	// Loops: the child refuses work that already crossed it, or crossed four hubs.
	refusedBefore := m.counts.Refused
	for _, p := range [][]any{{"hub-1", "hub-2"}, {"a", "b", "c", "d"}} {
		m.startInfer("c-loop", Map{"request_id": "r-loop", "model": "m", "min_trust": "trusted", "hub_path": p,
			"messages": []any{Map{"role": "user", "content": "x"}}})
	}
	m.mu.Lock()
	refused := m.counts.Refused - refusedBefore
	running := len(m.running)
	m.mu.Unlock()
	eq(t, refused, int64(2), "two loops refused")
	eq(t, running, 0, "nothing admitted")
	if !strings.Contains(child.logs.String(), `"code":"federation_loop"`) {
		t.Fatal("the loop refusal is not audit-logged")
	}
	// The child's own dispatch refuses a chain that holds its id (defense in depth).
	var entry *Node
	child.gw.Reg.mu.Lock()
	for _, n := range child.gw.Reg.Nodes {
		if n.fedMember == gc.id {
			entry = n
		}
	}
	child.gw.Reg.mu.Unlock()
	res, err := child.h.dispatch(withFedChain(context.Background(), fedChain{Path: []string{"hub-2"}}), entry,
		Map{"model": "m", "messages": []Map{{"role": "user", "content": "x"}}}, &job{ID: "job-x", Owner: "k"})
	if err != nil || res.StatusCode != 503 {
		t.Fatalf("dispatch with its own id in the path: %v %v", res, err)
	}
	if b, _ := io.ReadAll(res.Body); !strings.Contains(string(b), "loop") {
		t.Fatalf("dispatch refusal: %s", b)
	}
	// A gateway never joins itself: pointed at its own hub, the member side refuses.
	m.hubMu.Lock()
	m.base = child.srv.URL
	m.hubMu.Unlock()
	m.token = child.token(t, "self")
	if err := m.connect(context.Background()); err == nil || err.Error() != fedLoopCode {
		t.Fatalf("self join: %v", err)
	}
}

func TestNestedHubDepthAndRecords(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	// Depth 3 is routed; depth 4 is kept for the view but not routed.
	if st, _ := rm.beat(nestedRec(Map{"trusted": 1}, 40, 3, "hub")); st != 200 {
		t.Fatalf("depth 3: %d", st)
	}
	// The hub's catalog lists a model only members serve (no local memory check on member entries).
	if r := he.call("GET", "/v1/models", he.userKey(-1), nil); !strings.Contains(r.text, `"id":"m"`) {
		t.Fatalf("member model not in the hub catalog: %s", r.text)
	}
	m := he.member(t, rm.id)
	if len(m["entries"].([]any)) != 1 || m["gateways"] != 40.0 || m["depth"] != 3.0 || m["kind"] != "hub" {
		t.Fatalf("depth 3 member: %v", m)
	}
	if st, _ := rm.beat(nestedRec(Map{"trusted": 1}, 40, 4, "hub")); st != 200 {
		t.Fatalf("depth 4: %d", st)
	}
	if m = he.member(t, rm.id); len(m["entries"].([]any)) != 0 || m["depth"] != 4.0 {
		t.Fatalf("depth 4 member still routed: %v", m)
	}
	// Bad nested fields refuse the whole record.
	for name, rec := range map[string]Map{
		"gateways 0":        nestedRec(Map{"trusted": 1}, 0, 0, "go"),
		"gateways too many": nestedRec(Map{"trusted": 1}, hubMaxGateways+1, 0, "go"),
		"negative depth":    nestedRec(Map{"trusted": 1}, 1, -1, "go"),
		"bad kind":          nestedRec(Map{"trusted": 1}, 1, 0, "evil"),
		"depth only":        capRec(Map{"trusted": 1}, Map{"depth": 0}),
		"fraction":          capRec(Map{"trusted": 1}, Map{"gateways": 1.5, "depth": 0, "kind": "go"}),
	} {
		if st, _ := rm.beat(rec); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	// An older-style record (no nested fields) still works, and such a member gets no hub_path.
	rec := capRec(Map{"trusted": 1}, nil)
	if st, _ := rm.beat(rec); st != 200 {
		t.Fatalf("plain record: %d", st)
	}
	ch := he.chatAsync(he.userKey(-1), chat("old member", nil))
	cmd := rm.nextCommand(rec)
	if _, has := cmd["fed_infer"].(Map)["hub_path"]; has {
		t.Fatal("hub_path sent to a member that did not report the nested fields")
	}
	rm.result(okResult(cmd, "ok", 1, 1))
	<-ch
	// A nested-aware member gets hub_path [hub-1].
	rec = nestedRec(Map{"trusted": 1}, 1, 0, "go")
	rm.beat(rec)
	ch = he.chatAsync(he.userKey(-1), chat("new member", nil))
	cmd = rm.nextCommand(rec)
	if p, _ := cmd["fed_infer"].(Map)["hub_path"].([]any); len(p) != 1 || p[0] != "hub-1" {
		t.Fatalf("hub_path: %v", cmd["fed_infer"])
	}
	rm.result(okResult(cmd, "ok", 1, 1))
	<-ch
}

func TestParseHubPath(t *testing.T) {
	base := func(p any) Map {
		b := Map{"request_id": "r1", "model": "m", "min_trust": "public", "messages": []any{Map{"role": "user", "content": "x"}}}
		if p != nil {
			b["hub_path"] = p
		}
		return b
	}
	for _, p := range []any{nil, []any{"hub-1"}, []any{"a", "b", "c", "d"}} {
		r, code, _ := parseFedInfer(base(p), 1<<20)
		if code != "" {
			t.Fatalf("%v refused: %s", p, code)
		}
		if p == nil && r.hubPath != nil {
			t.Fatal("absent path is not nil")
		}
	}
	for _, p := range []any{[]any{}, []any{"a", "b", "c", "d", "e"}, []any{"a", "a"}, []any{"a b"}, []any{1}, "hub-1",
		[]any{strings.Repeat("x", 65)}} {
		if _, code, _ := parseFedInfer(base(p), 1<<20); code != "invalid_request" {
			t.Fatalf("%v accepted: %q", p, code)
		}
	}
	// loops: own id anywhere, or a full path.
	if loops([]string{"a"}, "b") || !loops([]string{"b"}, "b") || !loops([]string{"a", "b", "c", "d"}, "e") || loops(nil, "a") {
		t.Fatal("loops")
	}
	if slices.Contains(fedInferFields, "hub_path") == false {
		t.Fatal("hub_path is not an allowed fed_infer field")
	}
}
