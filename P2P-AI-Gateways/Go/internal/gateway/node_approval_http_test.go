package gateway

// node_approval_http_test.go -- GATEWAY_NODE_REQUIRE_APPROVAL for servers that register over HTTP
// (node_approval_http.go): no work before the approval, the approved limits and level, revocation, names, replicas.

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// regHTTP registers a mock server and returns it with the whole answer.
func regHTTP(t *testing.T, e *env, name string, vram float64) (*mockNode, Map, Map) {
	t.Helper()
	m := newMock(t)
	body := Map{"name": name, "kind": "gpu", "vram_gb": vram, "ram_gb": 64, "cpu_cores": 16, "endpoint": m.srv.URL, "models": []string{"m"}}
	r := e.call("POST", "/v1/nodes/register", enroll, body)
	eq(t, r.status, 201, r.text)
	return m, r.json, body
}

func TestHTTPNodeWaitsForApproval(t *testing.T) {
	ae := setupAttach(t, approvalOn(""))
	m, reg, body := regHTTP(t, ae.env, "lan-1", 48)
	id, _ := reg["approval_id"].(string)
	if reg["state"] != StateAwaiting || !peerIDRe.MatchString(id) {
		t.Fatalf("answer does not say that the server waits: %v", reg)
	}
	k := ae.userKey(-1)
	ask := func() resp { return ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": false})) }
	if r := ask(); r.status < 400 {
		t.Fatalf("chat with only an unapproved server = %d", r.status)
	}
	hb := ae.call("POST", "/v1/nodes/heartbeat", reg["node_token"].(string), Map{"models": []string{"m"}})
	eq(t, hb.status, 200, hb.text)
	eq(t, hb.json["state"], StateAwaiting, "a heartbeat does not release the server")
	if r := ask(); r.status < 400 || mockHits(m) != 0 {
		t.Fatalf("unapproved server got work: %d, %d hits", r.status, mockHits(m))
	}
	if r := ae.call("GET", "/v1/models", k, nil); len(r.json["data"].([]any)) != 0 {
		t.Fatalf("models of an unapproved server are offered: %s", r.text)
	}
	node := ae.call("GET", "/v1/admin/nodes/attached", adminKey, nil).json["nodes"].([]any)[0].(Map)
	if node["peer_id"] != id || node["transport"] != "http" || node["approved"] != false || node["routed"] != false ||
		node["endpoint"] != m.srv.URL || node["claimed"].(Map)["vram_gb"] != float64(48) {
		t.Fatalf("admin list: %v", node)
	}
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", k, Map{"peer_id": id}).status, 403, "only an admin approves")
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": id, "contributor_key": "k0000000000"}).status, 400, "no credits for HTTP servers")

	// Approved with less than it claims: routed, with the approved hardware and level.
	a := ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": id, "max_vram_gb": 12, "trust": "public"})
	eq(t, a.status, 200, a.text)
	n := ae.gw.Reg.Nodes[reg["node_id"].(string)]
	if n.VRAMGB != 12 || n.CPUCores != 16 || n.Trust() != TrustPublic || n.Cluster != ae.gw.Reg.assign("gpu", 12) {
		t.Fatalf("approved server: vram %g cores %d trust %s cluster %s", n.VRAMGB, n.CPUCores, n.Trust(), n.Cluster)
	}
	if r := ask(); r.status < 400 { // the key asks for trusted servers, this one is approved as public
		t.Fatalf("public server served a trusted-only key: %d", r.status)
	}
	kr := ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "pub", "min_trust": "public"})
	eq(t, kr.status, 201, kr.text)
	pk := kr.json["key"].(string)
	pub := ae.call("POST", "/api/chat", pk, chat("hi", Map{"stream": false}))
	eq(t, pub.status, 200, pub.text)

	// A restart (same name and address) keeps approval, limits and level, whatever it claims now.
	body["vram_gb"] = 96
	r := ae.call("POST", "/v1/nodes/register", enroll, body)
	eq(t, r.status, 201, r.text)
	if r.json["state"] != nil {
		t.Fatalf("approved server held after a restart: %s", r.text)
	}
	if n = ae.gw.Reg.Nodes[r.json["node_id"].(string)]; n.VRAMGB != 12 || n.Trust() != TrustPublic {
		t.Fatalf("after a restart: vram %g trust %s", n.VRAMGB, n.Trust())
	}
	// SECURITY: the enrollment token does not let another address take over the approved name.
	other := newMock(t)
	x := ae.call("POST", "/v1/nodes/register", enroll, Map{"name": "lan-1", "kind": "gpu", "vram_gb": 48, "endpoint": other.srv.URL, "models": []string{"m"}})
	eq(t, x.status, 409, x.text)

	eq(t, ae.call("DELETE", "/v1/admin/nodes/approved/"+id, adminKey, nil).status, 200, "revoke")
	hits := mockHits(m)
	if r := ae.call("POST", "/api/chat", pk, chat("hi", Map{"stream": false})); r.status < 400 || mockHits(m) != hits {
		t.Fatalf("revoked server got work: %d", r.status)
	}
	// Defense in depth: a dispatch to a held server is refused even if it was planned before.
	if _, err := ae.gw.postNodeOnce(t.Context(), n, Map{"model": "m"}, &job{}); err == nil {
		t.Fatal("dispatch to a held server went out")
	}
}

// mockHits is the number of requests the mock server received.
func mockHits(m *mockNode) int { m.mu.Lock(); defer m.mu.Unlock(); return m.hits }

// Without approval nothing changes for HTTP servers.
func TestHTTPNodeWithoutApprovalMode(t *testing.T) {
	ae := setupAttach(t, nil)
	_, reg, _ := regHTTP(t, ae.env, "lan-1", 24)
	if reg["state"] != nil || reg["approval_id"] != nil {
		t.Fatalf("answer changed: %v", reg)
	}
	eq(t, ae.call("POST", "/api/chat", ae.userKey(-1), chat("hi", Map{"stream": false})).status, 200, "chat")
	eq(t, len(ae.call("GET", "/v1/admin/nodes/attached", adminKey, nil).json["nodes"].([]any)), 0, "attached list")
}

// Approvals, limits and revocations of HTTP servers hold on every replica.
func TestHTTPNodeApprovalAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	key := t.TempDir() + "/node.key"
	clock := &testClock{t: time.Unix(1_800_000_000, 0)}
	a, err := attachReplica(t, mr, key, "", clock)
	if err != nil {
		t.Fatal(err)
	}
	b, err := attachReplica(t, mr, key, "", clock)
	if err != nil {
		t.Fatal(err)
	}
	_, reg, _ := regHTTP(t, a.env, "lan-1", 48)
	nid, id := reg["node_id"].(string), reg["approval_id"].(string)
	step := func(e *attachEnv) *Node { // what syncLoop does
		t.Helper()
		clock.add(approvalSyncInterval)
		if err := e.gw.Reg.Sync(); err != nil {
			t.Fatal(err)
		}
		e.gw.syncHTTPApprovals()
		return e.gw.Reg.Nodes[nid]
	}
	if n := step(b); n == nil || !n.held {
		t.Fatalf("replica b routes an unapproved server: %+v", n)
	}
	r := b.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": id, "max_vram_gb": 8, "trust": "public"})
	eq(t, r.status, 200, r.text)
	for name, e := range map[string]*attachEnv{"a": a, "b": b} {
		if n := step(e); n.held || n.VRAMGB != 8 || n.Trust() != TrustPublic {
			t.Fatalf("replica %s: held %t vram %g trust %s", name, n.held, n.VRAMGB, n.Trust())
		}
	}
	eq(t, a.call("DELETE", "/v1/admin/nodes/approved/"+id, adminKey, nil).status, 200, "revoke on a")
	if n := step(b); !n.held {
		t.Fatal("replica b still routes a revoked server")
	}
	// SECURITY: approvals that cannot be read any more hold the server again (fail closed).
	eq(t, a.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": id}).status, 200, "approve again")
	if n := step(b); n.held {
		t.Fatal("approved again but held")
	}
	mr.SetError("LOADING")
	clock.add(approvalMaxStale + time.Second)
	b.gw.syncHTTPApprovals()
	if n := b.gw.Reg.Nodes[nid]; !n.held {
		t.Fatal("server still routed without readable approvals")
	}
	mr.SetError("")
}
