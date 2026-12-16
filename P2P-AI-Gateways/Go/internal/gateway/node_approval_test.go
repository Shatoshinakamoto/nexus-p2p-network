package gateway

// node_approval_test.go -- tests for operator approval of attached nodes (node_approval.go).
//
// Security coverage: with approval on, an attached node is not routed and gets no work until an
// admin approves it (CWE-284); the approval caps the hardware the gateway believes, also when
// the node later claims more (CWE-345); revocation removes the node from routing at once;
// dispatch refuses an unapproved node even with a registry entry (defense in depth); the admin
// endpoints need the admin key and validate their input (CWE-20); approvals persist owner-only
// and a damaged approvals file stops start-up (CWE-636, CWE-732); config refuses approval
// settings that would silently do nothing.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// sendCaps re-sends capabilities with the given claimed hardware (GiB values) and
// attestation status (default "self-reported"). PRC-H-06: the gateway exposes the level in
// GET /v1/admin/nodes/attached; a node that omits the field is treated as self-reported.
func (f *fakeNode) sendCaps(vramGB, ramGB float64, cores int) {
	f.t.Helper()
	caps := Map{"peer_id": f.peer, "node_name": "docker-live-node", "cpu_cores": cores, "system_ram_bytes": ramGB * (1 << 30),
		"devices": []Map{{"index": 0, "vendor": "nvidia", "model": "claimed", "vram_total_bytes": vramGB * (1 << 30), "backend": "cuda"}},
		"loaded":  []Map{{"name": "m", "digest": strings.Repeat("a", 64), "vram_bytes": 0}}}
	if st, m := f.post("/v1/node/capabilities", f.token, caps); st != 200 {
		f.t.Fatalf("capabilities = %d %v", st, m)
	}
}

func approvalOn(file string) func(*Config) {
	return func(c *Config) { c.NodeRequireApproval, c.NodeApprovalsFile = true, file }
}

// PRC-H-06: the admin attached-nodes list exposes attestation_status so operators can see
// that hardware claims are self-reported (today) and can later check for "tpm-attested"
// or "gpu-attested" when PRC-B-54 (HW) is built. A node that omits the field gets
// "self-reported" (CWE-20, NIST AC-6: deny by default, no attestation believed without an
// explicit allow-listed claim).
func TestNodeApprovalAttestationStatusExposed(t *testing.T) {
	ae := setupAttach(t, approvalOn(""))
	f := newFakeNode(t, ae)
	f.attach(enroll)
	// Send capabilities with the default (omitted) attestation_status: the gateway must
	// expose "self-reported" in the admin list.
	f.sendCaps(0, 16, 4)
	list := ae.call("GET", "/v1/admin/nodes/attached", adminKey, nil)
	eq(t, list.status, 200, list.text)
	node := list.json["nodes"].([]any)[0].(Map)
	claimed, ok := node["claimed"].(Map)
	eq(t, ok, true, "claimed object present in admin list")
	eq(t, claimed["attestation_status"], "self-reported",
		"omitted attestation_status defaults to self-reported (PRC-H-06, NIST AC-6)")

	// An unknown attestation_status value must fall back to "self-reported" (CWE-20).
	caps := Map{
		"peer_id": f.peer, "node_name": "docker-live-node",
		"cpu_cores": 4, "system_ram_bytes": 16 << 30,
		"devices":            []Map{{"index": 0, "vendor": "nvidia", "model": "claimed", "vram_total_bytes": 0, "backend": "cuda"}},
		"loaded":             []Map{{"name": "m", "digest": strings.Repeat("a", 64), "vram_bytes": 0}},
		"attestation_status": "bogus-attestation",
	}
	st, _ := f.post("/v1/node/capabilities", f.token, caps)
	eq(t, st, 200, "bogus attestation accepted but not believed")
	list2 := ae.call("GET", "/v1/admin/nodes/attached", adminKey, nil)
	node2 := list2.json["nodes"].([]any)[0].(Map)
	claimed2, _ := node2["claimed"].(Map)
	eq(t, claimed2["attestation_status"], "self-reported",
		"unknown attestation_status falls back to self-reported (CWE-20)")
}

func TestNodeApprovalRequiredBeforeWork(t *testing.T) {
	ae := setupAttach(t, approvalOn(""))
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	if n := attachedNodes(ae.gw); len(n) != 0 {
		t.Fatalf("unapproved node is routable: %+v", n)
	}
	k := ae.userKey(-1)
	if r := ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": false})); r.status < 400 {
		t.Fatalf("chat with only an unapproved node = %d, want an error", r.status)
	}
	f.mu.Lock()
	runs := len(f.runs)
	f.mu.Unlock()
	eq(t, runs, 0, "unapproved node received work")

	list := ae.call("GET", "/v1/admin/nodes/attached", adminKey, nil)
	eq(t, list.status, 200, list.text)
	nodes := list.json["nodes"].([]any)
	eq(t, len(nodes), 1, "attached nodes listed")
	eq(t, nodes[0].(Map)["approved"], false, "listed as awaiting approval")
	eq(t, nodes[0].(Map)["routed"], false, "not routed")

	a := ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer})
	eq(t, a.status, 200, a.text)
	if n := attachedNodes(ae.gw); len(n) != 1 {
		t.Fatalf("approved node not routed: %+v", n)
	}
	r := ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": false}))
	eq(t, r.status, 200, r.text)
	eq(t, r.json["message"].(Map)["content"], "hello world", "chat through the approved node")

	d := ae.call("DELETE", "/v1/admin/nodes/approved/"+f.peer, adminKey, nil)
	eq(t, d.status, 200, d.text)
	if n := attachedNodes(ae.gw); len(n) != 0 {
		t.Fatalf("revoked node still routed: %+v", n)
	}
	if r := ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": false})); r.status < 400 {
		t.Fatalf("chat after revoke = %d, want an error", r.status)
	}
	// Heartbeats after the revoke must not bring it back.
	f.sendCaps(0, 16, 4)
	if n := attachedNodes(ae.gw); len(n) != 0 {
		t.Fatalf("revoked node re-routed by capabilities: %+v", n)
	}
}

func TestNodeApprovalCapsClaimedHardware(t *testing.T) {
	ae := setupAttach(t, approvalOn(""))
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.sendCaps(80, 512, 128) // claims a large GPU
	a := ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "max_vram_gb": 8, "max_ram_gb": 32, "max_cpu_cores": 8})
	eq(t, a.status, 200, a.text)
	n := attachedNodes(ae.gw)
	if len(n) != 1 || n[0].VRAMGB != 8 || n[0].RAMGB != 32 || n[0].CPUCores != 8 || n[0].Kind != "gpu" {
		t.Fatalf("claims not capped to the approval: %+v", n)
	}
	// The admin status shows the values routing uses (capped), not the claim.
	st := ae.call("GET", "/v1/status", adminKey, nil)
	eq(t, st.status, 200, st.text)
	sn := st.json["nodes"].([]any)[0].(Map)
	if sn["vram_gb"] != 8.0 || sn["ram_gb"] != 32.0 || sn["cpu_cores"] != 8.0 {
		t.Fatalf("status shows uncapped hardware: %v", sn)
	}
	f.sendCaps(200, 1024, 512) // claims even more after approval
	n = attachedNodes(ae.gw)
	if len(n) != 1 || n[0].VRAMGB != 8 || n[0].RAMGB != 32 || n[0].CPUCores != 8 {
		t.Fatalf("later over-claim believed: %+v", n)
	}

	// Approving without limits pins what the node claims at that moment.
	g := newFakeNode(t, ae)
	g.attach(enroll) // claims 4 cores, 16 GiB, no GPU
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": g.peer}).status, 200, "approve")
	g.sendCaps(80, 16, 4)
	for _, x := range attachedNodes(ae.gw) {
		if x.attachPeer == g.peer && (x.VRAMGB != 0 || x.Kind != "cpu") {
			t.Fatalf("GPU claimed after a CPU-only approval was believed: %+v", x)
		}
	}
}

func TestNodeApprovalDispatchRefusesUnapproved(t *testing.T) {
	ae := setupAttach(t, approvalOn(""))
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer}).status, 200, "approve")
	// Remove the approval behind routing's back: the registry entry stays, dispatch must refuse.
	if _, err := ae.gw.attach.approvals.remove(f.peer); err != nil {
		t.Fatal(err)
	}
	if len(attachedNodes(ae.gw)) != 1 {
		t.Fatal("test setup: registry entry expected")
	}
	if r := ae.call("POST", "/api/chat", ae.userKey(-1), chat("hi", Map{"stream": false})); r.status < 500 {
		t.Fatalf("dispatch to an unapproved node = %d, want a 5xx", r.status)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	eq(t, len(f.runs), 0, "unapproved node received work")
}

func TestNodeApprovalAdminAPI(t *testing.T) {
	ae := setupAttach(t, approvalOn(""))
	peer := strings.Repeat("ab", 20)
	user := ae.userKey(-1)
	for name, c := range map[string]struct {
		method, path, key string
		body              any
		want              int
	}{
		"list needs admin":          {"GET", "/v1/admin/nodes/attached", user, nil, 403},
		"approve needs admin":       {"POST", "/v1/admin/nodes/approve", user, Map{"peer_id": peer}, 403},
		"revoke needs admin":        {"DELETE", "/v1/admin/nodes/approved/" + peer, user, nil, 403},
		"no key":                    {"GET", "/v1/admin/nodes/attached", "", nil, 401},
		"bad peer id":               {"POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": "../x"}, 400},
		"upper-case peer id":        {"POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": strings.ToUpper(peer)}, 400},
		"unattached without limits": {"POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": peer}, 400},
		"negative limit":            {"POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": peer, "max_vram_gb": -1, "max_ram_gb": 1, "max_cpu_cores": 1}, 400},
		"fractional cores":          {"POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": peer, "max_vram_gb": 1, "max_ram_gb": 1, "max_cpu_cores": 1.5}, 400},
		"string limit":              {"POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": peer, "max_vram_gb": "8", "max_ram_gb": 1, "max_cpu_cores": 1}, 400},
		"huge limit":                {"POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": peer, "max_vram_gb": 1e12, "max_ram_gb": 1, "max_cpu_cores": 1}, 400},
		"revoke unknown":            {"DELETE", "/v1/admin/nodes/approved/" + peer, adminKey, nil, 404},
	} {
		r := ae.call(c.method, c.path, c.key, c.body)
		if r.status != c.want && !(c.want == 403 && r.status == 401) {
			t.Fatalf("%s = %d %s, want %d", name, r.status, r.text, c.want)
		}
	}
	// Pre-approval of a node that has not attached yet, with explicit limits.
	r := ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": peer, "max_vram_gb": 0, "max_ram_gb": 8, "max_cpu_cores": 2})
	eq(t, r.status, 200, r.text)
	approvals := ae.call("GET", "/v1/admin/nodes/attached", adminKey, nil).json["approvals"].([]any)
	eq(t, len(approvals), 1, "approval listed")
	eq(t, approvals[0].(Map)["approved_by"], "admin-root", "audit: approving key id")

	// Approval off: approve and revoke refuse instead of pretending to work.
	off := setupAttach(t, nil)
	eq(t, off.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": peer}).status, 409, "approve with approval off")
	eq(t, off.call("DELETE", "/v1/admin/nodes/approved/"+peer, adminKey, nil).status, 409, "revoke with approval off")
	eq(t, off.call("GET", "/v1/admin/nodes/attached", adminKey, nil).status, 200, "list with approval off")
	// Attachment off: the endpoints do not exist.
	plain := setup(t, nil)
	eq(t, plain.call("GET", "/v1/admin/nodes/attached", adminKey, nil).status, 404, "list with attachment off")
}

func TestNodeApprovalPersistence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "node-approvals.json")
	ae := setupAttach(t, approvalOn(file))
	f := newFakeNode(t, ae)
	f.attach(enroll)
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "max_vram_gb": 4}).status, 200, "approve")
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("approvals file mode %v, want 0600", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), f.peer) || strings.Contains(string(raw), enroll) {
		t.Fatalf("approvals file content unexpected: %s", raw)
	}

	// A new gateway with the same file routes the node as soon as it attaches.
	s, err := loadNodeApprovals(file)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := s.get(f.peer); !ok || a.MaxVRAMGB != 4 || a.MaxCPUCores != 4 {
		t.Fatalf("approval not reloaded: %+v %v", a, ok)
	}

	// Damaged files stop start-up instead of starting with no approvals.
	for name, content := range map[string]string{
		"not JSON":     "{",
		"bad peer id":  `{"approvals":[{"peer_id":"x","max_vram_gb":1,"max_ram_gb":1,"max_cpu_cores":1}]}`,
		"negative cap": `{"approvals":[{"peer_id":"` + strings.Repeat("a", 40) + `","max_vram_gb":-1,"max_ram_gb":1,"max_cpu_cores":1}]}`,
	} {
		bad := filepath.Join(t.TempDir(), "a.json")
		if err := os.WriteFile(bad, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadNodeApprovals(bad); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// A valid file that others may write is refused too: whoever writes it picks the nodes.
	if runtime.GOOS != "windows" {
		loose := filepath.Join(t.TempDir(), "loose.json")
		if err := os.WriteFile(loose, []byte(`{"approvals":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(loose, 0o620); err != nil { // chmod: not reduced by the umask
			t.Fatal(err)
		}
		if _, err := loadNodeApprovals(loose); err == nil {
			t.Fatal("group-writable approvals file accepted")
		}
		if err := os.Chmod(loose, 0o644); err != nil { // readable is fine: it holds no secret
			t.Fatal(err)
		}
		if _, err := loadNodeApprovals(loose); err != nil {
			t.Fatalf("read-only for others refused: %v", err)
		}
	}
	if s, err := loadNodeApprovals(filepath.Join(t.TempDir(), "missing.json")); err != nil || len(s.list()) != 0 {
		t.Fatalf("missing file should be a fresh start: %v", err)
	}

	// The gateway refuses to start with a damaged file.
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte("{"), 0o600)
	e := setup(t, func(c *Config) {
		c.NodeListen, c.NodeKeyFile = "127.0.0.1:0", filepath.Join(t.TempDir(), "k")
		c.NodeRequireApproval, c.NodeApprovalsFile = true, bad
	})
	if e.gw.InitErr() == nil {
		t.Fatal("gateway started with a damaged approvals file")
	}
}

func TestNodeApprovalConfig(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		c.NodeListen, c.NodeKeyFile = "127.0.0.1:8090", "/tmp/k"
		return c
	}
	c := base()
	c.NodeRequireApproval, c.NodeApprovalsFile = true, "/data/node-approvals.json"
	if err := c.Validate(); err != nil {
		t.Fatalf("valid approval config rejected: %v", err)
	}
	c = base()
	c.NodeListen, c.NodeRequireApproval = "", true
	if c.Validate() == nil {
		t.Fatal("approval without a node listener accepted")
	}
	c = base()
	c.NodeApprovalsFile = "/data/node-approvals.json"
	if c.Validate() == nil {
		t.Fatal("approvals file without GATEWAY_NODE_REQUIRE_APPROVAL accepted")
	}
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_SIGNING_KEY": signKey,
		"GATEWAY_NODE_LISTEN": "127.0.0.1:8090", "GATEWAY_NODE_KEY_FILE": "/keys/k",
		"GATEWAY_NODE_REQUIRE_APPROVAL": "true", "GATEWAY_NODE_APPROVALS_FILE": "/data/a.json"}
	got, err := ConfigFromEnv(func(k string) string { return env[k] })
	if err != nil || !got.NodeRequireApproval || got.NodeApprovalsFile != "/data/a.json" {
		t.Fatalf("approval env not parsed: %+v %v", got, err)
	}
}
