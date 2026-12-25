package gateway

// scheduler_test.go -- tests for scheduler.go: per-device VRAM accounting, atomic reservations
// (no over-allocation under concurrency), eviction and loaded-model caps, node states and
// quarantine, admin overrides, scoring order with explanations, the idle-TTL unload policy,
// and the admin HTTP routes (authorisation and input validation).

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testRegistry returns a registry on a manual clock (seconds) with the default tiers.
func testRegistry(t *testing.T) (*Registry, *float64) {
	t.Helper()
	now := 1000.0
	r := NewRegistry(DefaultConfig().Clusters, 30, func() float64 { return now })
	r.sched = SchedulerConfig{IdleTTLSec: 600, QuarantineSec: 60}
	return r, &now
}

func addTestNode(t *testing.T, r *Registry, n *Node) *Node {
	t.Helper()
	if n.Kind == "" {
		n.Kind = "gpu"
	}
	if _, err := r.Register(n); err != nil {
		t.Fatal(err)
	}
	return n
}

func names(ns []*Node) string {
	out := []string{}
	for _, n := range ns {
		out = append(out, n.Name)
	}
	return strings.Join(out, ",")
}

// A model needs one device that holds it: two 8 GB GPUs are not a 16 GB GPU, and two peers
// are never added together.
func TestSchedulerNeverSumsDevicesOrPeers(t *testing.T) {
	r, _ := testRegistry(t)
	addTestNode(t, r, &Node{Name: "dual", VRAMGB: 8, Devices: []float64{8, 8}})
	addTestNode(t, r, &Node{Name: "other", VRAMGB: 8})
	if c := r.Candidates("big:20b", 13, TrustPublic); len(c) != 0 {
		t.Fatalf("13 GB model placed on 8 GB devices: %s", names(c))
	}
	ex := r.Explain("big:20b", 13, TrustPublic)["excluded"].([]Map)
	if len(ex) != 2 || !strings.Contains(ex[0]["reason"].(string), "single device") {
		t.Fatalf("exclusion reasons: %v", ex)
	}
	if c := r.Candidates("small:7b", 5.2, TrustPublic); len(c) != 2 {
		t.Fatalf("7b should fit both nodes: %s", names(c))
	}
}

// SECURITY (CWE-362, CWE-770): concurrent requests for different models cannot both take the
// same free memory.
func TestSchedulerReservationsPreventOverAllocation(t *testing.T) {
	r, _ := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "gpu", VRAMGB: 10})
	var wg sync.WaitGroup
	var won atomic.Int32
	leases := make(chan *NodeLease, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Fifty different 6 GB models at once: only one fits in 10 GB.
			if l, ok := r.Acquire(n, "model-"+string(rune('a'+i%26))+string(rune('a'+i/26)), 6); ok {
				won.Add(1)
				leases <- l
			}
		}(i)
	}
	wg.Wait()
	close(leases)
	eq(t, won.Load(), int32(1), "only one 6 GB reservation fits a 10 GB device")
	for l := range leases {
		r.Release(l, Outcome{})
	}
	eq(t, n.Inflight, 0, "inflight released")
}

// Requests for a resident model share its memory; an idle resident is evicted (oldest first)
// for a new model; a resident in use is never evicted.
func TestSchedulerSharingAndEviction(t *testing.T) {
	r, now := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "gpu", VRAMGB: 10})
	a1, ok1 := r.Acquire(n, "a", 6)
	a2, ok2 := r.Acquire(n, "a", 6)
	if !ok1 || !ok2 || a1.res != a2.res {
		t.Fatal("second request for a resident model should share the reservation")
	}
	if _, ok := r.Acquire(n, "b", 6); ok {
		t.Fatal("model b must not evict model a while a is in use")
	}
	r.Release(a1, Outcome{})
	r.Release(a2, Outcome{})
	r.Release(a2, Outcome{}) // double release is ignored
	eq(t, n.Inflight, 0, "inflight after double release")
	*now += 5
	b, ok := r.Acquire(n, "b", 6)
	if !ok {
		t.Fatal("idle model a should be evicted for b")
	}
	if len(n.sched.Residents) != 1 || n.sched.Residents[0].Name != "b" {
		t.Fatalf("residents after eviction: %+v", n.sched.Residents)
	}
	if ev, _ := b.Why["evicts"].([]string); len(ev) != 1 || ev[0] != "a" {
		t.Fatalf("explanation should name the evicted model: %v", b.Why)
	}
	r.Release(b, Outcome{})
}

func TestSchedulerLoadedModelCap(t *testing.T) {
	r, now := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "gpu", VRAMGB: 80, MaxLoaded: 2})
	a, _ := r.Acquire(n, "a", 4)
	*now++
	b, _ := r.Acquire(n, "b", 4)
	if _, ok := r.Acquire(n, "c", 4); ok {
		t.Fatal("third model on a max_loaded_models=2 node with both in use")
	}
	r.Release(a, Outcome{})
	r.Release(b, Outcome{})
	c, ok := r.Acquire(n, "c", 4)
	if !ok {
		t.Fatal("c should replace the least recently used idle model")
	}
	if ev, _ := c.Why["evicts"].([]string); len(ev) != 1 || ev[0] != "a" {
		t.Fatalf("LRU eviction expected a: %v", c.Why)
	}
	r.Release(c, Outcome{})
}

// NIST SI-17: three failures in a row quarantine a node for the configured time; a heartbeat
// does not lift it early; an admin can clear it.
func TestSchedulerQuarantine(t *testing.T) {
	r, now := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "flaky", VRAMGB: 24})
	for i := 0; i < 2; i++ {
		l, _ := r.Acquire(n, "m", 4)
		r.Release(l, Outcome{Fault: true})
	}
	l, _ := r.Acquire(n, "m", 4)
	r.Release(l, Outcome{}) // a success resets the run of failures
	for i := 0; i < 3; i++ {
		l, ok := r.Acquire(n, "m", 4)
		if !ok {
			t.Fatalf("quarantined after %d failures", i)
		}
		r.Release(l, Outcome{Fault: true})
	}
	eq(t, r.State(n), StateQuarantined, "state after 3 failures")
	if err := r.Heartbeat(n, nil); err != nil {
		t.Fatal(err)
	}
	eq(t, r.State(n), StateQuarantined, "heartbeat must not lift quarantine")
	if len(r.Candidates("m", 4, TrustPublic)) != 0 {
		t.Fatal("quarantined node is a candidate")
	}
	*now += 61
	if err := r.Heartbeat(n, nil); err != nil {
		t.Fatal(err)
	}
	eq(t, r.State(n), StateReady, "quarantine expires")
	r.AddFailure(n)
	r.AddFailure(n)
	r.AddFailure(n)
	eq(t, r.State(n), StateQuarantined, "AddFailure quarantines too")
	if !setAdmin(r, "flaky", StateReady) {
		t.Fatal("admin ready")
	}
	eq(t, r.State(n), StateReady, "admin clears quarantine")
}

func TestSchedulerAdminStates(t *testing.T) {
	r, _ := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "n1", VRAMGB: 24})
	addTestNode(t, r, &Node{Name: "n2", VRAMGB: 24})
	if !setAdmin(r, "n1", StateDraining) {
		t.Fatal("drain")
	}
	eq(t, r.State(n), StateDraining, "draining")
	eq(t, names(r.Candidates("m", 4, TrustPublic)), "n2", "drained node gets no new work")
	if _, ok := r.Acquire(n, "m", 4); ok {
		t.Fatal("Acquire must re-check state: drained node took work")
	}
	// The override is kept by name, so re-registering does not undrain the node.
	again := addTestNode(t, r, &Node{Name: "n1", VRAMGB: 24})
	eq(t, r.State(again), StateDraining, "drain survives re-registration")
	if setAdmin(r, "nope", StateDraining) || setAdmin(r, "n1", "bogus") {
		t.Fatal("unknown node or state accepted")
	}
	if !setAdmin(r, "n1", StateQuarantined) {
		t.Fatal("admin quarantine")
	}
	eq(t, r.State(again), StateQuarantined, "admin quarantine")
	setAdmin(r, "n1", StateReady)
	eq(t, r.State(again), StateReady, "ready")
	r.SetProvisioning(again, 1)
	eq(t, r.State(again), StateProvisioning, "provisioning")
	r.SetProvisioning(again, -1)
	r.SetProvisioning(again, -1) // never below zero
	eq(t, again.sched.Provisioning, 0, "provisioning floor")
}

func TestSchedulerMaxInflight(t *testing.T) {
	r, _ := testRegistry(t)
	r.sched.MaxInflight = 2
	n := addTestNode(t, r, &Node{Name: "n", VRAMGB: 24})
	a, _ := r.Acquire(n, "m", 4)
	b, _ := r.Acquire(n, "m", 4)
	if _, ok := r.Acquire(n, "m", 4); ok {
		t.Fatal("GATEWAY_NODE_MAX_INFLIGHT not enforced")
	}
	eq(t, r.State(n), StateBusy, "busy")
	r.Release(a, Outcome{})
	r.Release(b, Outcome{})
	eq(t, r.State(n), StateReady, "ready again")
}

// Inside a tier, a node that already holds the model, is idle, fast and healthy wins; tiers
// still come first (smallest capable tier), and every choice comes with its breakdown.
func TestSchedulerScoringAndExplain(t *testing.T) {
	r, _ := testRegistry(t)
	warm := addTestNode(t, r, &Node{Name: "warm", VRAMGB: 12})
	cold := addTestNode(t, r, &Node{Name: "cold", VRAMGB: 12})
	addTestNode(t, r, &Node{Name: "apex", VRAMGB: 80})
	l, _ := r.Acquire(warm, "m", 4)
	r.Release(l, Outcome{Tokens: 100, GenSeconds: 2})
	eq(t, names(r.Candidates("m", 4, TrustPublic)), "warm,cold,apex", "resident model wins inside the edge tier, apex last")

	// A busy warm node loses to an idle, faster cold node.
	busy := []*NodeLease{}
	for i := 0; i < 4; i++ {
		l, _ := r.Acquire(warm, "m", 4)
		busy = append(busy, l)
	}
	l, _ = r.Acquire(cold, "x", 4)
	r.Release(l, Outcome{Tokens: 400, GenSeconds: 2})
	eq(t, names(r.Candidates("m", 4, TrustPublic)), "cold,warm,apex", "queue and speed outweigh affinity")
	for _, l := range busy {
		r.Release(l, Outcome{})
	}

	ex := r.Explain("m", 4, TrustPublic)
	cands := ex["candidates"].([]Map)
	if len(cands) != 3 {
		t.Fatalf("explain candidates: %v", ex)
	}
	for _, c := range cands {
		comp := c["components"].(Map)
		for _, k := range []string{"affinity", "headroom", "queue", "speed", "health"} {
			if _, ok := comp[k]; !ok {
				t.Fatalf("component %s missing: %v", k, c)
			}
		}
	}
	if cands[0]["node"] != "warm" || cands[0]["resident"] != true {
		t.Fatalf("idle warm node should rank first again: %v", cands[0])
	}
	if strings.Contains(strings.ToLower(ex["order"].(string)), "inflight") {
		t.Fatal("order description outdated")
	}
}

// The idle-TTL policy releases idle models; on an attached node it asks the node to unload
// (through the hook) but keeps the node's last model warm, and an unloading model is not routed.
func TestSchedulerIdleTTL(t *testing.T) {
	r, now := testRegistry(t)
	var mu sync.Mutex
	var unloaded []string
	r.onUnload = func(n *Node, m resident) {
		mu.Lock()
		unloaded = append(unloaded, n.Name+"/"+m.Name)
		mu.Unlock()
	}
	httpNode := addTestNode(t, r, &Node{Name: "http", VRAMGB: 24})
	att := addTestNode(t, r, &Node{Name: "att", VRAMGB: 24, Attached: true, attachPeer: strings.Repeat("a", 40),
		Models: []string{"m1", "m2"}, Devices: []float64{24}})
	r.SetLoaded(att, []LoadedModel{{Name: "m1", Digest: "d1", GB: 3}, {Name: "m2", Digest: "d2"}}, func(string) float64 { return 5 })
	eq(t, len(att.sched.Residents), 2, "reported models become residents")
	l, _ := r.Acquire(httpNode, "h", 4)
	r.Release(l, Outcome{})

	*now += 300
	if err := r.Heartbeat(att, nil); err != nil {
		t.Fatal(err)
	}
	l, ok := r.Acquire(att, "m1", 3) // keeps m1 fresh
	if !ok {
		t.Fatal("acquire m1")
	}
	r.Release(l, Outcome{})
	eq(t, r.SweepIdle(), 0, "nothing idle yet")

	*now += 400 // h and m2 idle 700 s > 600; m1 idle 400 s
	if err := r.Heartbeat(att, nil); err != nil {
		t.Fatal(err)
	}
	eq(t, r.SweepIdle(), 2, "two idle models released")
	mu.Lock()
	got := strings.Join(unloaded, ",")
	mu.Unlock()
	if !strings.Contains(got, "att/m2") || !strings.Contains(got, "http/h") {
		t.Fatalf("unload hook calls: %s", got)
	}
	eq(t, len(httpNode.sched.Residents), 0, "HTTP node accounting released")
	if err := r.Heartbeat(httpNode, nil); err != nil {
		t.Fatal(err)
	}
	if c := r.Candidates("m2", 5, TrustPublic); len(c) != 1 || c[0].Name != "http" {
		t.Fatalf("an unloading model must not be routed to the attached node: %s", names(c))
	}
	// The node unloads m2 and stops reporting it.
	r.SetLoaded(att, []LoadedModel{{Name: "m1", Digest: "d1", GB: 3}}, func(string) float64 { return 5 })
	eq(t, len(att.sched.Residents), 1, "unloaded model dropped")

	*now += 700 // m1 idle again, but it is the last loaded model
	eq(t, r.SweepIdle(), 0, "last model kept warm")

	r.sched.IdleTTLSec = 0
	eq(t, r.SweepIdle(), 0, "TTL 0 disables the policy")
}

// A failed unload (node still reports the model after the grace period) makes the model
// routable again instead of stuck.
func TestSchedulerUnloadGrace(t *testing.T) {
	r, now := testRegistry(t)
	att := addTestNode(t, r, &Node{Name: "att", VRAMGB: 24, Attached: true, Models: []string{"m1", "m2"}})
	rep := []LoadedModel{{Name: "m1", Digest: "d1", GB: 3}, {Name: "m2", Digest: "d2", GB: 3}}
	est := func(string) float64 { return 5 }
	r.SetLoaded(att, rep, est)
	*now += 1000
	if err := r.Heartbeat(att, nil); err != nil {
		t.Fatal(err)
	}
	l, ok := r.Acquire(att, "m1", 3)
	if !ok {
		t.Fatal("acquire m1")
	}
	r.Release(l, Outcome{})
	eq(t, r.SweepIdle(), 1, "m2 (idle 1000 s) unload requested; m1 was just used")
	r.SetLoaded(att, rep, est) // stale report during the grace period
	if len(r.Candidates("m2", 3, TrustPublic)) != 0 {
		t.Fatal("m2 routed while unloading")
	}
	*now += 100 // past the grace period, node still reports m2
	if err := r.Heartbeat(att, nil); err != nil {
		t.Fatal(err)
	}
	r.SetLoaded(att, rep, est)
	if len(r.Candidates("m2", 3, TrustPublic)) != 1 {
		t.Fatal("m2 should be routable again after a failed unload")
	}
}

// Speed is learned from Ollama's eval_count / eval_duration.
func TestSchedulerSpeedAndHealthLearning(t *testing.T) {
	r, _ := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "n", VRAMGB: 24})
	l, _ := r.Acquire(n, "m", 4)
	r.Release(l, genStats(Map{"eval_count": 50.0, "eval_duration": 1e9}))
	eq(t, n.sched.TPS, 50.0, "first sample")
	l, _ = r.Acquire(n, "m", 4)
	r.Release(l, genStats(Map{"eval_count": 100.0, "eval_duration": 1e9}))
	eq(t, n.sched.TPS, 60.0, "EWMA")
	l, _ = r.Acquire(n, "m", 4)
	r.Release(l, Outcome{Fault: true})
	if n.sched.FailRate <= 0 || n.sched.FailRate > 0.25 {
		t.Fatalf("failure rate: %v", n.sched.FailRate)
	}
	eq(t, n.sched.Served, 2, "served")
}

// The device list from a capabilities message is clamped, capped by the approval, and bounded.
func TestDevicesOfClampsAndCaps(t *testing.T) {
	devs := []any{}
	for i := 0; i < 40; i++ {
		devs = append(devs, Map{"vram_total_bytes": float64(24 << 30)})
	}
	devs = append([]any{Map{"vram_total_bytes": -5.0}, Map{"vram_total_bytes": "x"}}, devs...)
	got := devicesOf(Map{"devices": devs}, 16)
	eq(t, len(got), 16, "bounded device count")
	eq(t, got[0], 16.0, "capped at approval")
}

func TestSchedulerConfigValidation(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{"GATEWAY_ADMIN_KEY": adminKey}
	}
	for k, v := range map[string]string{
		"GATEWAY_MODEL_IDLE_TTL_SEC":  "-1",
		"GATEWAY_NODE_QUARANTINE_SEC": "0",
		"GATEWAY_NODE_MAX_INFLIGHT":   "-3",
	} {
		env := base()
		env[k] = v
		if _, err := ConfigFromEnv(func(s string) string { return env[s] }); err == nil {
			t.Fatalf("%s=%s accepted", k, v)
		}
	}
	env := base()
	env["GATEWAY_MODEL_IDLE_TTL_SEC"], env["GATEWAY_NODE_MAX_INFLIGHT"] = "0", "8"
	c, err := ConfigFromEnv(func(s string) string { return env[s] })
	if err != nil || c.ModelIdleTTLSec != 0 || c.NodeMaxInflight != 8 || c.NodeQuarantineSec != 30 {
		t.Fatalf("config: %v %+v", err, c)
	}
}

// HTTP: the admin routes need the admin key, validate input, and the job's scheduling
// explanation is shown to admins only.
func TestSchedulerAdminRoutes(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	e.addNode("n2", 24, nil)
	k := e.userKey(-1)

	eq(t, e.call("POST", "/v1/admin/scheduler/explain", k, Map{"model": "m"}).status, 403, "explain needs admin")
	eq(t, e.call("POST", "/v1/admin/scheduler/explain", adminKey, Map{"model": "bad\nname"}).status, 400, "model validated")
	ex := e.call("POST", "/v1/admin/scheduler/explain", adminKey, Map{"model": "m"})
	eq(t, ex.status, 200, ex.text)
	eq(t, len(ex.json["candidates"].([]any)), 2, "two candidates")

	eq(t, e.call("POST", "/v1/admin/nodes/state", k, Map{"node": "n1", "state": "draining"}).status, 403, "state needs admin")
	eq(t, e.call("POST", "/v1/admin/nodes/state", adminKey, Map{"node": "n1", "state": "offline"}).status, 400, "closed state set")
	eq(t, e.call("POST", "/v1/admin/nodes/state", adminKey, Map{"node": "zz", "state": "draining"}).status, 404, "unknown node")
	eq(t, e.call("POST", "/v1/admin/nodes/state", adminKey, Map{"node": "n1", "state": "draining"}).status, 200, "drain")

	r := e.call("POST", "/v1/chat/completions", k, chat("hi", nil))
	eq(t, r.status, 200, r.text)
	id := r.h.Get("X-P2P-Job-Id")
	if _, has := e.call("GET", "/v1/jobs/"+id, k, nil).json["schedule"]; has {
		t.Fatal("job owner must not see the scheduling explanation")
	}
	sch, _ := e.call("GET", "/v1/jobs/"+id, adminKey, nil).json["schedule"].(Map)
	if sch == nil || sch["node"] != "n2" {
		t.Fatalf("admin should see why n2 (not the drained n1) was chosen: %v", sch)
	}

	st := e.call("GET", "/v1/status", adminKey, nil).json
	states := map[string]string{}
	for _, x := range st["nodes"].([]any) {
		m := x.(Map)
		states[m["name"].(string)] = m["state"].(string)
		if _, ok := m["devices"].([]any); !ok {
			t.Fatalf("status lacks devices: %v", m)
		}
	}
	eq(t, states["n1"], StateDraining, "status shows draining")
	eq(t, states["n2"], StateReady, "status shows ready")

	eq(t, e.call("POST", "/v1/admin/nodes/state", adminKey, Map{"node": "n1", "state": "draining"}).status, 200, "drain again")
	eq(t, e.call("POST", "/v1/admin/nodes/state", adminKey, Map{"node": "n2", "state": "quarantined"}).status, 200, "quarantine")
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 503, "no routable node left")
}

// attachWithCaps runs hello + auth + capabilities with a custom capabilities document.
func attachWithCaps(t *testing.T, f *fakeNode, caps Map) {
	t.Helper()
	st, cn, m := f.hello(enroll)
	if st != 200 {
		t.Fatalf("hello = %d %v", st, m)
	}
	sn, _ := hex.DecodeString(m["server_nonce_hex"].(string))
	sig := ed25519.Sign(f.priv, authBytes(cn, sn, f.gwID))
	st, m = f.post("/v1/node/auth", "", Map{"peer_id": f.peer, "signature_hex": hex.EncodeToString(sig)})
	if st != 200 {
		t.Fatalf("auth = %d %v", st, m)
	}
	f.token = m["session_token"].(string)
	caps["peer_id"] = f.peer
	if st, m = f.post("/v1/node/capabilities", f.token, caps); st != 200 {
		t.Fatalf("capabilities = %d %v", st, m)
	}
}

// An attached node's GPUs are separate devices, its reported model sizes are used, and the
// idle-TTL policy sends it a signed unload_model for the idle model (keeping the newest one).
func TestSchedulerAttachedNodeDevicesAndUnload(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	da, db := strings.Repeat("a", 64), strings.Repeat("b", 64)
	attachWithCaps(t, f, Map{"node_name": "gpu-node", "cpu_cores": 8, "system_ram_bytes": float64(64 << 30),
		"max_loaded_models": 2,
		"devices":           []Map{{"index": 0, "vram_total_bytes": float64(24 << 30)}, {"index": 1, "vram_total_bytes": float64(12 << 30)}},
		"loaded":            []Map{{"name": "m", "digest": da, "vram_bytes": float64(6 << 30)}, {"name": "old", "digest": db, "vram_bytes": float64(3 << 30)}}})
	nodes := attachedNodes(ae.gw)
	if len(nodes) != 1 {
		t.Fatalf("attached nodes: %d", len(nodes))
	}
	n := nodes[0]
	ae.gw.Reg.mu.Lock()
	devs, maxLoaded := append([]float64{}, n.Devices...), n.MaxLoaded
	res := map[string]float64{}
	for _, x := range n.sched.Residents {
		res[x.Name] = x.GB
	}
	ae.gw.Reg.mu.Unlock()
	if len(devs) != 2 || devs[0] != 24 || devs[1] != 12 || maxLoaded != 2 {
		t.Fatalf("devices %v max_loaded %d", devs, maxLoaded)
	}
	if res["m"] != 6 || res["old"] != 3 {
		t.Fatalf("reported model sizes not used: %v", res)
	}
	// A 30 GB model fits neither GPU even though they total 36 GB.
	if ex := ae.gw.Reg.Explain("huge", 30, TrustPublic); len(ex["candidates"].([]Map)) != 0 {
		t.Fatalf("model placed across two GPUs: %v", ex)
	}

	// Make "old" idle past a tiny TTL while "m" stays fresh.
	ae.gw.Reg.mu.Lock()
	ae.gw.Reg.sched.IdleTTLSec = 0.05
	for _, x := range n.sched.Residents {
		if x.Name == "old" {
			x.LastUsed -= 10
		}
	}
	ae.gw.Reg.mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	ae.gw.Reg.mu.Lock()
	for _, x := range n.sched.Residents {
		if x.Name == "m" {
			x.LastUsed = ae.gw.Reg.clock()
		}
	}
	ae.gw.Reg.mu.Unlock()
	eq(t, ae.gw.Reg.SweepIdle(), 1, "one idle model unloaded")

	ae.gw.attach.mu.Lock()
	queue := append([]Map{}, ae.gw.attach.peers[f.peer].queue...)
	ae.gw.attach.mu.Unlock()
	if len(queue) != 1 {
		t.Fatalf("queued commands: %d", len(queue))
	}
	var env Map // round-trip through JSON, as the node receives it
	raw, _ := json.Marshal(queue[0])
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	cmd, err := f.verify(env)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, cmd["type"], "unload_model", "command type")
	eq(t, cmd["unload_model"].(Map)["digest"], db, "unload by digest")
	if len(ae.gw.Reg.Candidates("old", 3, TrustPublic)) != 0 {
		t.Fatal("model being unloaded is still routed")
	}
}

// The compatibility helpers keep their meaning for callers outside the chat path.
func TestSchedulerCompatHelpers(t *testing.T) {
	r, _ := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "dual", VRAMGB: 8, Devices: []float64{8, 8}, Models: []string{"m:latest"}})
	if !n.CanServe("m", 6) || n.CanServe("m", 12) || n.CanServe("other", 1) {
		t.Fatal("CanServe: one device must hold the model, and the node must list it")
	}
	r.AddInflight(n, 1)
	eq(t, r.State(n), StateBusy, "AddInflight counts as busy")
	r.AddInflight(n, -1)
	r.AddInflight(n, -1) // never below zero
	eq(t, n.Inflight, 0, "inflight floor")
	r.mu.Lock()
	ok1 := r.routableLocked(n)
	r.mu.Unlock()
	setAdmin(r, "dual", StateDraining)
	r.mu.Lock()
	ok2 := r.routableLocked(n)
	r.mu.Unlock()
	if !ok1 || ok2 {
		t.Fatal("routableLocked must follow the node state")
	}
}

// /metrics carries scheduler state with a fixed label set and no node names.
func TestSchedulerMetrics(t *testing.T) {
	e := setup(t, func(c *Config) { c.MetricsToken = metricsToken })
	e.addNode("secret-node-name", 24, nil)
	e.addNode("other-node", 8, nil)
	eq(t, e.call("POST", "/v1/admin/nodes/state", adminKey, Map{"node": "secret-node-name", "state": "draining"}).status, 200, "drain")
	eq(t, e.call("POST", "/v1/chat/completions", e.userKey(-1), chat("hi", nil)).status, 200, "chat")
	n := e.gw.Reg.Candidates("m", 4, TrustPublic)[0]
	for i := 0; i < 3; i++ {
		e.gw.Reg.AddFailure(n)
	}
	txt := e.call("GET", "/metrics", metricsToken, nil).text
	eq(t, metricValue(t, txt, `p2p_gateway_scheduler_nodes{state="draining"}`), 1.0, "draining")
	eq(t, metricValue(t, txt, `p2p_gateway_scheduler_nodes{state="quarantined"}`), 1.0, "quarantined")
	eq(t, metricValue(t, txt, `p2p_gateway_scheduler_nodes{state="ready"}`), 0.0, "ready")
	eq(t, metricValue(t, txt, `p2p_gateway_scheduler_device_memory_gb{kind="total"}`), 32.0, "total memory")
	if v := metricValue(t, txt, `p2p_gateway_scheduler_device_memory_gb{kind="reserved"}`); v <= 0 || v > 32 {
		t.Fatalf("reserved memory %v", v)
	}
	eq(t, metricValue(t, txt, "p2p_gateway_scheduler_quarantines_total"), 1.0, "quarantines")
	eq(t, metricValue(t, txt, "p2p_gateway_model_provisioning"), 0.0, "provisioning")
	// SECURITY: no topology in a scrape (CWE-200).
	for _, leak := range []string{"secret-node-name", "other-node"} {
		if strings.Contains(txt, leak) {
			t.Fatalf("metrics name a node: %s", leak)
		}
	}
}

// setAdmin is SetAdminState for single-replica tests (no shared state, so no error).
func setAdmin(r *Registry, name, state string) bool {
	ok, err := r.SetAdminState(name, state)
	if err != nil {
		panic(err)
	}
	return ok
}
