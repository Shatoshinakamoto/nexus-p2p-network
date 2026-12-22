package gateway

// fleet_dispatch_test.go — tests for SHP-N6 (fleet_dispatch.go): the ranking rules one by one; the route answers only
// a live member's signed ask for the caller key's own fleet; machines of other fleets and other nodes of the gateway
// never appear and never change the answer; replayed, stale, forged and malformed asks are refused; nothing changes.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/fleet"
)

func cand(id string, mod func(*dispatchCandidate)) dispatchCandidate {
	c := dispatchCandidate{DeviceID: id, Node: "n-" + id, Attached: true, InService: true, Path: dispatchPathHere, Free: -1,
		HasModel: true}
	if mod != nil {
		mod(&c)
	}
	return c
}

func rankedIDs(rows []dispatchRow) string {
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.DeviceID)
	}
	return strings.Join(ids, ",")
}

func TestRankDispatchRules(t *testing.T) {
	for name, tc := range map[string]struct {
		cands []dispatchCandidate
		want  string
	}{
		"a reported free slot beats an idle machine without a limit, which beats a running one": {
			[]dispatchCandidate{
				cand("running", func(c *dispatchCandidate) { c.Inflight = 1; c.DecodeTPS = 99 }),
				cand("idle", func(c *dispatchCandidate) { c.DecodeTPS = 50 }),
				cand("slot", func(c *dispatchCandidate) { c.Free = 1; c.Inflight = 3; c.DecodeTPS = 1 })},
			"slot,idle,running"},
		"then the higher fit rate; a machine without a rate comes after": {
			[]dispatchCandidate{
				cand("none", func(c *dispatchCandidate) { c.Free = 2; c.VRAMGB = 80 }),
				cand("slow", func(c *dispatchCandidate) { c.Free = 2; c.DecodeTPS = 10 }),
				cand("fast", func(c *dispatchCandidate) { c.Free = 2; c.DecodeTPS = 40 })},
			"fast,slow,none"},
		"then a session on this replica": {
			[]dispatchCandidate{
				cand("far", func(c *dispatchCandidate) { c.Free = 2; c.Path = dispatchPathReplica; c.VRAMGB = 80 }),
				cand("near", func(c *dispatchCandidate) { c.Free = 2 })},
			"near,far"},
		"then fewer jobs in flight, then more free slots": {
			[]dispatchCandidate{
				cand("b", func(c *dispatchCandidate) { c.Free = 1; c.Inflight = 1 }),
				cand("c", func(c *dispatchCandidate) { c.Free = 4; c.Inflight = 1 }),
				cand("a", func(c *dispatchCandidate) { c.Free = 1 })},
			"a,c,b"},
		"then hardware claims: GPU memory, RAM, cores": {
			[]dispatchCandidate{
				cand("cores", func(c *dispatchCandidate) { c.VRAMGB, c.RAMGB, c.CPUCores = 8, 32, 16 }),
				cand("ram", func(c *dispatchCandidate) { c.VRAMGB, c.RAMGB, c.CPUCores = 8, 64, 4 }),
				cand("few", func(c *dispatchCandidate) { c.VRAMGB, c.RAMGB, c.CPUCores = 8, 32, 8 }),
				cand("vram", func(c *dispatchCandidate) { c.VRAMGB = 24 })},
			"vram,ram,cores,few"},
		"equal machines come in the order of their ids": {
			[]dispatchCandidate{cand("c", nil), cand("a", nil), cand("b", nil)}, "a,b,c"},
	} {
		rows, out := rankDispatch(tc.cands, "m", 0)
		if got := rankedIDs(rows); got != tc.want || len(out) != 0 {
			t.Errorf("%s: got %s, want %s (unavailable %v)", name, got, tc.want, out)
		}
		for i, r := range rows {
			if r.Rank != i+1 || len(r.Why) == 0 {
				t.Errorf("%s: row %d has rank %d and reasons %v", name, i, r.Rank, r.Why)
			}
		}
		// The order does not depend on the order of the input.
		rev := append([]dispatchCandidate(nil), tc.cands...)
		for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
			rev[i], rev[j] = rev[j], rev[i]
		}
		if rows2, _ := rankDispatch(rev, "m", 0); rankedIDs(rows2) != tc.want {
			t.Errorf("%s: input order changed the result: %s", name, rankedIDs(rows2))
		}
	}
}

func TestRankDispatchUnavailableReasons(t *testing.T) {
	cands := []dispatchCandidate{
		cand("ok", func(c *dispatchCandidate) { c.Free = 1; c.VRAMGB = 24 }),
		{DeviceID: "off", Free: -1},
		cand("out", func(c *dispatchCandidate) { c.InService = false }),
		cand("standby", func(c *dispatchCandidate) { c.Standby = true; c.VRAMGB = 24 }),
		cand("nomodel", func(c *dispatchCandidate) { c.HasModel = false; c.VRAMGB = 24 }),
		cand("small", func(c *dispatchCandidate) { c.VRAMGB = 8 }),
		cand("busy", func(c *dispatchCandidate) { c.Free = 0; c.Inflight = 2; c.VRAMGB = 24 }),
	}
	rows, out := rankDispatch(cands, "m", 16)
	if rankedIDs(rows) != "ok" {
		t.Fatalf("ranked: %s", rankedIDs(rows))
	}
	got := map[string]string{}
	for _, o := range out {
		got[o.DeviceID] = o.Reason
	}
	want := map[string]string{"off": dispatchOffline, "out": dispatchOutOfService, "standby": dispatchStandby,
		"nomodel": dispatchModelMissing, "small": dispatchVRAMTooSmall, "busy": dispatchBusy}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reasons: %v", got)
	}
	// Without a model or a memory need, those two reasons do not apply.
	rows, _ = rankDispatch(cands, "", 0)
	if !strings.Contains(rankedIDs(rows), "nomodel") || !strings.Contains(rankedIDs(rows), "small") {
		t.Fatalf("no model asked: %s", rankedIDs(rows))
	}
	if rows, out := rankDispatch(nil, "m", 0); len(rows) != 0 || len(out) != 0 || rows == nil || out == nil {
		t.Fatal("an empty fleet must give two empty lists, not null")
	}
	if rows[0].FreeSlots == nil {
		// "ok" reported a limit; a machine without one has null.
		t.Fatal("a reported free-slot count is missing")
	}
}

// signedAsk builds a fresh ask for fleetID signed by d.
func signedAsk(d fleetDev, fleetID string, mod func(*fleet.Ask)) fleet.Ask {
	nb := make([]byte, 16)
	_, _ = rand.Read(nb)
	a := fleet.Ask{V: fleet.Version, What: fleet.AskDispatch, Fleet: fleetID, Model: "m", IssuedAt: time.Now().Unix(),
		Nonce: hex.EncodeToString(nb)}
	if mod != nil {
		mod(&a)
	}
	return fleet.SignAsk(a, d.priv)
}

func (e *env) dispatch(key string, a fleet.Ask) resp {
	return e.call("POST", fleetDispatchRoute, key, Map{"ask": a})
}

// dispatchFixture is two people with one fleet each on one gateway, and nodes attached for some of their devices.
type dispatchFixture struct {
	e                        *env
	k1, k2                   string
	phone, laptop, tower, nb fleetDev // person 1: phone (no node), laptop, tower, nb (removed later by tests)
	other                    fleetDev // person 2's only device, with a strong node
	fleet1, fleet2           string
}

func newDispatchFixture(t *testing.T) *dispatchFixture {
	t.Helper()
	// The per-key rate limit (burst 10 by default) is lifted here because these tests make many calls with one key;
	// TestFleetDispatchIsRateLimited checks that the limit does apply to the route.
	e := setup(t, func(c *Config) { fleetOnCfg(c); c.KeyRateRPS, c.KeyRateBurst = 1000, 1000 })
	f := &dispatchFixture{e: e, k1: e.userKey(-1), k2: e.userKey(-1), phone: newFleetDev(t), laptop: newFleetDev(t),
		tower: newFleetDev(t), nb: newFleetDev(t), other: newFleetDev(t)}
	g := fleetOp(f.phone, nil, fleet.KindAdd, f.phone.pub, "mobile")
	a1 := fleetOp(f.phone, &g, fleet.KindAdd, f.laptop.pub, "work")
	a2 := fleetOp(f.phone, &a1, fleet.KindAdd, f.tower.pub, "home")
	a3 := fleetOp(f.phone, &a2, fleet.KindAdd, f.nb.pub, "work")
	if r := fleetPostOps(e, f.k1, g, a1, a2, a3); r.status != 200 || strings.Join(fleetStatuses(r), ",") != "accepted,accepted,accepted,accepted" {
		t.Fatalf("fleet 1: %d %v", r.status, r.json)
	}
	g2 := fleetOp(f.other, nil, fleet.KindAdd, f.other.pub, "work")
	if r := fleetPostOps(e, f.k2, g2); r.status != 200 {
		t.Fatalf("fleet 2: %d", r.status)
	}
	f.fleet1, f.fleet2 = g.Hash(), g2.Hash()
	node := func(d fleetDev, name string, vram float64, limit int, tps float64) *Node {
		n := &Node{Name: name, VRAMGB: vram, RAMGB: 32, CPUCores: 8, Attached: true, attachPeer: fleet.DeviceID(d.pub),
			Models: []string{"m"}, JobLimit: limit}
		if tps > 0 {
			n.Fit = &fitCard{Models: map[string]fitClaim{"m": {DecodeTPS: tps}}}
		}
		return addTestNode(t, e.gw.Reg, n)
	}
	node(f.laptop, "laptop", 8, 2, 20)
	node(f.tower, "tower", 24, 2, 60)
	node(f.nb, "notebook", 6, 0, 0)
	node(f.other, "someone-elses-rig", 96, 8, 500) // the best machine on the gateway, and not ours
	// A node nobody's fleet lists, and an HTTP node: neither may ever show up.
	addTestNode(t, e.gw.Reg, &Node{Name: "stranger-node", VRAMGB: 48, Attached: true, attachPeer: strings.Repeat("9", 40), Models: []string{"m"}})
	addTestNode(t, e.gw.Reg, &Node{Name: "http-node", VRAMGB: 48, Models: []string{"m"}})
	return f
}

func rowsOf(t *testing.T, r resp, field string) []map[string]any {
	t.Helper()
	list, ok := r.json[field].([]any)
	if !ok {
		t.Fatalf("%s is not a list: %v", field, r.json)
	}
	out := []map[string]any{}
	for _, x := range list {
		out = append(out, x.(map[string]any))
	}
	return out
}

func TestFleetDispatchRanksOnlyMyFleet(t *testing.T) {
	f := newDispatchFixture(t)
	r := f.e.dispatch(f.k1, signedAsk(f.laptop, f.fleet1, nil))
	if r.status != 200 || r.json["object"] != "fleet.dispatch" || r.json["fleet_id"] != f.fleet1 || r.json["read_only"] != true {
		t.Fatalf("dispatch: %d %v", r.status, r.json)
	}
	ranked, out := rowsOf(t, r, "ranked"), rowsOf(t, r, "unavailable")
	names := []string{}
	for _, row := range ranked {
		names = append(names, row["node"].(string))
	}
	// tower: free slot and the higher fit rate; laptop: free slot; notebook: no limit reported, no fit rate.
	if strings.Join(names, ",") != "tower,laptop,notebook" {
		t.Fatalf("order: %v", names)
	}
	if ranked[0]["device_id"] != fleet.DeviceID(f.tower.pub) || ranked[0]["label"] != "home" || ranked[0]["free_slots"] != float64(2) ||
		ranked[0]["decode_tps"] != float64(60) || ranked[0]["fit_source"] != "card" || ranked[0]["path"] != dispatchPathHere ||
		ranked[0]["vram_gb"] != float64(24) || ranked[0]["has_model"] != true || ranked[0]["rank"] != float64(1) {
		t.Fatalf("first row: %v", ranked[0])
	}
	if ranked[2]["free_slots"] != nil {
		t.Fatalf("a node without a job limit must have free_slots null: %v", ranked[2])
	}
	if len(out) != 1 || out[0]["device_id"] != fleet.DeviceID(f.phone.pub) || out[0]["reason"] != dispatchOffline {
		t.Fatalf("unavailable: %v", out)
	}
	if nk, ok := r.json["not_known"].([]any); !ok || len(nk) != len(dispatchNotKnown) {
		t.Fatalf("not_known: %v", r.json["not_known"])
	}
	// SECURITY (CWE-200): nothing of the other fleet, the unlisted node or the HTTP node is in the answer.
	for _, leak := range []string{"someone-elses-rig", "stranger-node", "http-node", fleet.DeviceID(f.other.pub), f.other.pub, f.fleet2,
		strings.Repeat("9", 40), `"decode_tps":500`, `"vram_gb":96`, `"vram_gb":48`} {
		if strings.Contains(r.text, leak) {
			t.Fatalf("the answer leaks %q: %s", leak, r.text)
		}
	}
	// The other person's fleet sees its own machine only, and the same question gives a different, separate answer.
	r2 := f.e.dispatch(f.k2, signedAsk(f.other, f.fleet2, nil))
	if rk := rowsOf(t, r2, "ranked"); r2.status != 200 || len(rk) != 1 || rk[0]["node"] != "someone-elses-rig" || len(rowsOf(t, r2, "unavailable")) != 0 {
		t.Fatalf("fleet 2: %d %v", r2.status, r2.json)
	}
	for _, leak := range []string{"tower", "laptop", "notebook", f.fleet1} {
		if strings.Contains(r2.text, leak) {
			t.Fatalf("fleet 2's answer leaks %q", leak)
		}
	}
}

func TestFleetDispatchFiltersAndLoad(t *testing.T) {
	f := newDispatchFixture(t)
	names := func(r resp) string {
		out := []string{}
		for _, row := range rowsOf(t, r, "ranked") {
			out = append(out, row["node"].(string))
		}
		return strings.Join(out, ",")
	}
	reasons := func(r resp) map[string]string {
		out := map[string]string{}
		for _, row := range rowsOf(t, r, "unavailable") {
			out[row["device_id"].(string)] = row["reason"].(string)
		}
		return out
	}
	// A label keeps other labels out of both lists.
	r := f.e.dispatch(f.k1, signedAsk(f.phone, f.fleet1, func(a *fleet.Ask) { a.Label = "work" }))
	if names(r) != "laptop,notebook" || len(reasons(r)) != 0 {
		t.Fatalf("label work: %s %v", names(r), reasons(r))
	}
	// A memory need and a model the nodes do not have.
	r = f.e.dispatch(f.k1, signedAsk(f.phone, f.fleet1, func(a *fleet.Ask) { a.MinVRAMGB = 16 }))
	if rs := reasons(r); names(r) != "tower" || rs[fleet.DeviceID(f.laptop.pub)] != dispatchVRAMTooSmall {
		t.Fatalf("min_vram_gb: %s %v", names(r), rs)
	}
	r = f.e.dispatch(f.k1, signedAsk(f.phone, f.fleet1, func(a *fleet.Ask) { a.Model = "other:1b" }))
	if rs := reasons(r); names(r) != "" || rs[fleet.DeviceID(f.tower.pub)] != dispatchModelMissing {
		t.Fatalf("unknown model: %s %v", names(r), rs)
	}
	// No model asked: every attached machine is a candidate, ordered by capacity and hardware.
	r = f.e.dispatch(f.k1, signedAsk(f.phone, f.fleet1, func(a *fleet.Ask) { a.Model = "" }))
	if names(r) != "tower,laptop,notebook" {
		t.Fatalf("no model: %s", names(r))
	}
	// Load from the registry: the tower takes two jobs and is busy; the laptop moves up.
	var tower *Node
	f.e.gw.Reg.View(func(v RegView) {
		for _, n := range v.Nodes() {
			if n.Name == "tower" {
				tower = n
			}
		}
	})
	l1, _ := f.e.gw.Reg.Acquire(tower, "m", 1)
	l2, _ := f.e.gw.Reg.Acquire(tower, "m", 1)
	r = f.e.dispatch(f.k1, signedAsk(f.phone, f.fleet1, nil))
	if rs := reasons(r); names(r) != "laptop,notebook" || rs[fleet.DeviceID(f.tower.pub)] != dispatchBusy {
		t.Fatalf("busy tower: %s %v", names(r), rs)
	}
	f.e.gw.Reg.Release(l1, Outcome{})
	f.e.gw.Reg.Release(l2, Outcome{})
	// The node's own upstream report: standby, then one free slot.
	f.e.gw.Reg.SetUpstreamLoad(tower, upstreamLoad{Known: true, Standby: true})
	r = f.e.dispatch(f.k1, signedAsk(f.phone, f.fleet1, nil))
	if reasons(r)[fleet.DeviceID(f.tower.pub)] != dispatchStandby {
		t.Fatalf("standby: %v", reasons(r))
	}
	f.e.gw.Reg.SetUpstreamLoad(tower, upstreamLoad{Known: true, Available: 1})
	r = f.e.dispatch(f.k1, signedAsk(f.phone, f.fleet1, nil))
	if rk := rowsOf(t, r, "ranked"); rk[0]["node"] != "tower" || rk[0]["free_slots"] != float64(1) {
		t.Fatalf("upstream report: %v", rk[0])
	}
	// The dispatch route is read-only: asking did not change any node or the fleet.
	if tower.Inflight != 0 {
		t.Fatalf("asking changed the node: inflight %d", tower.Inflight)
	}
	if d := f.e.call("GET", fleetDevicesRoute, f.k1, nil); len(d.json["data"].([]any)) != 4 {
		t.Fatalf("asking changed the fleet: %v", d.json)
	}
}

func TestFleetDispatchOnlyLiveMembersMayAsk(t *testing.T) {
	f := newDispatchFixture(t)
	e := f.e
	stranger := newFleetDev(t)
	notMember := func(name string, r resp) {
		t.Helper()
		if r.status != 403 || r.json["ranked"] != nil || strings.Contains(r.text, "tower") || strings.Contains(r.text, "someone-elses-rig") {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
	}
	// Signed by a key that is in no fleet, by a member of ANOTHER fleet, and for another fleet's id.
	notMember("stranger", e.dispatch(f.k1, signedAsk(stranger, f.fleet1, nil)))
	notMember("member of fleet 2 asks with key 1", e.dispatch(f.k1, signedAsk(f.other, f.fleet1, nil)))
	notMember("member of fleet 2 names fleet 2 with key 1", e.dispatch(f.k1, signedAsk(f.other, f.fleet2, nil)))
	notMember("member of fleet 1 with key 2", e.dispatch(f.k2, signedAsk(f.laptop, f.fleet1, nil)))
	notMember("member of fleet 1 names fleet 2", e.dispatch(f.k1, signedAsk(f.laptop, f.fleet2, nil)))
	notMember("key without a log", e.dispatch(e.userKey(-1), signedAsk(f.laptop, f.fleet1, nil)))
	// All of them get the very same body: nothing tells a caller which part was wrong (CWE-203).
	a, b := e.dispatch(f.k1, signedAsk(stranger, f.fleet1, nil)), e.dispatch(e.userKey(-1), signedAsk(f.laptop, f.fleet1, nil))
	if a.json["error"] == nil || !reflect.DeepEqual(a.json["error"], b.json["error"]) {
		t.Fatalf("refusals differ: %v / %v", a.json, b.json)
	}
	// No key, a wrong method, the feature off.
	if r := e.call("POST", fleetDispatchRoute, "", Map{"ask": signedAsk(f.laptop, f.fleet1, nil)}); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	if r := e.call("GET", fleetDispatchRoute, f.k1, nil); r.status != 405 {
		t.Fatalf("GET: %d", r.status)
	}
	if off := setup(t, nil); off.call("POST", fleetDispatchRoute, off.userKey(-1), Map{"ask": signedAsk(f.laptop, f.fleet1, nil)}).status != 404 {
		t.Fatal("the route answers while fleet logs are off")
	}
	// A removed device can no longer ask, and its machine leaves the answer.
	if r := e.dispatch(f.k1, signedAsk(f.nb, f.fleet1, nil)); r.status != 200 {
		t.Fatalf("nb before removal: %d", r.status)
	}
	st := e.call("GET", fleetLogRoute, f.k1, nil)
	var ops []fleet.Op
	raw, _ := json.Marshal(st.json["ops"])
	_ = json.Unmarshal(raw, &ops)
	head := ops[len(ops)-1]
	if r := fleetPostOps(e, f.k1, fleetOp(f.phone, &head, fleet.KindRemove, f.nb.pub, "")); r.status != 200 || fleetStatuses(r)[0] != "accepted" {
		t.Fatalf("remove: %v", r.json)
	}
	notMember("removed device", e.dispatch(f.k1, signedAsk(f.nb, f.fleet1, nil)))
	r := e.dispatch(f.k1, signedAsk(f.laptop, f.fleet1, nil))
	if r.status != 200 || strings.Contains(r.text, "notebook") || strings.Contains(r.text, fleet.DeviceID(f.nb.pub)) {
		t.Fatalf("a removed device's machine is still in the answer: %s", r.text)
	}
}

func TestFleetDispatchRefusesReplayStaleForgedAndMalformed(t *testing.T) {
	f := newDispatchFixture(t)
	e := f.e
	// Replay: the same signed ask a second time.
	a := signedAsk(f.laptop, f.fleet1, nil)
	if r := e.dispatch(f.k1, a); r.status != 200 {
		t.Fatalf("first use: %d", r.status)
	}
	if r := e.dispatch(f.k1, a); r.status != 409 || r.json["ranked"] != nil {
		t.Fatalf("replay: %d %s", r.status, r.text)
	}
	// Stale and future asks.
	for _, d := range []time.Duration{-time.Hour, time.Hour} {
		old := signedAsk(f.laptop, f.fleet1, func(a *fleet.Ask) { a.IssuedAt = time.Now().Add(d).Unix() })
		if r := e.dispatch(f.k1, old); r.status != 400 || !strings.Contains(r.text, "bad_time") {
			t.Fatalf("ask at %v: %d %s", d, r.status, r.text)
		}
	}
	// Forged: a field changed after signing, another device's name on a signature, an op signature.
	forged := signedAsk(f.laptop, f.fleet1, nil)
	forged.Model = "other"
	if r := e.dispatch(f.k1, forged); r.status != 400 || !strings.Contains(r.text, "bad_signature") {
		t.Fatalf("changed field: %d %s", r.status, r.text)
	}
	forged = signedAsk(stranger(t), f.fleet1, nil)
	forged.Signer = f.laptop.pub // claims to be the laptop
	if r := e.dispatch(f.k1, forged); r.status != 400 || !strings.Contains(r.text, "bad_signature") {
		t.Fatalf("borrowed name: %d %s", r.status, r.text)
	}
	// Malformed bodies: nothing parses, nothing is echoed.
	evil := `<script>alert(1)</script>`
	for name, body := range map[string]string{
		"empty":             ``,
		"not json":          `ask`,
		"no ask":            `{}`,
		"null ask":          `{"ask":null}`,
		"unknown field":     `{"ask":{"v":1},"start":true}`,
		"unknown ask field": `{"ask":{"v":1,"what":"dispatch","host":"10.0.0.5"}}`,
		"two objects":       `{"ask":{"v":1}}{"ask":{"v":1}}`,
		"array":             `[{"ask":{}}]`,
		"hostile model":     `{"ask":{"v":1,"what":"dispatch","fleet":"` + f.fleet1 + `","signer":"` + f.laptop.pub + `","model":"` + evil + `","issued_at":1,"nonce":"00","sig":"00"}}`,
		"wrong types":       `{"ask":{"v":"1","what":5}}`,
		"oversized":         `{"ask":{"v":1,"model":"` + strings.Repeat("m", 8<<10) + `"}}`,
	} {
		r := e.callRaw("POST", fleetDispatchRoute, []byte(body), "Authorization", "Bearer "+f.k1, "Content-Type", "application/json")
		if r.status != 400 && r.status != 413 {
			t.Errorf("%s: status %d %s", name, r.status, r.text)
		}
		if strings.Contains(r.text, "script") || strings.Contains(r.text, "tower") {
			t.Errorf("%s: the answer echoes input or leaks a machine: %s", name, r.text)
		}
	}
}

func stranger(t *testing.T) fleetDev { return newFleetDev(t) }

// The route is behind the same per-key rate limit as every other route (CWE-770): a key cannot use it to make the
// gateway verify signatures without bound.
func TestFleetDispatchIsRateLimited(t *testing.T) {
	e := setup(t, func(c *Config) { fleetOnCfg(c); c.KeyRateRPS, c.KeyRateBurst = 0.01, 2 })
	k, d := e.userKey(-1), newFleetDev(t)
	g := fleetOp(d, nil, fleet.KindAdd, d.pub, "work")
	if r := fleetPostOps(e, k, g); r.status != 200 {
		t.Fatalf("genesis: %d", r.status)
	}
	if r := e.dispatch(k, signedAsk(d, g.Hash(), nil)); r.status != 200 {
		t.Fatalf("first ask: %d %s", r.status, r.text)
	}
	if r := e.dispatch(k, signedAsk(d, g.Hash(), nil)); r.status != 429 {
		t.Fatalf("over the limit: %d %s", r.status, r.text)
	}
}

func TestFleetAskNonceTableIsBoundedAndFailsClosed(t *testing.T) {
	d := newFleetDev(t)
	book := &fleetAsks{seen: map[string]int64{}}
	now := time.Now()
	for i := 0; i < fleetAskMaxNonces; i++ {
		a := signedAsk(d, strings.Repeat("ab", 32), nil)
		if got := book.use(a, now); got != "" {
			t.Fatalf("ask %d: %q", i, got)
		}
	}
	a := signedAsk(d, strings.Repeat("ab", 32), nil)
	if got := book.use(a, now); got != "full" {
		t.Fatalf("a full table must refuse, got %q", got)
	}
	if len(book.seen) != fleetAskMaxNonces {
		t.Fatalf("table grew to %d", len(book.seen))
	}
	// Later the old nonces are forgotten and there is room again; a fresh nonce is then accepted once.
	later := now.Add(3 * fleet.AskWindow)
	b := signedAsk(d, strings.Repeat("ab", 32), func(x *fleet.Ask) { x.IssuedAt = later.Unix() })
	if got := book.use(b, later); got != "" {
		t.Fatalf("after the window: %q", got)
	}
	if got := book.use(b, later); got != "replay" {
		t.Fatalf("second use: %q", got)
	}
	if len(book.seen) != 1 {
		t.Fatalf("expired nonces were kept: %d", len(book.seen))
	}
}
