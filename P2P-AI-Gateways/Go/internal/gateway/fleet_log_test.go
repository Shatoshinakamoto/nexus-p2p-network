package gateway

// fleet_log_test.go — tests for SHP-N1 (fleet_log.go): off by default, user key required, a key sees only its own
// log (CWE-639), forged / unknown-field / oversized bodies refused, removals win through the carrier and a removed
// device signs nothing new, label filter allow-listed, GATEWAY_FLEET_LOG=bound needs a contributor-bound genesis.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/fleet"
)

func fleetOnCfg(c *Config) { c.Fabric = defaultFabric(); c.Fabric.FleetLog = "on" }

type fleetDev struct {
	priv ed25519.PrivateKey
	pub  string
}

func newFleetDev(t *testing.T) fleetDev {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return fleetDev{priv, hex.EncodeToString(pub)}
}

func fleetOp(d fleetDev, parent *fleet.Op, kind, device, label string) fleet.Op {
	o := fleet.Op{V: fleet.Version, Kind: kind, Device: device, Label: label, IssuedAt: time.Now().Unix(),
		Prev: strings.Repeat("0", 64)}
	if parent != nil {
		o.Seq, o.Prev = parent.Seq+1, parent.Hash()
	}
	return fleet.Sign(o, d.priv)
}

func fleetPostOps(e *env, key string, ops ...fleet.Op) resp {
	return e.call("POST", fleetLogRoute, key, Map{"ops": ops})
}

func fleetStatuses(r resp) []string {
	out := []string{}
	for _, x := range r.json["results"].([]any) {
		m := x.(map[string]any)
		s := m["status"].(string)
		if reason, has := m["reason"].(string); has {
			s += ":" + reason
		}
		out = append(out, s)
	}
	return out
}

func TestFleetLogOffByDefaultAndNeedsKey(t *testing.T) {
	off := setup(t, nil)
	if r := off.call("GET", fleetLogRoute, off.userKey(-1), nil); r.status != 404 {
		t.Fatalf("off: %d", r.status)
	}
	e := setup(t, fleetOnCfg)
	if r := e.call("GET", fleetDevicesRoute, "", nil); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	if r := e.call("PUT", fleetLogRoute, e.userKey(-1), nil); r.status != 405 {
		t.Fatalf("method: %d", r.status)
	}
}

func TestFleetLogOwnLogOnlyAndRemovalsWin(t *testing.T) {
	e := setup(t, fleetOnCfg)
	k1, k2 := e.userKey(-1), e.userKey(-1)
	phone, laptop, evil := newFleetDev(t), newFleetDev(t), newFleetDev(t)
	g := fleetOp(phone, nil, fleet.KindAdd, phone.pub, "personal")
	al := fleetOp(phone, &g, fleet.KindAdd, laptop.pub, "work")
	// Out of order on purpose: the carrier sorts by parent.
	r := fleetPostOps(e, k1, al, g)
	if r.status != 200 || r.json["added"].(float64) != 2 {
		t.Fatalf("post: %d %s", r.status, r.text)
	}
	// k2 sees nothing of k1's fleet (CWE-639).
	if r := e.call("GET", fleetDevicesRoute, k2, nil); r.status != 200 || len(r.json["data"].([]any)) != 0 ||
		r.json["fleet_id"] != "" {
		t.Fatalf("other key: %d %s", r.status, r.text)
	}
	// Label filter.
	r = e.call("GET", fleetDevicesRoute+"?label=work", k1, nil)
	if d := r.json["data"].([]any); len(d) != 1 || d[0].(map[string]any)["device"] != laptop.pub {
		t.Fatalf("label filter: %s", r.text)
	}
	if r := e.call("GET", fleetDevicesRoute+"?label=%0Aevil", k1, nil); r.status != 400 {
		t.Fatalf("bad label filter: %d", r.status)
	}
	// The stolen laptop adds a device; the phone removes the laptop on the older head (a fork).
	stolen := fleetOp(laptop, &al, fleet.KindAdd, evil.pub, "work")
	rm := fleetOp(phone, &al, fleet.KindRemove, laptop.pub, "")
	if r := fleetPostOps(e, k1, stolen); r.status != 200 || r.json["added"].(float64) != 1 {
		t.Fatalf("stolen add: %s", r.text)
	}
	r = fleetPostOps(e, k1, rm)
	st := r.json["state"].(map[string]any)
	if m := st["members"].([]any); len(m) != 1 || m[0].(map[string]any)["device"] != phone.pub {
		t.Fatalf("removal must win: %s", r.text)
	}
	// A removed device signs nothing new here, even on its own branch.
	more := fleetOp(evil, &stolen, fleet.KindLabel, evil.pub, "home")
	late := fleetOp(laptop, &stolen, fleet.KindLabel, laptop.pub, "home")
	r = fleetPostOps(e, k1, late, more)
	if got := fleetStatuses(r); got[0] != "rejected:signer_removed" {
		t.Fatalf("removed signer: %v", got)
	}
	// The device only the stolen laptop added may still append on its own branch (it is stored), but the op is
	// void: it never makes that device, or anything it signs, a member.
	if m := r.json["state"].(map[string]any)["members"].([]any); len(m) != 1 {
		t.Fatalf("void branch took effect: %s", r.text)
	}
	// Forged op and a replay.
	forged := fleetOp(evil, &rm, fleet.KindAdd, evil.pub, "")
	forged.Signer = phone.pub
	got := fleetStatuses(fleetPostOps(e, k1, forged, g))
	if got[0] != "rejected:bad_signature" || got[1] != "duplicate" {
		t.Fatalf("forged/replay: %v", got)
	}
	// GET returns every op, parents first, and the same state.
	r = e.call("GET", fleetLogRoute, k1, nil)
	if ops := r.json["ops"].([]any); len(ops) != 5 || ops[0].(map[string]any)["seq"].(float64) != 0 {
		t.Fatalf("log: %s", r.text)
	}
	// removes=1 gives the removal and the ops it stands on (genesis, add laptop), not the thief's branch; the
	// answer verifies on its own. Any other query is refused.
	r = e.call("GET", fleetLogRoute+"?removes=1", k1, nil)
	if ops := r.json["ops"].([]any); r.status != 200 || len(ops) != 3 || ops[2].(map[string]any)["op"] != "remove" {
		t.Fatalf("removes first: %d %s", r.status, r.text)
	}
	for _, q := range []string{"?removes=0", "?removes=1&removes=1", "?x=1", "?removes=1&x=1", "?removes="} {
		if r := e.call("GET", fleetLogRoute+q, k1, nil); r.status != 400 {
			t.Fatalf("query %s: %d", q, r.status)
		}
	}
	// k2 starting its own fleet with the same genesis op is a separate copy (its own key, its own log).
	if r := fleetPostOps(e, k2, g); r.json["added"].(float64) != 1 {
		t.Fatalf("k2 genesis: %s", r.text)
	}
	// Delete drops only k1's copy.
	if r := e.call("DELETE", fleetLogRoute, k1, nil); r.status != 200 {
		t.Fatalf("delete: %d", r.status)
	}
	if r := e.call("DELETE", fleetLogRoute, k1, nil); r.status != 404 {
		t.Fatalf("delete twice: %d", r.status)
	}
	if r := e.call("GET", fleetDevicesRoute, k2, nil); len(r.json["data"].([]any)) != 1 {
		t.Fatalf("k2 after k1 delete: %s", r.text)
	}
}

func TestFleetLogStrictBody(t *testing.T) {
	e := setup(t, fleetOnCfg)
	k := e.userKey(-1)
	d := newFleetDev(t)
	g := fleetOp(d, nil, fleet.KindAdd, d.pub, "")
	cases := []any{
		Map{},
		Map{"ops": []any{}},
		Map{"ops": []fleet.Op{g}, "account": "someone-else"},
		Map{"ops": []Map{{"v": 1, "seq": 0, "prev": g.Prev, "op": "add", "device": d.pub, "issued_at": g.IssuedAt,
			"signer": d.pub, "sig": g.Sig, "admin": true}}},
	}
	for i, c := range cases {
		if r := e.call("POST", fleetLogRoute, k, c); r.status != 400 {
			t.Fatalf("case %d: %d %s", i, r.status, r.text)
		}
	}
	big := make([]fleet.Op, fleet.MaxBatch+1)
	for i := range big {
		big[i] = g
	}
	if r := fleetPostOps(e, k, big...); r.status != 400 && r.status != 413 {
		t.Fatalf("too many ops: %d", r.status)
	}
}

func TestFleetLogBoundGenesis(t *testing.T) {
	e := setup(t, func(c *Config) { fleetOnCfg(c); c.Fabric.FleetLog = "bound" })
	k := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "acct"})
	key, keyID := k.json["key"].(string), k.json["id"].(string)
	d := newFleetDev(t)
	g := fleetOp(d, nil, fleet.KindAdd, d.pub, "")
	// No contributor accounts: fail closed.
	if r := fleetPostOps(e, key, g); r.status != 503 {
		t.Fatalf("bound without contributor accounts: %d %s", r.status, r.text)
	}
	e.gw.contrib = newContribStore("")
	if got := fleetStatuses(fleetPostOps(e, key, g)); got[0] != "rejected:genesis_not_bound" {
		t.Fatalf("unbound genesis: %v", got)
	}
	// Bound to another account: still refused.
	if _, err := e.gw.contrib.bind(contribBinding{PeerID: fleet.DeviceID(d.pub), KeyID: "someone", BoundAt: 1}, 8); err != nil {
		t.Fatal(err)
	}
	if got := fleetStatuses(fleetPostOps(e, key, g)); got[0] != "rejected:genesis_not_bound" {
		t.Fatalf("foreign-bound genesis: %v", got)
	}
	d2 := newFleetDev(t)
	g2 := fleetOp(d2, nil, fleet.KindAdd, d2.pub, "")
	if _, err := e.gw.contrib.bind(contribBinding{PeerID: fleet.DeviceID(d2.pub), KeyID: keyID, BoundAt: 1}, 8); err != nil {
		t.Fatal(err)
	}
	if got := fleetStatuses(fleetPostOps(e, key, g2)); got[0] != "accepted" {
		t.Fatalf("bound genesis: %v", got)
	}
}

func TestFleetLogConfigValidation(t *testing.T) {
	f := defaultFabric()
	f.FleetLog = "maybe"
	if f.validate() == nil {
		t.Fatal("unknown GATEWAY_FLEET_LOG must fail start-up")
	}
	for _, v := range []string{"off", "on", "bound"} {
		f.FleetLog = v
		if err := f.validate(); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
	}
}
