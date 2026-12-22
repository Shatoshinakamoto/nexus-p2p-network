// embodiedscope_test.go — tests of the remote-hands scope grammar (embodiedscope.go, EMB-43/47, ENW-6/12).
//
// Covers: a signed scope round-trips and is admitted only when the owner's policy offers the capability, apps and
// sandbox (deny by default, NIST AC-3/AC-6); refusals for another node, unknown capability/intent/sandbox, an
// "irreversible" limit, too-long validity, a robot without envelope or outside the owner's envelope (CWE-20);
// tampered scopes and wrong keys (CWE-347), non-canonical text (CWE-436); the step checker refusing intents, apps,
// handles, reversibility over the limit, unclassified/irreversible steps and budget overrun; leases lapsing (dead-man
// stop) and never renewing past the end; revocation lists: signed by the pinned master only, applied at admit and
// mid-session, and a required-but-stale list failing closed (CWE-636); Session.Alive, the check a watcher uses
// between two steps, agreeing with Check on lease and scope end and spending nothing from the step budget.
package embodiedscope

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func keys() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return pub, priv
}

func base(node string) Scope {
	return Scope{V: 1, ID: "sc_" + strings.Repeat("ab", 16), Node: node, Capability: "desktop.app",
		Apps: []string{"excel"}, Intents: []string{"navigate", "click", "type_handle", "edit_document"},
		MaxReversible: Compensable, Sandbox: "vm", MaxSteps: 3, LeaseS: 60,
		IssuedAt: t0.UnixMilli(), NotAfter: t0.Add(10 * time.Minute).UnixMilli(),
		VaultHandles: []string{"vault:address.home.street"}, RequesterNonce: strings.Repeat("0f", 16)}
}

func policy(node string) Policy {
	return Policy{Node: node, Offers: map[string]Offer{
		"desktop.app": {Apps: []string{"excel", "notepad"}, Sandboxes: []string{"vm"}},
		"robot.move":  {Apps: []string{"arm1"}, Sandboxes: []string{"device_envelope"}, Envelope: &Envelope{MaxSpeedMMS: 100, MaxForceN: 20, Zone: "bench"}},
	}}
}

func signedRaw(t *testing.T, s Scope, priv ed25519.PrivateKey) []byte {
	t.Helper()
	w, err := Sign(s, priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	b, _ := json.Marshal(w)
	return b
}

func TestAdmitAndSteps(t *testing.T) {
	npub, _ := keys()
	node := hex.EncodeToString(npub)
	_, rpriv := keys()
	s, err := Parse(signedRaw(t, base(node), rpriv))
	if err != nil {
		t.Fatal(err)
	}
	// Zero policy accepts nothing.
	if _, err := Admit(s, Policy{Node: node}, nil, t0); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("zero policy: %v", err)
	}
	ss, err := Admit(s, policy(node), nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	ok := Step{Intent: "click", App: "excel", Reversibility: Undoable}
	steps := []struct {
		st   Step
		want error
	}{
		{Step{Intent: "delete", App: "excel", Reversibility: Undoable}, ErrIntent},
		{Step{Intent: "click", App: "outlook", Reversibility: Undoable}, ErrAppNotAllowed},
		{Step{Intent: "click", App: "excel", Reversibility: Irreversible}, ErrIrreversible},
		{Step{Intent: "click", App: "excel", Reversibility: ""}, ErrIrreversible},
		{Step{Intent: "type_handle", App: "excel", Reversibility: Undoable, Handles: []string{"vault:card.number"}}, ErrHandle},
		{Step{Intent: "type_handle", App: "excel", Reversibility: Undoable, Handles: []string{"vault:address.home.street"}}, nil},
		{Step{Intent: "edit_document", App: "excel", Reversibility: Compensable}, nil},
		{ok, nil},
		{ok, ErrBudget},
	}
	for i, c := range steps {
		if err := ss.Check(c.st, t0.Add(time.Second)); !errors.Is(err, c.want) {
			t.Errorf("step %d: want %v, got %v", i, c.want, err)
		}
	}
}

func TestUndoableLimitAndLease(t *testing.T) {
	npub, _ := keys()
	node := hex.EncodeToString(npub)
	_, rpriv := keys()
	sc := base(node)
	sc.MaxReversible, sc.MaxSteps = Undoable, 50
	s, _ := Parse(signedRaw(t, sc, rpriv))
	ss, err := Admit(s, policy(node), nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.Check(Step{Intent: "click", App: "excel", Reversibility: Compensable}, t0); !errors.Is(err, ErrReversibility) {
		t.Fatalf("compensable over an undoable limit: %v", err)
	}
	// Heartbeats keep it alive; a missed one stops it for good.
	if err := ss.Renew(t0.Add(50 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := ss.Check(Step{Intent: "click", App: "excel", Reversibility: Undoable}, t0.Add(100*time.Second)); err != nil {
		t.Fatalf("renewed lease: %v", err)
	}
	if err := ss.Check(Step{Intent: "click", App: "excel", Reversibility: Undoable}, t0.Add(111*time.Second)); !errors.Is(err, ErrLease) {
		t.Fatalf("lapsed lease must stop: %v", err)
	}
	if err := ss.Renew(t0.Add(112 * time.Second)); !errors.Is(err, ErrLease) || !ss.Stopped() {
		t.Fatal("a lapsed lease cannot be renewed")
	}
	// Renewals never pass the scope's end.
	s2, _ := Parse(signedRaw(t, sc, rpriv))
	ss2, _ := Admit(s2, policy(node), nil, t0.Add(9*time.Minute+30*time.Second))
	ss2.Renew(t0.Add(9*time.Minute + 50*time.Second))
	if err := ss2.Check(Step{Intent: "click", App: "excel", Reversibility: Undoable}, t0.Add(10*time.Minute)); err == nil {
		t.Fatal("no step at or after not_after")
	}
}

// TestSessionAlive: Alive is the time half of Check. It says the same as Check about a lapsed lease and an ended
// scope, ends the session for good like Check does, and takes nothing from the step budget, so watching a session
// between its steps can never use it up or keep it alive.
func TestSessionAlive(t *testing.T) {
	npub, _ := keys()
	node := hex.EncodeToString(npub)
	_, rpriv := keys()
	sc := base(node)
	sc.MaxReversible, sc.MaxSteps = Undoable, 2
	lease := time.Duration(sc.LeaseS) * time.Second
	click := Step{Intent: "click", App: "excel", Reversibility: Undoable}
	admit := func(at time.Time) *Session {
		t.Helper()
		s, err := Parse(signedRaw(t, sc, rpriv))
		if err != nil {
			t.Fatal(err)
		}
		ss, err := Admit(s, policy(node), nil, at)
		if err != nil {
			t.Fatal(err)
		}
		return ss
	}

	// Alive spends no step: after any number of looks both steps of the budget are still there.
	ss := admit(t0)
	for i := 0; i < 100; i++ {
		if err := ss.Alive(t0.Add(time.Second)); err != nil {
			t.Fatalf("live session: %v", err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := ss.Check(click, t0.Add(time.Second)); err != nil {
			t.Fatalf("step %d after watching: %v", i, err)
		}
	}
	if err := ss.Check(click, t0.Add(time.Second)); !errors.Is(err, ErrBudget) {
		t.Fatalf("the budget is two steps: %v", err)
	}
	// A spent budget is not a dead session: Alive is about time only.
	if err := ss.Alive(t0.Add(2 * time.Second)); err != nil || ss.Stopped() {
		t.Fatalf("a spent budget does not stop the session: %v", err)
	}

	// SECURITY: Alive does not renew. At the end of the lease it says ErrLease, exactly where Check does, and the
	// session is over for good: neither a later heartbeat nor a step brings it back (dead-man stop).
	ss = admit(t0)
	if err := ss.Alive(t0.Add(lease - time.Millisecond)); err != nil {
		t.Fatalf("inside the lease: %v", err)
	}
	if err := ss.Alive(t0.Add(lease)); !errors.Is(err, ErrLease) || !ss.Stopped() {
		t.Fatalf("at the end of the lease: %v", err)
	}
	if err := ss.Renew(t0.Add(time.Second)); !errors.Is(err, ErrLease) {
		t.Fatalf("a session Alive ended cannot be renewed: %v", err)
	}
	if err := ss.Check(click, t0.Add(time.Second)); !errors.Is(err, ErrLease) {
		t.Fatalf("a session Alive ended takes no step: %v", err)
	}

	// The scope's end: heartbeats keep the lease, the scope still ends, and Alive says so like Check.
	end := time.UnixMilli(sc.NotAfter)
	ss = admit(end.Add(-30 * time.Second))
	if err := ss.Renew(end.Add(-10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := ss.Alive(end.Add(-time.Millisecond)); err != nil {
		t.Fatalf("just before the scope's end: %v", err)
	}
	if err := ss.Alive(end); err == nil || !ss.Stopped() {
		t.Fatal("no session at or after not_after")
	}

	// A revoked session is not alive.
	ss = admit(t0)
	ss.stopped = true
	if err := ss.Alive(t0); !errors.Is(err, ErrLease) {
		t.Fatalf("a stopped session: %v", err)
	}
}

func TestShapeRefusals(t *testing.T) {
	npub, _ := keys()
	node := hex.EncodeToString(npub)
	_, rpriv := keys()
	muts := map[string]func(s *Scope){
		"irreversible limit": func(s *Scope) { s.MaxReversible = Irreversible },
		"unknown capability": func(s *Scope) { s.Capability = "bank.pay" },
		"unknown intent":     func(s *Scope) { s.Intents = []string{"pay"} },
		"no sandbox":         func(s *Scope) { s.Sandbox = "none" },
		"too long":           func(s *Scope) { s.NotAfter = s.IssuedAt + int64(31*time.Minute/time.Millisecond) },
		"bad handle":         func(s *Scope) { s.VaultHandles = []string{"4111 1111 1111 1111"} },
		"bad app":            func(s *Scope) { s.Apps = []string{"ex cel"} },
		"robot no envelope":  func(s *Scope) { s.Capability, s.Sandbox = "robot.move", "device_envelope" },
		"envelope elsewhere": func(s *Scope) { s.Envelope = &Envelope{MaxSpeedMMS: 10, MaxForceN: 5, Zone: "z"} },
		"budget zero":        func(s *Scope) { s.MaxSteps = 0 },
	}
	for name, f := range muts {
		sc := base(node)
		f(&sc)
		if _, err := Sign(sc, rpriv); !errors.Is(err, ErrBad) {
			t.Errorf("%s: want ErrBad, got %v", name, err)
		}
	}
}

func TestTamperAndNodeChecks(t *testing.T) {
	npub, _ := keys()
	node := hex.EncodeToString(npub)
	_, rpriv := keys()
	raw := signedRaw(t, base(node), rpriv)
	var w Signed
	json.Unmarshal(raw, &w)
	w.Scope = strings.Replace(w.Scope, `"max_steps":3`, `"max_steps":200`, 1)
	b, _ := json.Marshal(w)
	if _, err := Parse(b); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered: %v", err)
	}
	json.Unmarshal(raw, &w)
	w.Scope = strings.Replace(w.Scope, `{"v":1`, `{"v":1 `, 1)
	b, _ = json.Marshal(w)
	if _, err := Parse(b); !errors.Is(err, ErrBad) {
		t.Fatalf("non-canonical: %v", err)
	}
	s, _ := Parse(raw)
	other, _ := keys()
	if _, err := Admit(s, policy(hex.EncodeToString(other)), nil, t0); !errors.Is(err, ErrNotForThisNode) {
		t.Fatalf("other node: %v", err)
	}
	p := policy(node)
	p.Requesters = []string{hex.EncodeToString(other)}
	if _, err := Admit(s, p, nil, t0); !errors.Is(err, ErrRequester) {
		t.Fatalf("requester list: %v", err)
	}
	if _, err := Admit(s, policy(node), nil, t0.Add(11*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := Admit(s, policy(node), nil, t0.Add(-5*time.Minute)); !errors.Is(err, ErrNotYet) {
		t.Fatalf("not yet: %v", err)
	}
	sc := base(node)
	sc.Apps = []string{"outlook"}
	s2, _ := Parse(signedRaw(t, sc, rpriv))
	if _, err := Admit(s2, policy(node), nil, t0); !errors.Is(err, ErrAppNotAllowed) {
		t.Fatalf("app outside offer: %v", err)
	}
}

func TestRobotEnvelope(t *testing.T) {
	npub, _ := keys()
	node := hex.EncodeToString(npub)
	_, rpriv := keys()
	sc := base(node)
	sc.Capability, sc.Sandbox, sc.Apps, sc.Intents = "robot.move", "device_envelope", []string{"arm1"}, []string{"move_robot"}
	sc.Envelope = &Envelope{MaxSpeedMMS: 150, MaxForceN: 10, Zone: "bench"}
	s, _ := Parse(signedRaw(t, sc, rpriv))
	if _, err := Admit(s, policy(node), nil, t0); !errors.Is(err, ErrSandbox) {
		t.Fatalf("faster than the owner's envelope: %v", err)
	}
	sc.Envelope.MaxSpeedMMS = 80
	s, _ = Parse(signedRaw(t, sc, rpriv))
	if _, err := Admit(s, policy(node), nil, t0); err != nil {
		t.Fatalf("inside the envelope: %v", err)
	}
}

func TestRevocations(t *testing.T) {
	npub, _ := keys()
	node := hex.EncodeToString(npub)
	rpub, rpriv := keys()
	mpub, mpriv := keys()
	master := []string{hex.EncodeToString(mpub)}
	s, _ := Parse(signedRaw(t, base(node), rpriv))
	p := policy(node)
	p.RequireRevocations = true
	if _, err := Admit(s, p, nil, t0); !errors.Is(err, ErrRevocations) {
		t.Fatalf("required list missing: %v", err)
	}
	empty, _ := SignRevocations(t0, nil, nil, mpriv)
	rev, err := ParseRevocations(empty, master, t0)
	if err != nil {
		t.Fatal(err)
	}
	p.RevocationsMaxAge = time.Minute
	if _, err := Admit(s, p, rev, t0.Add(2*time.Minute)); !errors.Is(err, ErrRevocations) {
		t.Fatalf("stale list: %v", err)
	}
	p.RevocationsMaxAge = 0
	ss, err := Admit(s, p, rev, t0)
	if err != nil {
		t.Fatal(err)
	}
	// Mid-session revocation of the requester's key stops it.
	byKey, _ := SignRevocations(t0, nil, []string{hex.EncodeToString(rpub)}, mpriv)
	rev2, _ := ParseRevocations(byKey, master, t0)
	ss.Revoke(rev2)
	if err := ss.Check(Step{Intent: "click", App: "excel", Reversibility: Undoable}, t0); !errors.Is(err, ErrLease) {
		t.Fatalf("revoked session must stop: %v", err)
	}
	byScope, _ := SignRevocations(t0, []string{s.ID}, nil, mpriv)
	rev3, _ := ParseRevocations(byScope, master, t0)
	if _, err := Admit(s, p, rev3, t0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked scope: %v", err)
	}
	// Only the pinned master signs lists.
	_, fake := keys()
	forged, _ := SignRevocations(t0, nil, nil, fake)
	if _, err := ParseRevocations(forged, master, t0); !errors.Is(err, ErrSignature) {
		t.Fatalf("forged list: %v", err)
	}
	future, _ := SignRevocations(t0.Add(time.Hour), nil, nil, mpriv)
	if _, err := ParseRevocations(future, master, t0); !errors.Is(err, ErrBad) {
		t.Fatalf("future list: %v", err)
	}
}

// TestMasterVector checks the list the P2P-AI-Private master signs (testdata/embodied-revocations-vector.json, written
// by master/registry/tests/embodied_revocations.test.ts) byte for byte.
func TestMasterVector(t *testing.T) {
	b, err := os.ReadFile("testdata/embodied-revocations-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PublicKey    string          `json:"public_key"`
		NowMS        int64           `json:"now_ms"`
		ScopeRevoked string          `json:"scope_revoked"`
		KeyRevoked   string          `json:"key_revoked"`
		Doc          json.RawMessage `json:"doc"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	r, err := ParseRevocations(v.Doc, []string{v.PublicKey}, time.UnixMilli(v.NowMS))
	if err != nil {
		t.Fatalf("master vector refused: %v", err)
	}
	if !r.scopes[v.ScopeRevoked] || !r.keys[v.KeyRevoked] || r.IssuedAt.UnixMilli() != v.NowMS {
		t.Fatalf("master vector content: %+v", r)
	}
	if _, err := ParseRevocations(v.Doc, []string{strings.Repeat("00", 32)}, time.UnixMilli(v.NowMS)); err == nil {
		t.Fatal("unpinned master key must be refused")
	}
}
