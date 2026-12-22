package node

// fleet_keep_test.go -- this node keeping its fleet log against in-process carriers (SHP-N1): a gateway-like carrier
// that holds a real fleet.Log and can withhold, forge, cut or swap what it answers, and the node's own loopback
// carrier (fleet_peer.go) for the exchange between two machines with no gateway. All keys are made in the tests.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

const keepTestKey = "p2p-keep-test-key-0123456789"

type keepDev struct {
	priv ed25519.PrivateKey
	pub  string
}

func newKeepDev(t *testing.T) keepDev {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keepDev{priv, hex.EncodeToString(pub)}
}

func keepOp(signer keepDev, parent *fleet.Op, kind, device, label string) fleet.Op {
	o := fleet.Op{V: fleet.Version, Kind: kind, Device: device, Label: label, IssuedAt: time.Now().Unix(), Prev: strings.Repeat("0", 64)}
	if parent != nil {
		o.Seq, o.Prev = parent.Seq+1, parent.Hash()
	}
	return fleet.Sign(o, signer.priv)
}

// testCarrier is a gateway-like carrier. answer, when set, replaces the ops of a GET (the hostile carrier).
type testCarrier struct {
	mu     sync.Mutex
	log    *fleet.Log
	gets   []string     // "all" or "removes", in order
	posted [][]fleet.Op // every POST batch, in order
	answer func(removes bool, ops []fleet.Op) any
	raw    func(removes bool) []byte // when set, the whole GET body
}

func (c *testCarrier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+keepTestKey || r.URL.Path != "/v1/fleet/log" {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"\u001b[31m evil text"}}`))
		return
	}
	switch r.Method {
	case "GET":
		removes := r.URL.Query().Get("removes") == "1"
		c.gets = append(c.gets, map[bool]string{true: "removes", false: "all"}[removes])
		if c.raw != nil {
			_, _ = w.Write(c.raw(removes))
			return
		}
		ops := c.log.Ops()
		if removes {
			ops = c.log.RemovalOps()
		}
		var body any = map[string]any{"object": "fleet.log", "fleet_id": "claimed-by-carrier", "ops": ops, "state": map[string]any{"locked": true}}
		if c.answer != nil {
			body = c.answer(removes, ops)
		}
		_ = json.NewEncoder(w).Encode(body)
	case "POST":
		var body struct {
			Ops []fleet.Op `json:"ops"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		c.posted = append(c.posted, body.Ops)
		_ = json.NewEncoder(w).Encode(map[string]any{"results": c.log.AddBatch(body.Ops, time.Now(), nil)})
	}
}

func (c *testCarrier) add(t *testing.T, ops ...fleet.Op) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range ops {
		if _, err := c.log.Add(o, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
}

func keepCarrier(t *testing.T, url, key string) *FleetCarrier {
	t.Helper()
	c, err := NewFleetCarrier(Config{}, url, key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func keepKeeper(t *testing.T, pin string) *fleet.Keeper {
	t.Helper()
	k, err := fleet.NewKeeper(filepath.Join(t.TempDir(), "fleet.json"), pin)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// keepSync runs one round and returns the report and the audit lines.
func keepSync(t *testing.T, k *fleet.Keeper, c FleetLogCarrier) (FleetSyncReport, []string) {
	t.Helper()
	var lines []string
	rep, err := FleetSync(context.Background(), k, c, time.Now(), func(s string) { lines = append(lines, s) })
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	for _, s := range lines {
		// SECURITY: audit lines are fixed words, ids and counts; never the carrier's text or anything unprintable.
		if !regexpAudit.MatchString(s) {
			t.Fatalf("audit line outside its form: %q", s)
		}
	}
	return rep, lines
}

func hasLine(lines []string, part string) bool {
	for _, s := range lines {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

func isLive(st fleet.State, pub string) bool {
	for _, m := range st.Members {
		if m.Device == pub {
			return true
		}
	}
	return false
}

type keepStory struct {
	phone, laptop, tablet, watch keepDev
	g, al, at, rm, lab, aw       fleet.Op
}

func newKeepStory(t *testing.T) keepStory {
	s := keepStory{phone: newKeepDev(t), laptop: newKeepDev(t), tablet: newKeepDev(t), watch: newKeepDev(t)}
	s.g = keepOp(s.phone, nil, fleet.KindAdd, s.phone.pub, "mobile")
	s.al = keepOp(s.phone, &s.g, fleet.KindAdd, s.laptop.pub, "work")
	s.at = keepOp(s.phone, &s.al, fleet.KindAdd, s.tablet.pub, "home")
	s.rm = keepOp(s.phone, &s.at, fleet.KindRemove, s.laptop.pub, "")
	s.lab = keepOp(s.tablet, &s.rm, fleet.KindLabel, s.tablet.pub, "lab")
	s.aw = keepOp(s.phone, &s.lab, fleet.KindAdd, s.watch.pub, "personal")
	return s
}

func TestFleetSyncCatchUpAfterOffline(t *testing.T) {
	s := newKeepStory(t)
	c := &testCarrier{log: fleet.New()}
	srv := httptest.NewServer(c)
	defer srv.Close()
	car := keepCarrier(t, srv.URL, keepTestKey)
	c.add(t, s.g, s.al)
	k := keepKeeper(t, s.g.Hash())
	if rep, _ := keepSync(t, k, car); rep.Pulled != 2 || rep.Refused != "" || rep.FleetID != s.g.Hash() || len(rep.State.Members) != 2 {
		t.Fatalf("first sync: %+v", rep)
	}
	// The tablet is offline while the phone adds it, removes the laptop and goes on.
	c.add(t, s.at, s.rm, s.lab, s.aw)
	c.gets = nil
	rep, lines := keepSync(t, k, car)
	if rep.Pulled != 4 || rep.Pushed != 0 || rep.Behind != 0 || rep.Refused != "" {
		t.Fatalf("catch-up: %+v", rep)
	}
	if isLive(rep.State, s.laptop.pub) || !isLive(rep.State, s.watch.pub) || rep.State.HeadSeq != 5 {
		t.Fatalf("state: %+v", rep.State)
	}
	// Removals are fetched first, and the removal is on record with the device id.
	if len(c.gets) != 2 || c.gets[0] != "removes" || c.gets[1] != "all" {
		t.Fatalf("fetch order: %v", c.gets)
	}
	if !hasLine(lines, FleetAuditRemoved+" device="+fleet.DeviceID(s.laptop.pub)) || !hasLine(lines, FleetAuditSynced+" pulled=4 pushed=0") {
		t.Fatalf("audit: %v", lines)
	}
	// The carrier's own claims (fleet id, locked) were ignored.
	if rep.State.Locked || rep.FleetID == "claimed-by-carrier" {
		t.Fatal("the carrier's claims were believed")
	}
}

// The gateway restarted and forgot everything: the device loses nothing and gives the log back, removals first.
func TestFleetSyncCarrierRollbackAndPushOrder(t *testing.T) {
	s := newKeepStory(t)
	c := &testCarrier{log: fleet.New()}
	srv := httptest.NewServer(c)
	defer srv.Close()
	car := keepCarrier(t, srv.URL, keepTestKey)
	c.add(t, s.g, s.al, s.at, s.rm, s.lab, s.aw)
	k := keepKeeper(t, s.g.Hash())
	keepSync(t, k, car)
	for name, stale := range map[string][]fleet.Op{"empty": nil, "prefix without the removal": {s.g, s.al, s.at}} {
		c.mu.Lock()
		c.log, c.posted = fleet.New(), nil
		c.mu.Unlock()
		c.add(t, stale...)
		rep, lines := keepSync(t, k, car)
		if rep.Pulled != 0 || rep.Refused != "" || rep.Behind != 6-len(stale) || rep.Pushed != 6-len(stale) || rep.PushRejected != 0 {
			t.Fatalf("%s: %+v", name, rep)
		}
		if isLive(rep.State, s.laptop.pub) || rep.State.Ops != 6 {
			t.Fatalf("%s: the device was rolled back: %+v", name, rep.State)
		}
		if !hasLine(lines, FleetAuditBehind) {
			t.Fatalf("%s: no carrier_behind line: %v", name, lines)
		}
		// Removals travel first: the first op the carrier lacked that it was sent ends the removal chain.
		sent := c.posted[0]
		last := 0
		for i, o := range sent {
			if o.Kind == fleet.KindRemove {
				last = i
			}
		}
		if sent[last].Hash() != s.rm.Hash() || last != 3-len(stale) || sent[len(sent)-1].Hash() != s.aw.Hash() {
			t.Fatalf("%s: push order: removal at %d of %d", name, last, len(sent))
		}
		if c.log.Len() != 6 || !c.log.IsRemoved(s.laptop.pub) {
			t.Fatalf("%s: the carrier did not get the log back", name)
		}
	}
}

// A carrier that withholds can only delay; one that forges, reorders or cuts is refused with a fixed word, and a
// removal it could not hide is still applied.
func TestFleetSyncHostileCarrier(t *testing.T) {
	s := newKeepStory(t)
	evil := newKeepDev(t)
	t1 := keepOp(s.laptop, &s.at, fleet.KindAdd, evil.pub, "work") // the thief's branch
	t2 := keepOp(evil, &t1, fleet.KindLabel, evil.pub, "home")
	t3 := keepOp(s.laptop, &t2, fleet.KindLabel, s.laptop.pub, "server")
	wrap := func(ops []fleet.Op) any { return map[string]any{"ops": ops} }
	tampered := s.lab
	tampered.Label = "work"
	renumbered := s.aw
	renumbered.Seq = 4
	other := newKeepStory(t)

	for name, tc := range map[string]struct {
		answer    func(removes bool, ops []fleet.Op) any
		raw       func(removes bool) []byte
		refused   string
		laptopOut bool // the removal must have been applied all the same
		ops       int  // ops the device holds afterwards (it starts with g, al, at)
	}{
		// Withholding: the remover's later ops (lab, aw) never arrive. The laptop is out all the same.
		"withholds later ops": {answer: func(removes bool, ops []fleet.Op) any {
			return wrap([]fleet.Op{s.g, s.al, s.at, t1, t2, t3, s.rm})
		}, laptopOut: true, ops: 7},
		// Withholding the removal itself: a delay. Nothing is refused, nothing is lost, the laptop is still in.
		"withholds the removal": {answer: func(removes bool, ops []fleet.Op) any {
			if removes {
				return wrap([]fleet.Op{})
			}
			return wrap([]fleet.Op{s.g, s.al, s.at, t1})
		}, ops: 4},
		// Forged: one signed field changed. The removal (fetched first) is kept, the rest refused.
		"forged op": {answer: func(removes bool, ops []fleet.Op) any {
			if removes {
				return wrap(ops)
			}
			return wrap([]fleet.Op{s.g, s.al, s.at, s.rm, tampered, s.aw})
		}, refused: fleet.RefusedForged, laptopOut: true, ops: 4},
		// Forged in the removals answer too: its good removal chain is still applied.
		"forged beside the removal": {answer: func(removes bool, ops []fleet.Op) any {
			return wrap([]fleet.Op{s.g, s.al, s.at, s.rm, tampered})
		}, refused: fleet.RefusedForged, laptopOut: true, ops: 4},
		"reordered (renumbered)": {answer: func(removes bool, ops []fleet.Op) any {
			if removes {
				return wrap([]fleet.Op{})
			}
			return wrap([]fleet.Op{s.g, s.al, s.at, s.rm, renumbered, s.lab})
		}, refused: fleet.RefusedForged, laptopOut: true, ops: 4},
		// Truncated: an op in the middle is missing, so later ops have no parent. Nothing after the hole is taken.
		"truncated (hole)": {answer: func(removes bool, ops []fleet.Op) any {
			if removes {
				return wrap([]fleet.Op{})
			}
			return wrap([]fleet.Op{s.g, s.al, s.at, s.lab, s.aw})
		}, refused: fleet.RefusedTruncated, ops: 3},
		"truncated (cut bytes)": {raw: func(removes bool) []byte {
			b, _ := json.Marshal(wrap([]fleet.Op{s.g, s.al, s.at, s.rm}))
			return b[:len(b)-40]
		}, refused: fleet.RefusedMalformed, ops: 3},
		"oversized": {raw: func(removes bool) []byte {
			return []byte(`{"ops":[],"pad":"` + strings.Repeat("a", fleet.MaxLogBytes) + `"}`)
		}, refused: fleet.RefusedOversized, ops: 3},
		"unknown field": {raw: func(removes bool) []byte {
			return []byte(`{"ops":[{"v":1,"seq":0,"admin":true}]}`)
		}, refused: fleet.RefusedMalformed, ops: 3},
		"another fleet": {answer: func(removes bool, ops []fleet.Op) any {
			return wrap([]fleet.Op{other.g, other.al, other.at, other.rm})
		}, refused: fleet.RefusedOtherFleet, ops: 3},
	} {
		c := &testCarrier{log: fleet.New()}
		srv := httptest.NewServer(c)
		car := keepCarrier(t, srv.URL, keepTestKey)
		c.add(t, s.g, s.al, s.at)
		k := keepKeeper(t, s.g.Hash())
		keepSync(t, k, car)
		c.add(t, s.rm) // so that the honest removals answer holds the removal
		c.answer, c.raw = tc.answer, tc.raw
		c.posted = nil
		rep, lines := keepSync(t, k, car)
		if rep.Refused != tc.refused {
			t.Errorf("%s: refused %q, want %q", name, rep.Refused, tc.refused)
		}
		if (tc.refused != "") != hasLine(lines, FleetAuditRefused+" word="+tc.refused) {
			t.Errorf("%s: audit lines: %v", name, lines)
		}
		l, err := k.Load(time.Now())
		if err != nil || l.Len() != tc.ops {
			t.Errorf("%s: device holds %d ops, want %d (%v)", name, l.Len(), tc.ops, err)
		}
		if out := !isLive(l.State(), s.laptop.pub); out != tc.laptopOut {
			t.Errorf("%s: laptop out = %v", name, out)
		}
		if tc.laptopOut && (isLive(l.State(), evil.pub) || !hasLine(lines, FleetAuditRemoved)) {
			t.Errorf("%s: the thief's device stayed, or the removal was not on record: %v", name, lines)
		}
		// A refused carrier is sent removals only (and another fleet's carrier nothing at all).
		for _, batch := range c.posted {
			for _, o := range batch {
				if tc.refused == fleet.RefusedOtherFleet || (tc.refused != "" && !inOps(l.RemovalOps(), o)) {
					t.Errorf("%s: sent a refused carrier %s seq %d", name, o.Kind, o.Seq)
				}
			}
		}
		srv.Close()
	}
}

func inOps(list []fleet.Op, o fleet.Op) bool {
	for _, x := range list {
		if x.Hash() == o.Hash() {
			return true
		}
	}
	return false
}

// Trust on first use is the caller's choice only; a carrier error is an error, not a refusal; nothing of the
// carrier's text reaches the caller.
func TestFleetSyncFirstUseAndErrors(t *testing.T) {
	s := newKeepStory(t)
	c := &testCarrier{log: fleet.New()}
	srv := httptest.NewServer(c)
	defer srv.Close()
	c.add(t, s.g, s.al)
	car := keepCarrier(t, srv.URL, keepTestKey)
	k := keepKeeper(t, "")
	if rep, _ := keepSync(t, k, car); rep.Refused != fleet.RefusedNotPinned || rep.FleetID != "" || len(c.posted) != 0 {
		t.Fatalf("unattended first use: %+v", rep)
	}
	k.FirstUse = true
	if rep, _ := keepSync(t, k, car); rep.Refused != "" || rep.FleetID != s.g.Hash() {
		t.Fatalf("first use by hand: %+v", rep)
	}
	wrong := keepCarrier(t, srv.URL, "another-key-0123456789")
	_, err := FleetSync(context.Background(), k, wrong, time.Now(), nil)
	if err == nil || strings.Contains(err.Error(), "evil") || strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("wrong key: %v", err)
	}
	srv.Close()
	if _, err := FleetSync(context.Background(), k, car, time.Now(), nil); err == nil {
		t.Fatal("a carrier that is down must be an error")
	}
	if l, _ := k.Load(time.Now()); l.Len() != 2 {
		t.Fatal("the copy changed")
	}
}

// Two of the person's machines exchange the log with no gateway: one serves its keeper on loopback (what a reach
// port forward carries), the other runs the ordinary sync against it.
func TestFleetPeerDirectExchange(t *testing.T) {
	s := newKeepStory(t)
	ka, kb := keepKeeper(t, s.g.Hash()), keepKeeper(t, s.g.Hash())
	now := time.Now()
	if _, _, err := ka.Take([]fleet.Op{s.g, s.al, s.at, s.rm}, now); err != nil {
		t.Fatal(err)
	}
	side := keepOp(s.tablet, &s.at, fleet.KindLabel, s.tablet.pub, "lab") // only B has this one
	if _, _, err := kb.Take([]fleet.Op{s.g, s.al, s.at, side}, now); err != nil {
		t.Fatal(err)
	}
	var peerLines []string
	var mu sync.Mutex
	peer, err := NewFleetPeer(ka, keepTestKey, func(l string) { mu.Lock(); peerLines = append(peerLines, l); mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(peer)
	defer srv.Close()
	rep, lines := keepSync(t, kb, keepCarrier(t, srv.URL, keepTestKey))
	if rep.Pulled != 1 || rep.Pushed != 1 || rep.Refused != "" || isLive(rep.State, s.laptop.pub) || !hasLine(lines, FleetAuditRemoved) {
		t.Fatalf("B: %+v %v", rep, lines)
	}
	la, _ := ka.Load(now)
	lb, _ := kb.Load(now)
	if la.Len() != 5 || lb.Len() != 5 || la.State().Head != lb.State().Head || !la.Has(side.Hash()) {
		t.Fatalf("the two machines differ: %d %d", la.Len(), lb.Len())
	}

	call := func(method, path, auth, host string, body []byte) (int, map[string]any) {
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		m := map[string]any{}
		_ = json.Unmarshal(b, &m)
		return res.StatusCode, m
	}
	good := "Bearer " + keepTestKey
	post := func(ops ...fleet.Op) (int, map[string]any) {
		b, _ := json.Marshal(map[string]any{"ops": ops})
		return call("POST", "/v1/fleet/log", good, "", b)
	}
	for name, tc := range map[string]struct {
		method, path, auth, host string
		body                     []byte
		want                     int
	}{
		"no token":        {"GET", "/v1/fleet/log", "", "", nil, 401},
		"wrong token":     {"GET", "/v1/fleet/log", "Bearer " + keepTestKey + "x", "", nil, 401},
		"token prefix":    {"GET", "/v1/fleet/log", "Bearer " + keepTestKey[:20], "", nil, 401},
		"not bearer":      {"GET", "/v1/fleet/log", keepTestKey, "", nil, 401},
		"rebinding host":  {"GET", "/v1/fleet/log", good, "evil.example.org", nil, 403},
		"other route":     {"GET", "/v1/fleet/devices", good, "", nil, 404},
		"unknown query":   {"GET", "/v1/fleet/log?x=1", good, "", nil, 400},
		"bad removes":     {"GET", "/v1/fleet/log?removes=yes", good, "", nil, 400},
		"delete":          {"DELETE", "/v1/fleet/log", good, "", nil, 405},
		"post no ops":     {"POST", "/v1/fleet/log", good, "", []byte(`{"ops":[]}`), 400},
		"post extra":      {"POST", "/v1/fleet/log", good, "", []byte(`{"ops":[{"v":1}],"force":true}`), 400},
		"post two docs":   {"POST", "/v1/fleet/log", good, "", []byte(`{"ops":[{"v":1}]}{"ops":[]}`), 400},
		"post with query": {"POST", "/v1/fleet/log?removes=1", good, "", []byte(`{"ops":[{"v":1}]}`), 400},
		"post too large":  {"POST", "/v1/fleet/log", good, "", []byte(`{"ops":[],"x":"` + strings.Repeat("a", fleetPeerBodyLimit) + `"}`), 413},
	} {
		if code, _ := call(tc.method, tc.path, tc.auth, tc.host, tc.body); code != tc.want {
			t.Errorf("%s: HTTP %d, want %d", name, code, tc.want)
		}
	}
	// removes=1 gives the removal and what it stands on.
	if code, m := call("GET", "/v1/fleet/log?removes=1", good, "", nil); code != 200 || len(m["ops"].([]any)) != 4 {
		t.Fatalf("removes first: %d %v", code, m)
	}
	// A forged op is refused with the fixed word and nothing is stored; a caller with the token cannot shorten the log.
	forged := keepOp(s.phone, &s.rm, fleet.KindAdd, s.watch.pub, "work")
	forged.Label = "home"
	code, m := post(forged, s.g)
	res := m["results"].([]any)
	if code != 200 || res[0].(map[string]any)["reason"] != fleet.RefusedForged || res[1].(map[string]any)["status"] != fleet.Duplicate || m["added"] != 0.0 {
		t.Fatalf("forged post: %d %v", code, m)
	}
	other := newKeepStory(t)
	if _, m := post(other.g); m["results"].([]any)[0].(map[string]any)["reason"] != fleet.RefusedOtherFleet {
		t.Fatalf("another fleet: %v", m)
	}
	if la, _ := ka.Load(now); la.Len() != 5 || la.ID() != s.g.Hash() {
		t.Fatal("the serving machine's log changed")
	}
	mu.Lock()
	defer mu.Unlock()
	if !hasLine(peerLines, FleetAuditOffer+" word="+fleet.RefusedForged) {
		t.Fatalf("peer audit: %v", peerLines)
	}
	for _, l := range peerLines {
		if !regexpAudit.MatchString(l) {
			t.Fatalf("audit line outside its form: %q", l)
		}
	}
	// The listener is loopback only.
	for _, addr := range []string{"0.0.0.0:0", ":0", "localhost:0", "192.0.2.1:0", "[::]:0", "127.0.0.1"} {
		if ln, err := FleetPeerListen(addr); err == nil {
			ln.Close()
			t.Errorf("listened on %s", addr)
		}
	}
	if ln, err := FleetPeerListen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	} else {
		ln.Close()
	}
	if _, err := NewFleetPeer(ka, "short", nil); err == nil {
		t.Fatal("a short token was accepted")
	}
}

// regexpAudit is the whole form of an audit line: fixed words, a fleet id prefix, device ids and counts.
var regexpAudit = regexp.MustCompile(`^fleet audit: fleet=(none|[0-9a-f]{12}) (carrier_refused word=[a-z_]{1,16}|offer_refused word=[a-z_]{1,16}|device_removed device=[0-9a-f]{40}|carrier_behind ops=[0-9]{1,4}|push_rejected ops=[0-9]{1,4}|synced pulled=[0-9]{1,4} pushed=[0-9]{1,4})$`)
