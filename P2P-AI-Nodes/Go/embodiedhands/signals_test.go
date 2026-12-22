// signals_test.go — tests of Signals (signals.go, ENW-26) against a gateway that answers whatever the test wants: only
// signals that a machine on the person's own list signed itself are taken, each once and only while they are fresh
// enough (CWE-294, CWE-345, CWE-347); without a good list nothing goes out and nothing is taken (CWE-636); a gateway
// cannot keep a pull busy (CWE-400). The real gateway is tested with Signals in the gateway module
// (embodied_body_relay_test.go).
package embodiedhands

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
)

// wireItem is one entry of a pull answer.
type wireItem struct {
	Cert   embodiedbody.Signed `json:"cert"`
	Signal embodiedbody.Signed `json:"signal"`
}

// fakeRelay records what is sent and answers each pull with answer().
type fakeRelay struct {
	mu     sync.Mutex
	sent   []wireItem
	pulls  int
	refuse int // the send from this number on (1 = the first) is refused; 0 = none
	answer func(pull int) (items []wireItem, more bool)
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.Path
	if strings.HasSuffix(path, "/signals") && strings.HasPrefix(path, "/v1/embodied/hands/hp_") {
		path = "/v1/embodied/body/pull" // the pull of a registered provider (body.go) gives the same answer
	}
	switch path {
	case "/v1/embodied/hands":
		_, _ = w.Write([]byte(`{"id":"hp_0123456789abcdef"}`))
	case "/v1/embodied/body/signals":
		if f.refuse > 0 && len(f.sent)+1 >= f.refuse {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		var it wireItem
		_ = json.NewDecoder(r.Body).Decode(&it)
		f.sent = append(f.sent, it)
		_, _ = w.Write([]byte("{}"))
	case "/v1/embodied/body/pull":
		f.pulls++
		var items []wireItem
		more := false
		if f.answer != nil {
			items, more = f.answer(f.pulls)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": items, "more": more})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(pub), priv
}

// signed makes one item: a cert signed by owner for nodes, and a signal of from in the body bodyKey, sent at ts.
func signed(t *testing.T, owner ed25519.PrivateKey, nodes []string, bodyKey string, from ed25519.PrivateKey, ts time.Time) wireItem {
	t.Helper()
	c, err := embodiedbody.SignCert(nodes, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), owner)
	if err != nil {
		t.Fatal(err)
	}
	id, err := newSignalID()
	if err != nil {
		t.Fatal(err)
	}
	s, err := embodiedbody.SignSignal(bodyKey, "build.finished", "", id, ts, from)
	if err != nil {
		t.Fatal(err)
	}
	return wireItem{c, s}
}

func signalsAt(t *testing.T, f *fakeRelay, key ed25519.PrivateKey, members func() ([]string, error)) *Signals {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &Signals{Gateway: srv.URL, Key: "k", AllowHTTP: true, NodeKey: key, Members: members}
}

func listOf(keys ...string) func() ([]string, error) {
	return func() ([]string, error) { return keys, nil }
}

func TestPullTakesOnlyTheListsOwnSignals(t *testing.T) {
	me, meK := newKey(t)
	pc, pcK := newKey(t)
	nas, nasK := newKey(t)
	gone, goneK := newKey(t) // was on the list once
	other, otherK := newKey(t)
	now := time.Now()
	good := signed(t, pcK, []string{pc, me}, pc, pcK, now)
	changed := good
	changed.Signal.Text = strings.Replace(changed.Signal.Text, "build.finished", "door.unlocked", 1)
	unsigned := good
	unsigned.Cert.Sig = strings.Repeat("0", 128)
	cases := []struct {
		name string
		item wireItem
		want int
	}{
		{"a signal of the PC", good, 1},
		{"the same signal again", good, 0},
		{"a stranger's own body with this machine in it", signed(t, otherK, []string{other, me}, other, otherK, now), 0},
		{"a removed machine's own body", signed(t, goneK, []string{gone, me}, gone, goneK, now), 0},
		{"a removed machine in the PC's body", signed(t, pcK, []string{pc, me, gone}, pc, goneK, now), 0},
		{"the NAS in the PC's body", signed(t, pcK, []string{pc, me, nas}, pc, nasK, now), 0},
		{"a body of the PC without this machine", signed(t, pcK, []string{pc, nas}, pc, pcK, now), 0},
		{"a signal for another body", signed(t, pcK, []string{pc, me}, nas, pcK, now), 0},
		{"a changed event", changed, 0},
		{"a cert nobody signed", unsigned, 0},
		{"its own signal", signed(t, meK, []string{pc, me}, me, meK, now), 0},
		{"eleven minutes old", signed(t, pcK, []string{pc, me}, pc, pcK, now.Add(-11*time.Minute)), 1},
		{"thirteen minutes old", signed(t, pcK, []string{pc, me}, pc, pcK, now.Add(-13*time.Minute)), 0},
		{"three minutes ahead", signed(t, pcK, []string{pc, me}, pc, pcK, now.Add(3*time.Minute)), 0},
	}
	f := &fakeRelay{}
	s := signalsAt(t, f, meK, listOf(me, pc, nas))
	for _, c := range cases {
		f.answer = func(int) ([]wireItem, bool) { return []wireItem{c.item}, false }
		got, err := s.Pull(context.Background())
		if err != nil || len(got) != c.want {
			t.Errorf("%s: %d taken, want %d (%v)", c.name, len(got), c.want, err)
		}
	}
	// All of them in one answer: the good ones come out, oldest first.
	fresh := &Signals{Gateway: s.Gateway, Key: "k", AllowHTTP: true, NodeKey: meK, Members: s.Members}
	f.answer = func(int) (all []wireItem, more bool) {
		for _, c := range cases {
			all = append(all, c.item)
		}
		return all, false
	}
	got, err := fresh.Pull(context.Background())
	if err != nil || len(got) != 2 || got[0].TS >= got[1].TS || got[0].From != pc {
		t.Fatalf("mixed answer: %v %v", got, err)
	}
}

// The provider of a body with an owner's cert (body.go) takes a signal once too, whatever the gateway repeats, and only
// from its own owner's body.
func TestProviderTakesASignalOnce(t *testing.T) {
	owner, ownerK := newKey(t)
	me, meK := newKey(t)
	pc, pcK := newKey(t)
	other, otherK := newKey(t)
	now := time.Now()
	cert := signed(t, ownerK, []string{pc, me}, owner, pcK, now)
	items := []wireItem{cert, cert, signed(t, otherK, []string{other, me}, other, otherK, now),
		signed(t, ownerK, []string{pc, me}, owner, pcK, now.Add(-9*time.Minute)), signed(t, ownerK, []string{pc, me}, owner, pcK, now.Add(-13*time.Minute))}
	f := &fakeRelay{answer: func(int) ([]wireItem, bool) { return items, false }}
	srv := httptest.NewServer(f)
	defer srv.Close()
	heard := 0
	p := &Provider{Gateway: srv.URL, Key: "k", AllowHTTP: true, Advert: Advert{NodeKey: me},
		Body: &Body{Cert: cert.Cert, Key: meK, OnSignal: func(embodiedbody.Signal) { heard++ }}}
	p.Policy.Node = me
	if err := p.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{2, 0} {
		if n, err := p.PullSignals(context.Background()); err != nil || n != want || heard != 2 {
			t.Fatalf("pull %d: %d taken, %d heard, %v", i, n, heard, err)
		}
	}
}

func TestPullUsesTheListOfTheMoment(t *testing.T) {
	me, meK := newKey(t)
	pc, pcK := newKey(t)
	nas, _ := newKey(t)
	list := []string{me, pc, nas}
	f := &fakeRelay{}
	f.answer = func(int) ([]wireItem, bool) {
		list = []string{me, nas} // the PC is removed while the request is under way
		return []wireItem{signed(t, pcK, []string{pc, me}, pc, pcK, time.Now())}, false
	}
	s := signalsAt(t, f, meK, func() ([]string, error) { return list, nil })
	if got, err := s.Pull(context.Background()); err != nil || len(got) != 0 {
		t.Fatalf("a machine removed during the pull was heard: %v %v", got, err)
	}
}

func TestSignalsNeedAGoodList(t *testing.T) {
	me, meK := newKey(t)
	pc, _ := newKey(t)
	unreadable := errors.New("unreadable")
	for name, c := range map[string]struct {
		members func() ([]string, error)
		want    error
	}{
		"no list":             {nil, nil},
		"unreadable":          {func() ([]string, error) { return []string{me, pc}, unreadable }, unreadable},
		"empty or locked":     {listOf(), ErrNotListed},
		"this machine is off": {listOf(pc), ErrNotListed},
		"nobody else":         {listOf(me), ErrNoOthers},
	} {
		f := &fakeRelay{}
		s := signalsAt(t, f, meK, c.members)
		_, e1 := s.Pull(context.Background())
		_, e2 := s.Send(context.Background(), "build.finished", "")
		if e1 == nil || e2 == nil || (c.want != nil && (!errors.Is(e1, c.want) || !errors.Is(e2, c.want))) {
			t.Errorf("%s: pull %v, send %v", name, e1, e2)
		}
		if f.pulls != 0 || len(f.sent) != 0 {
			t.Errorf("%s: %d pulls and %d signals went out", name, f.pulls, len(f.sent))
		}
	}
	// A plain-http gateway is refused unless a test allows it.
	f := &fakeRelay{}
	s := signalsAt(t, f, meK, listOf(me, pc))
	s.AllowHTTP = false
	if _, err := s.Pull(context.Background()); err == nil || f.pulls != 0 {
		t.Fatalf("a plain-http gateway was used: %v", err)
	}
}

func TestPullEndsWithAGatewayThatNeverDoes(t *testing.T) {
	me, meK := newKey(t)
	pc, pcK := newKey(t)
	f := &fakeRelay{answer: func(int) ([]wireItem, bool) {
		return []wireItem{signed(t, pcK, []string{pc, me}, pc, pcK, time.Now())}, true
	}}
	got, err := signalsAt(t, f, meK, listOf(me, pc)).Pull(context.Background())
	if err != nil || len(got) != maxPulls || f.pulls != maxPulls {
		t.Fatalf("%d signals in %d pulls, %v", len(got), f.pulls, err)
	}
}

func TestSendReachesEveryMachineOnce(t *testing.T) {
	me, meK := newKey(t)
	members := []string{me}
	for range 255 {
		k, _ := newKey(t)
		members = append(members, k)
	}
	f := &fakeRelay{}
	s := signalsAt(t, f, meK, listOf(members...))
	n, err := s.Send(context.Background(), "backup.done", strings.Repeat("a", 64))
	if err != nil || n != 255 || len(f.sent) != 17 {
		t.Fatalf("%d machines in %d requests, %v", n, len(f.sent), err)
	}
	named, ids := map[string]int{}, map[string]bool{}
	for _, it := range f.sent {
		c, err := embodiedbody.ParseCert(it.Cert, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		sg, err := embodiedbody.VerifySignal(c, it.Signal, time.Now())
		if err != nil || sg.From != me || sg.Event != "backup.done" || ids[sg.Nonce] {
			t.Fatalf("%v %v", sg, err)
		}
		ids[sg.Nonce] = true
		for _, k := range c.Nodes {
			named[k]++
		}
	}
	for _, m := range members[1:] {
		if named[m] != 1 {
			t.Fatalf("a machine is named %d times", named[m])
		}
	}
	// A gateway that stops taking them: the count says how many machines were reached.
	f = &fakeRelay{refuse: 3}
	if n, err := signalsAt(t, f, meK, listOf(members...)).Send(context.Background(), "backup.done", ""); err == nil || n != 30 {
		t.Fatalf("%d machines, %v", n, err)
	}
	// Free text never leaves the machine.
	f = &fakeRelay{}
	if _, err := signalsAt(t, f, meK, listOf(members...)).Send(context.Background(), "Backup done at 5pm!", ""); err == nil || len(f.sent) != 0 {
		t.Fatalf("free text was sent: %v", err)
	}
}
