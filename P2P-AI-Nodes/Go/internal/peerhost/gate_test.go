package peerhost

// gate_test.go -- one customer, guest or visitor must not take what belongs to others (gate.go, claim.go, guests.go).

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

func (g *gate) now() int { g.mu.Lock(); defer g.mu.Unlock(); return g.in }

// until waits for ok and fails the test when it does not come.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 1000 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(what)
}

func TestGateSharesPlaces(t *testing.T) {
	g := newGate(4)
	a1, ok1 := g.enter("a")
	a2, ok2 := g.enter("a")
	if _, ok := g.enter("a"); !ok1 || !ok2 || ok {
		t.Fatal("one name got more than half, or less")
	}
	_, ok1 = g.enter("b")
	_, ok2 = g.enter("c")
	if _, ok := g.enter("d"); !ok1 || !ok2 || ok {
		t.Fatal("the limit for all together is wrong")
	}
	a1()
	if _, ok := g.enter("d"); !ok {
		t.Fatal("a place was not given back")
	}
	a2()
	if _, there := g.by["a"]; there || g.in != 3 {
		t.Fatal("a name that left is still counted")
	}
	if _, ok := newGate(1).enter("a"); !ok {
		t.Fatal("a gate of one lets nobody in")
	}
}

func TestFairKeepsAPartForEveryone(t *testing.T) {
	names := []string{"a", "b"}
	for _, c := range []struct {
		a, b, gone int
		want       bool
	}{{0, 0, 0, true}, {7, 0, 0, true}, {8, 0, 0, false}, {8, 1, 0, false}, {8, 2, 0, false}, {7, 2, 0, true}, {1, 2, 6, true}, {2, 0, 6, false}, {0, 0, 10, false}} {
		if got := fair("a", map[string]int{"a": c.a, "b": c.b}, names, c.a+c.b+c.gone, 11-1); got != c.want {
			t.Errorf("%+v: got %t", c, got)
		}
	}
	if !fair("a", map[string]int{"a": 9}, names[:1], 9, 10) || fair("a", map[string]int{"a": 10}, names[:1], 10, 10) {
		t.Error("a single owner must have the whole list")
	}
}

// deaf opens a session, asks for the same block many times and reads nothing.
func deaf(t *testing.T, d Connector, p Peer, c sharestore.CID) net.Conn {
	t.Helper()
	conn, err := d.dial(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	body := sharestore.GetRequest(c)
	one := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: peer.invalid\r\nContent-Length: %d\r\n\r\n%s", pathExchange, len(body), body)
	if _, err := io.WriteString(conn, strings.Repeat(one, 40)); err != nil { // more than all buffers on the way hold
		t.Fatal(err)
	}
	return conn
}

// SECURITY: a reader that stops reading must lose its place (CWE-400), and visitors never have the places of owners.
func TestDeafReadersLoseTheirPlace(t *testing.T) {
	h, other := newHome(t), newHome(t)
	r := startRig(t, func(o *ProviderOptions) { o.Uploads, o.Meter.stall = 2, 3*time.Second }, h, other)
	setProviders(t, h, 1, r)
	big := strings.Repeat("0123456789abcdef", 1<<16) // 1 MiB
	s, err := h.Publish("big", siteFolder(t, map[string]string{"index.html": big}), PublishOptions{Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	// With two upload places and two owners, one owner has a single place, so a push that sends in parallel can be told
	// "busy" by chance (seen on Windows). Pushing is not what this test is about: try until the provider has everything.
	until(t, "the provider never took the site", func() bool {
		rs, err := h.Push(t.Context(), h.Connector(nil))
		if err != nil {
			t.Fatal(err)
		}
		for _, rep := range rs {
			if !rep.OK {
				return false
			}
		}
		return true
	})
	x, _ := OpenHead(s.Head, 0)
	block := r.p.holds[x.ID].site.files["index.html"].blocks[0]

	var conns []net.Conn
	for range 2 {
		k, _ := newSecret()
		conns = append(conns, deaf(t, Connector{Key: k.Device()}, r.peer, block))
	}
	conns = append(conns, deaf(t, other.Connector(nil), r.peer, block))
	until(t, "nobody reads slowly", func() bool { return r.p.visitors.now() == 2 && r.p.members.now() == 1 })
	// The second session of the same owner comes only now. Two that start together share the one place in turns, each
	// gets "busy" for most requests, and then neither has enough to read to be stuck: the test failed by chance.
	conns = append(conns, deaf(t, other.Connector(nil), r.peer, block))
	c := h.Connector(nil).NewClient(r.peer)
	defer c.Close()
	if _, err := c.Get(t.Context(), block); err != nil {
		t.Errorf("deaf readers keep an owner out: %v", err)
	}
	until(t, "a deaf reader kept its place", func() bool { return r.p.visitors.now()+r.p.members.now() == 0 })
	for _, conn := range conns[:2] { // the connection is over too (the other two can be waiting after a "busy")
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.Copy(io.Discard, conn); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Error("a deaf connection stays open")
			}
		}
	}
	// The time of one answer does not end the connection for the next one.
	time.Sleep(time.Second)
	if _, err := c.Get(t.Context(), block); err != nil {
		t.Error(err)
	}
}

func TestDeafVisitorsOfASiteLoseTheirPlace(t *testing.T) {
	h := newHome(t)
	r := startRig(t, func(o *ProviderOptions) { o.Meter.stall = 2 * time.Second }, h)
	setProviders(t, h, 1, r)
	big := strings.Repeat("0123456789abcdef", 1<<18) // 4 MiB
	s, err := h.Publish("big", siteFolder(t, map[string]string{"index.html": big}), PublishOptions{Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	allOK(t, must(h.Push(t.Context(), h.Connector(nil))), nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: r.p.WebHandler("localhost", 1), ReadHeaderTimeout: time.Minute}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	one := "GET / HTTP/1.1\r\nHost: " + s.ID + ".localhost\r\n\r\n"
	if _, err := io.WriteString(conn, strings.Repeat(one, 10)); err != nil {
		t.Fatal(err)
	}
	// The deaf visitor's answer has started, so the one place is its. Without this wait, a poll below can come first on
	// a busy computer and take the place itself.
	status := make([]byte, len("HTTP/1.1 200"))
	if _, err := io.ReadFull(conn, status); err != nil || string(status) != "HTTP/1.1 200" {
		t.Fatalf("first answer %q %v", status, err)
	}
	get := func() (int, string) {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+ln.Addr().String()+"/", nil)
		req.Host = s.ID + ".localhost"
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	until(t, "the place was never taken", func() bool { c, _ := get(); return c == 503 })
	until(t, "a deaf visitor kept the place", func() bool { c, _ := get(); return c == 200 })
	time.Sleep(2500 * time.Millisecond) // longer than the time of a step: the next request on the same connection has its own
	if c, b := get(); c != 200 || b != big {
		t.Errorf("status %d, %d bytes", c, len(b))
	}
}

// A slow line set by the provider is no slow reader: the wait does not count.
func TestThePaceOfTheProviderIsNotTheReadersFault(t *testing.T) {
	h := newHome(t)
	r := startRig(t, func(o *ProviderOptions) { o.Meter.stall, o.Meter.PerSecond = 100*time.Millisecond, 128<<10 }, h)
	c := h.Connector(nil).NewClient(r.peer)
	defer c.Close()
	data := bytes.Repeat([]byte("x"), 256<<10) // eight steps, 250 ms between them
	cid := sharestore.CIDOf(sharestore.CodecRaw, data)
	if err := c.Put(t.Context(), cid, data); err != nil {
		t.Fatal(err)
	}
	if b, err := c.Get(t.Context(), cid); err != nil || !bytes.Equal(b, data) {
		t.Error(len(b), err)
	}
}

// SECURITY: a key that became an owner is no guest of anybody (CWE-639).
func TestAGuestThatBecomesAnOwner(t *testing.T) {
	ctx := t.Context()
	first, guest := newHome(t), newHome(t)
	r := startRig(t, nil, first)
	c := first.Connector(nil).NewClient(r.peer)
	defer c.Close()
	if err := c.AllowGuest(ctx, guest.DeviceKey(), 1<<20); err != nil {
		t.Fatal(err)
	}
	setProviders(t, guest, 1, r)
	s, err := guest.Publish("mine", siteFolder(t, map[string]string{"index.html": "hello"}), PublishOptions{Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	allOK(t, must(guest.Push(ctx, guest.Connector(nil))), nil)

	o := r.opt
	o.Owners = append(o.Owners, Owner{guest.DeviceKey(), 1 << 20})
	if r.p, err = NewProvider(o); err != nil {
		t.Fatal(err)
	}
	if st, err := c.Status(ctx); err != nil || st.Used != 0 {
		t.Errorf("the first owner still pays: %+v %v", st, err)
	}
	if err := c.RemoveGuest(ctx, guest.DeviceKey()); code(err) != "no_guest" {
		t.Errorf("the first owner ended the data of another owner: %v", err)
	}
	if r.p.holds[s.ID] == nil {
		t.Fatal("the site is gone")
	}
	if b, err := os.ReadFile(filepath.Join(o.Dir, "guests.json")); err != nil || strings.Contains(string(b), guest.DeviceKey()) {
		t.Errorf("the old entry is still on the disk: %s %v", b, err)
	}
	// Off the list again, the key has no way back in through the old invitation.
	o.Owners = o.Owners[:1]
	if r.p, err = NewProvider(o); err != nil {
		t.Fatal(err)
	}
	g := guest.Connector(nil).NewClient(r.peer)
	defer g.Close()
	if st, err := g.Status(ctx); err != nil || st.Limit != 0 {
		t.Errorf("%+v %v", st, err)
	}
}

// SECURITY: who copies a public site and stores it first does not lock its owner out (CWE-639).
func TestTheOwnerOfASiteGoesFirst(t *testing.T) {
	ctx := t.Context()
	h, copier := newHome(t), newHome(t)
	r, r2 := startRig(t, nil, h, copier), startRig(t, nil, h, copier)
	setProviders(t, h, 1, r)
	pub := func(text string) Site {
		t.Helper()
		s, err := h.Publish("pub", siteFolder(t, map[string]string{"index.html": text}), PublishOptions{Days: 1})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := pub("one")
	head, _ := OpenHead(s.Head, 0)
	list, _ := parseCIDs(head.List)
	co := copier.Connector(nil).NewClient(r.peer)
	defer co.Close()
	for _, b := range append(list, sharestore.CIDOf(sharestore.CodecRaw, []byte("one"))) {
		data, _ := h.store.Read(b)
		if err := co.Put(ctx, b, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := co.Hold(ctx, s.ID, s.Head, nil, nil); err != nil {
		t.Fatal(err)
	}

	// Proofs that must not count: none, of another key, for another provider, for another sender, for another site.
	key, prov, me := h.secret.Site("pub"), r.peer.KeyHex(), h.DeviceKey()
	third := newHome(t).secret.Site("pub")
	bad := map[string]string{
		"another key":      signClaim(third, prov, me, s.ID),
		"another provider": signClaim(key, r2.peer.KeyHex(), me, s.ID),
		"another sender":   signClaim(key, prov, copier.DeviceKey(), s.ID),
		"another site":     signClaim(key, prov, me, SiteID(third.Public().(ed25519.PublicKey))),
		"none":             "", "no signature": "AAAA", "no base64": "!",
	}
	for name, proof := range bad {
		if _, code := r.p.keep(me, s.ID, holdRequest{Head: s.Head, Proof: proof}); code != "held_for_another_key" {
			t.Errorf("%s: %q", name, code)
		}
	}

	// The same release, then a newer one.
	allOK(t, must(h.Push(ctx, h.Connector(nil))), nil)
	if got := r.p.holds[s.ID].Owner; got != me {
		t.Fatalf("the hold belongs to %s", got)
	}
	if st, err := co.Status(ctx); err != nil || st.Used != 0 {
		t.Errorf("the copier still pays: %+v %v", st, err)
	}
	if err := co.Hold(ctx, s.ID, s.Head, nil, nil); code(err) != "held_for_another_key" {
		t.Errorf("the copier took it back: %v", err)
	}
	if err := co.Drop(ctx, s.ID); code(err) != "not_held" {
		t.Errorf("the copier ended it: %v", err)
	}
	newer := pub("two")
	allOK(t, must(h.Push(ctx, h.Connector(nil))), nil)
	// SECURITY: a proof does not bring an older release back (CWE-294).
	if _, code := r.p.keep(me, s.ID, holdRequest{Head: s.Head, Proof: signClaim(key, prov, me, s.ID)}); code != "older_release" {
		t.Error(code)
	}
	if w := browse(r.p.WebHandler("localhost", 4), "GET", newer.ID+".localhost", "/"); w.Body.String() != "two" {
		t.Errorf("%d %q", w.Code, w.Body.String())
	}
	c := h.Connector(nil).NewClient(r.peer)
	defer c.Close()
	if err := c.Drop(ctx, s.ID); err != nil { // and the owner can take it away
		t.Error(err)
	}
}

// SECURITY: one owner cannot fill the lists for the others (CWE-770), also not with guests or after a restart.
func TestListsHaveAPartForEveryOwner(t *testing.T) {
	ctx := t.Context()
	greedy, other := newHome(t), newHome(t)
	r := startRig(t, nil, greedy, other)
	r.p.maxHolds, r.p.maxSeen = 8, 12
	site := func(c *Client, i int) error {
		h := newHome(t)
		s, err := h.Publish("s", siteFolder(t, map[string]string{"index.html": fmt.Sprint(i)}), PublishOptions{Days: 1})
		if err != nil {
			t.Fatal(err)
		}
		it, err := h.share(r.peer, []Peer{r.peer}, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range it[0].all {
			data, _ := h.store.Read(b)
			if err := c.Put(ctx, b, data); err != nil {
				t.Fatal(err)
			}
		}
		return c.Hold(ctx, s.ID, s.Head, nil, nil)
	}
	g, o := greedy.Connector(nil).NewClient(r.peer), other.Connector(nil).NewClient(r.peer)
	guestKey := newHome(t)
	if err := g.AllowGuest(ctx, guestKey.DeviceKey(), 1<<20); err != nil {
		t.Fatal(err)
	}
	guest := guestKey.Connector(nil).NewClient(r.peer)
	fill := func(want int) {
		t.Helper()
		for i := range want {
			c := g
			if i%2 == 1 {
				c = guest
			}
			if err := site(c, i); err != nil {
				t.Fatalf("%d: %v", i, err)
			}
		}
		for _, c := range []*Client{g, guest} {
			if err := site(c, 99); code(err) != "too_many_holds" {
				t.Fatalf("more than a fair part: %v", err)
			}
		}
	}
	fill(6) // half of 8 for all, and 2 of the other half
	for id := range r.p.holds {
		if err := g.Drop(ctx, id); err != nil {
			if err := guest.Drop(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	fill(3) // 9 numbers of 12: the last 3 are for the other owner, although nothing is held for the first six any more
	p, err := NewProvider(r.opt)
	if err != nil {
		t.Fatal(err)
	}
	p.maxHolds, p.maxSeen = 8, 12
	r.p = p
	if err := site(g, 99); code(err) != "too_many_holds" {
		t.Errorf("a restart gave a new part: %v", err)
	}
	for i := range 3 {
		if err := site(o, i); err != nil {
			t.Errorf("the other owner is locked out: %v", err)
		}
	}
	if err := os.WriteFile(r.p.firstsFile(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProvider(r.opt); err == nil {
		t.Error("a damaged count was accepted")
	}
}
