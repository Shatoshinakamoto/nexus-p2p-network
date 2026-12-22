package reach

// relaylist_test.go: the signed relay list (SHP-N4): relaylist.go, relayseen.go and relaymulti.go, with real TLS relays
// on loopback.
//
// Covered: every changed field breaks the signature (CWE-347); wrong publisher, other domain, expiry, future issue,
// unknown fields, duplicates, oversize, ambiguous or private addresses (CWE-20, CWE-918); older and conflicting lists,
// also after a restart (CWE-294); damaged or loose seen files (CWE-636, CWE-732); one agent on several relays with one
// down and one wrongly pinned (CWE-295); revocation on all relays (CWE-613); a list change and an expired list end
// tunnels and streams; relays never forward to each other.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testPin = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func testRelays() []ListedRelay {
	return []ListedRelay{{"r1.example.org", "r1.example.org:8443", testPin}, {"r2.example.org", "203.0.113.7:443", testPin}}
}

// mustSign signs relays as version, valid for an hour from now.
func mustSign(t *testing.T, key ed25519.PrivateKey, version int64, now time.Time, relays ...ListedRelay) []byte {
	t.Helper()
	b, err := SignRelayList(key, relays, version, now, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRelayListSignatureCoversEveryField(t *testing.T) {
	key, pub := newAllowKey(t)
	other, otherPub := newAllowKey(t)
	now := time.Now()
	good := mustSign(t, key, 5, now, testRelays()...)
	l, err := VerifyRelayList(good, pub, now, false)
	if err != nil || l.Version != 5 || len(l.Relays) != 2 {
		t.Fatalf("good list: %+v %v", l, err)
	}
	for name, change := range map[string]func(*RelayList){
		"version": func(l *RelayList) { l.Version++ },
		"issued":  func(l *RelayList) { l.IssuedAt-- },
		"expires": func(l *RelayList) { l.ExpiresAt += 60 },
		"name":    func(l *RelayList) { l.Relays[0].Name = "r9.example.org" },
		"address": func(l *RelayList) { l.Relays[0].Address = "r1.example.org:8444" },
		"pin":     func(l *RelayList) { l.Relays[1].SPKI = strings.Repeat("ab", 32) },
		"order":   func(l *RelayList) { l.Relays[0], l.Relays[1] = l.Relays[1], l.Relays[0] },
		"dropped": func(l *RelayList) { l.Relays = l.Relays[:1] },
		"added": func(l *RelayList) {
			l.Relays = append(l.Relays, ListedRelay{"x.example.org", "x.example.org:1", testPin})
		},
		"no sig":   func(l *RelayList) { l.Sig = "" },
		"resigned": func(l *RelayList) { l.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(other, l.signedText())) },
		"other publisher": func(l *RelayList) {
			l.Publisher = base64.StdEncoding.EncodeToString(otherPub)
			l.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(other, l.signedText()))
		},
		// SECURITY: a signature the same key made without this domain is not a list signature (CWE-347).
		"other domain": func(l *RelayList) {
			l.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(key, bytes.TrimPrefix(l.signedText(), []byte(relayListPrefix))))
		},
	} {
		var c RelayList
		_ = json.Unmarshal(good, &c)
		change(&c)
		b, _ := json.Marshal(c)
		if _, err := VerifyRelayList(b, pub, now, false); !errors.Is(err, ErrRelayListSignature) {
			t.Errorf("%s: %v, want a signature refusal", name, err)
		}
	}
	if _, err := VerifyRelayList(good, pub, now.Add(time.Hour), false); !errors.Is(err, ErrRelayListExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, err := VerifyRelayList(good, pub, now.Add(-time.Hour), false); err == nil {
		t.Error("a list from the future was accepted")
	}
	for name, b := range map[string][]byte{
		"unknown field":       bytes.Replace(good, []byte(`"version"`), []byte(`"note": "x", "version"`), 1),
		"unknown entry field": bytes.Replace(good, []byte(`"name"`), []byte(`"ca": "x", "name"`), 1),
		"trailing data":       append(append([]byte{}, good...), '{', '}'),
		"oversize":            append(append([]byte{}, good...), bytes.Repeat([]byte(" "), MaxRelayListBytes)...),
		"other format":        bytes.Replace(good, []byte("list-v1"), []byte("list-v2"), 1),
		"empty":               nil,
	} {
		if _, err := VerifyRelayList(b, pub, now, false); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestRelayListEntriesAreStrict(t *testing.T) {
	key, _ := newAllowKey(t)
	ok := testRelays()[0]
	bad := map[string][]ListedRelay{
		"none":              {},
		"duplicate name":    {ok, {ok.Name, "other.example.org:1", testPin}},
		"duplicate address": {ok, {"other.example.org", ok.Address, testPin}},
		"no pin":            {{ok.Name, ok.Address, ""}},
		"upper-case pin":    {{ok.Name, ok.Address, strings.ToUpper(testPin)}},
		"upper-case name":   {{"R1.example.org", ok.Address, testPin}},
		"newline in name":   {{"r1.example.org\n", ok.Address, testPin}},
		"relay name":        {{RelayName(strings.Repeat("a", 40)), ok.Address, testPin}},
		"no port":           {{ok.Name, "r1.example.org", testPin}},
		"port 0":            {{ok.Name, "r1.example.org:0", testPin}},
		"port spelled 0443": {{ok.Name, "r1.example.org:0443", testPin}},
		"loopback":          {{ok.Name, "127.0.0.1:443", testPin}},
		"short loopback":    {{ok.Name, "127.1:443", testPin}},
		"mapped loopback":   {{ok.Name, "[::ffff:127.0.0.1]:443", testPin}},
		"private":           {{ok.Name, "10.0.0.1:443", testPin}},
		"metadata":          {{ok.Name, "169.254.169.254:80", testPin}},
		"zone":              {{ok.Name, "[fe80::1%eth0]:443", testPin}},
	}
	many := []ListedRelay{}
	for i := 0; i <= MaxListedRelays; i++ {
		n := "r" + strconv.Itoa(i) + ".example.org"
		many = append(many, ListedRelay{n, n + ":443", testPin})
	}
	bad["too many"] = many
	for name, relays := range bad {
		if _, err := SignRelayList(key, relays, 1, time.Now(), time.Hour, false); err == nil {
			t.Errorf("%s was signed", name)
		}
	}
	for name, f := range map[string]func() error{
		"version 0": func() error { _, err := SignRelayList(key, testRelays(), 0, time.Now(), time.Hour, false); return err },
		"no life":   func() error { _, err := SignRelayList(key, testRelays(), 1, time.Now(), 0, false); return err },
		"too long": func() error {
			_, err := SignRelayList(key, testRelays(), 1, time.Now(), MaxRelayListLife+time.Hour, false)
			return err
		},
	} {
		if f() == nil {
			t.Errorf("%s was signed", name)
		}
	}
	if _, err := ParseRelayDraft([]byte(`{"relays":[{"name":"a","address":"a:1","spki_sha256":"x","note":"y"}]}`)); err == nil {
		t.Error("a draft with an unknown field was accepted")
	}
}

func TestRelayBookRollbackAndSeenFile(t *testing.T) {
	dir := t.TempDir()
	key, pub := newAllowKey(t)
	key2, pub2 := newAllowKey(t)
	now := time.Now()
	path := filepath.Join(dir, "relays.json")
	put := func(b []byte) {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := RelayBookConfig{Path: path, Publisher: pub, AllowPrivate: true}
	v3, v4 := mustSign(t, key, 3, now, testRelays()...), mustSign(t, key, 4, now, testRelays()[:1]...)
	put(v3)
	b, err := NewRelayBook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	put(v4)
	if err := b.Refresh(); err != nil {
		t.Fatal(err)
	}
	put(v3)
	if err := b.Refresh(); !errors.Is(err, ErrRelayListRollback) {
		t.Fatalf("rollback while running: %v", err)
	}
	if eps, err := b.Relays(); err != nil || len(eps) != 1 {
		t.Fatalf("the newer list was dropped: %v %v", eps, err)
	}
	// SECURITY: deleting the seen file under a running agent does not help either.
	_ = os.Remove(path + ".seen")
	if err := b.Refresh(); !errors.Is(err, ErrRelayListRollback) {
		t.Fatalf("rollback with the seen file gone: %v", err)
	}
	put(v4)
	if _, err := NewRelayBook(cfg); err != nil {
		t.Fatal(err)
	}
	put(v3)
	if _, err := NewRelayBook(cfg); !errors.Is(err, ErrRelayListRollback) {
		t.Fatalf("rollback after a restart: %v", err)
	}
	put(mustSign(t, key, 4, now, testRelays()...)) // the same version, other content
	if _, err := NewRelayBook(cfg); !errors.Is(err, ErrRelayListConflict) {
		t.Fatalf("two lists of one version: %v", err)
	}
	// A person changes to their own publisher: its versions count on their own, and the first one's stay remembered.
	own := cfg
	own.Publisher = pub2
	put(mustSign(t, key2, 1, now, testRelays()[1:]...))
	if _, err := NewRelayBook(own); err != nil {
		t.Fatalf("own list: %v", err)
	}
	if _, err := NewRelayBook(cfg); !errors.Is(err, ErrRelayListSignature) {
		t.Fatalf("another publisher's list: %v", err)
	}
	put(v3)
	if _, err := NewRelayBook(cfg); !errors.Is(err, ErrRelayListRollback) {
		t.Fatalf("back at the first publisher, rollback: %v", err)
	}
	put(v4)
	if _, err := NewRelayBook(RelayBookConfig{Path: path, Publisher: pub, AllowPrivate: true, Only: []string{"nope.example.org"}}); err == nil {
		t.Error("an unlisted relay name was accepted")
	}
	seen := path + ".seen"
	orig, _ := os.ReadFile(seen)
	_ = os.WriteFile(seen, orig[:len(orig)-3], 0o600)
	if _, err := NewRelayBook(cfg); err == nil {
		t.Error("a damaged seen file was accepted")
	}
	_ = os.WriteFile(seen, orig, 0o600)
	if runtime.GOOS != "windows" {
		_ = os.Chmod(seen, 0o666)
		if _, err := NewRelayBook(cfg); err == nil {
			t.Error("a seen file that everyone can write was accepted")
		}
		_ = os.Remove(seen)
		_ = os.Symlink(filepath.Join(dir, "elsewhere"), seen)
		if _, err := NewRelayBook(cfg); err == nil {
			t.Error("a seen file that is a link was accepted")
		}
	}
}

// listRelay is one real relay on loopback with its own certificate.
type listRelay struct {
	relay *Relay
	entry ListedRelay
	cert  tls.Certificate
	stop  context.CancelFunc
}

func startListRelay(t *testing.T, name, addr string, cert *tls.Certificate) *listRelay {
	t.Helper()
	if cert == nil {
		c, _ := testCert(t)
		cert = &c
	}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	r, err := NewRelay(RelayConfig{Name: name, TLS: &tls.Config{Certificates: []tls.Certificate{*cert}}, DialAllowList: true,
		ConnectTimeout: 2 * time.Second, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go func() { _ = r.Serve(ctx, ln) }()
	return &listRelay{r, ListedRelay{name, ln.Addr().String(), SPKIPin(leaf)}, *cert, stop}
}

func (r *listRelay) routes() int { return r.relay.DialAllowMetrics().Routes }

// expectClosed fails unless c ends (not by the read deadline) within 5 s.
func expectClosed(t *testing.T, what string, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("%s: the stream is still open (%v)", what, err)
	}
}

func TestTunnelsOnEveryListedRelay(t *testing.T) {
	a, b := startListRelay(t, "a.test", "127.0.0.1:0", nil), startListRelay(t, "b.test", "127.0.0.1:0", nil)
	wrong, down := startListRelay(t, "wrong.test", "127.0.0.1:0", nil), startListRelay(t, "down.test", "127.0.0.1:0", nil)
	down.stop() // its port refuses connections until it is started again below
	wrong.entry.SPKI = a.entry.SPKI

	pubKey, publisher := newAllowKey(t)
	path := filepath.Join(t.TempDir(), "relays.json")
	write := func(version int64, relays ...ListedRelay) {
		if err := os.WriteFile(path, mustSign(t, pubKey, version, time.Now(), relays...), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(1, down.entry, wrong.entry, a.entry, b.entry)
	logs := &logSink{}
	var skew atomic.Int64 // moves the clock of the agent's book, for the expiry part
	book, err := newRelayBook(RelayBookConfig{Path: path, Publisher: publisher, AllowPrivate: true, Logf: logs.logf},
		func() time.Time { return time.Now().Add(time.Duration(skew.Load())) })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nodeKey, nodePub := newAllowKey(t)
	devKey, devPub := newAllowKey(t)
	dev2Key, dev2Pub := newAllowKey(t)
	allow, _ := NewDialAllowList([]ed25519.PublicKey{devPub, dev2Pub})
	reload, done := make(chan struct{}), make(chan error, 1)
	cfg := TunnelConfig{Key: nodeKey, Forward: map[int]string{7443: echoServer(t, ctx)}, DialAllow: allow, Logf: logs.logf}
	go func() { done <- RunTunnels(ctx, cfg, book, reload) }()
	waitAllow(t, "the node on both good relays", func() bool {
		return a.relay.DialAllowMetrics().AllowUpdates > 0 && b.relay.DialAllowMetrics().AllowUpdates > 0
	})

	dialer := func(key ed25519.PrivateKey, only ...string) *Dialer {
		bk, err := NewRelayBook(RelayBookConfig{Path: path, Publisher: publisher, AllowPrivate: true, Only: only})
		if err != nil {
			t.Fatal(err)
		}
		return &Dialer{RelaySource: bk.Relays, DialerKey: key, Target: nodePub, Timeout: 3 * time.Second}
	}
	to := RelayName(GatewayIDOf(nodePub)) + ":7443"
	mustDial := func(d *Dialer) net.Conn {
		t.Helper()
		c, err := d.DialContext(ctx, to)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		echoAllow(t, c, "hello")
		return c
	}
	// All relays: the dead and the wrongly pinned one come first and are only passed over; the next dial goes straight
	// to the relay that worked.
	all := dialer(devKey)
	mustDial(all)
	if l := all.lastRelay.Load(); l == nil || l.Name != "a.test" {
		t.Errorf("last relay %+v", l)
	}
	viaA, viaB, viaB2 := mustDial(dialer(devKey, "a.test")), mustDial(dialer(devKey, "b.test")), mustDial(dialer(dev2Key, "b.test"))
	// SECURITY: a wrong pin is refused, by the dialer and by the node, with nothing sent (CWE-295).
	if _, err := dialer(devKey, "wrong.test").DialContext(ctx, to); err == nil || !strings.Contains(err.Error(), "does not match its pin") {
		t.Errorf("wrongly pinned relay: %v", err)
	}
	if wrong.routes() != 0 || !strings.Contains(logs.all(), "does not match its pin") {
		t.Error("the node registered at a wrongly pinned relay, or did not say why not")
	}
	// The relay that was down comes back: only its own loop had to wait.
	back := startListRelay(t, "down.test", down.entry.Address, &down.cert)
	for end := time.Now().Add(20 * time.Second); back.routes() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the node did not return to the relay that came back")
		}
	}

	// SECURITY: one removal ends the device's sessions on every relay and leaves the other device's (CWE-613).
	if err := allow.Set([]ed25519.PublicKey{dev2Pub}); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, "removed device via a", viaA)
	expectClosed(t, "removed device via b", viaB)
	echoAllow(t, viaB2, "still here")
	for _, r := range []string{"a.test", "b.test", "down.test"} {
		if _, err := dialer(devKey, r).DialContext(ctx, to); !errors.Is(err, ErrOffline) {
			t.Errorf("removed device via %s: %v, want offline", r, err)
		}
	}

	// A newer list without b: the node leaves b and b's live stream ends; a keeps working.
	write(2, a.entry)
	reload <- struct{}{}
	expectClosed(t, "stream through a relay that left the list", viaB2)
	waitAllow(t, "leaving b", func() bool { return b.routes() == 0 && back.routes() == 0 })
	viaA2 := mustDial(dialer(dev2Key))

	// A broken file changes nothing; once the last good list has expired, every tunnel and stream ends (fail closed).
	_ = os.WriteFile(path, []byte("{}"), 0o644)
	reload <- struct{}{}
	echoAllow(t, viaA2, "unchanged")
	skew.Store(int64(2 * time.Hour))
	reload <- struct{}{}
	expectClosed(t, "stream after the list expired", viaA2)
	waitAllow(t, "leaving a", func() bool { return a.routes() == 0 })
	if _, err := book.Relays(); !errors.Is(err, ErrRelayListExpired) {
		t.Errorf("expired book: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("RunTunnels did not end")
	}
	// SECURITY: this file's own log lines name relays, never addresses (CWE-532). Dial errors come from net and may.
	for _, l := range strings.Split(logs.all(), "\n") {
		if strings.HasPrefix(l, "reach relays") && strings.Contains(l, "127.0.0.1") {
			t.Errorf("address in log: %s", l)
		}
	}
}

// Relays do not know of each other: a node on relay a is offline at relay b, for a listed device too.
func TestListedRelaysNeverForwardToEachOther(t *testing.T) {
	a, b := startListRelay(t, "a.test", "127.0.0.1:0", nil), startListRelay(t, "b.test", "127.0.0.1:0", nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nodeKey, nodePub := newAllowKey(t)
	devKey, devPub := newAllowKey(t)
	allow, _ := NewDialAllowList([]ed25519.PublicKey{devPub})
	go func() {
		_ = RunTunnel(ctx, TunnelConfig{RelayAddr: a.entry.Address, RelayName: "a.test", RelayPin: spkiPinPrefix + a.entry.SPKI, Key: nodeKey,
			Forward: map[int]string{7443: echoServer(t, ctx)}, DialAllow: allow, Logf: func(string, ...any) {}})
	}()
	waitAllow(t, "registration at a", func() bool { return a.relay.DialAllowMetrics().AllowUpdates > 0 })
	d := &Dialer{Relays: []RelayEndpoint{{Addr: b.entry.Address, Name: "b.test", Pin: spkiPinPrefix + b.entry.SPKI}}, DialerKey: devKey, Timeout: 3 * time.Second}
	if _, err := d.DialDevice(ctx, nodePub, 7443); !errors.Is(err, ErrOffline) {
		t.Fatalf("via b: %v, want offline", err)
	}
}

func TestListedRelayTLSAndAddressRules(t *testing.T) {
	a := startListRelay(t, "a.test", "127.0.0.1:0", nil)
	_, port, _ := net.SplitHostPort(a.entry.Address)
	ctx := context.Background()
	good := RelayEndpoint{Addr: a.entry.Address, Name: "a.test", Pin: spkiPinPrefix + a.entry.SPKI}
	c, err := dialEndpoint(ctx, good, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	// SECURITY: a malformed or empty pin never means "no check" (CWE-295, CWE-636).
	for _, pin := range []string{spkiPinPrefix, spkiPinPrefix + "zz", spkiPinPrefix + a.entry.SPKI[:62], a.entry.SPKI, ""} {
		ep := good
		ep.Pin = pin
		if c, err := dialEndpoint(ctx, ep, nil, time.Second); err == nil {
			_ = c.Close()
			t.Errorf("pin %q was accepted", pin)
		}
	}
	// SECURITY: a listed host name that resolves to loopback is not contacted unless private relays are allowed (CWE-918).
	ep := good
	ep.Addr, ep.PublicOnly = net.JoinHostPort("localhost", port), true
	if _, err := dialEndpoint(ctx, ep, nil, time.Second); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("localhost: %v", err)
	}
}

func TestRunTunnelsRefusesOtherPaths(t *testing.T) {
	key, pub := newAllowKey(t)
	path := filepath.Join(t.TempDir(), "relays.json")
	_ = os.WriteFile(path, mustSign(t, key, 1, time.Now(), testRelays()...), 0o644)
	book, err := NewRelayBook(RelayBookConfig{Path: path, Publisher: pub, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	ok := TunnelConfig{Key: key, Forward: map[int]string{1: "127.0.0.1:1"}, Logf: func(string, ...any) {}}
	for name, f := range map[string]func(*TunnelConfig){
		"punch":      func(c *TunnelConfig) { c.Punch = true },
		"relay":      func(c *TunnelConfig) { c.RelayAddr, c.RelayName = "x:1", "x" },
		"CA":         func(c *TunnelConfig) { c.RootCAs = x509.NewCertPool() },
		"rendezvous": func(c *TunnelConfig) { c.Rendezvous = []RendezvousEndpoint{{}} },
		"no forward": func(c *TunnelConfig) { c.Forward = nil },
		"no key":     func(c *TunnelConfig) { c.Key = nil },
	} {
		c := ok
		f(&c)
		if RunTunnels(context.Background(), c, book, nil) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A dialer set up for one node refuses every other id instead of dialling it anonymously.
	d := &Dialer{Target: pub, DialerKey: key, Relays: []RelayEndpoint{{Addr: "127.0.0.1:1", Name: "x"}}}
	if _, err := d.DialGateway(context.Background(), strings.Repeat("a", 40), 1); err == nil || !strings.Contains(err.Error(), "another gateway") {
		t.Errorf("other gateway: %v", err)
	}
}
