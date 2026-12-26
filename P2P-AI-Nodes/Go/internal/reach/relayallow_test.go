package reach

// relayallow_test.go: tests of the relay's dial allow-list mode (SHP-N2, relayallow.go), all in process on loopback.
//
// Covered: an allowed device reaches the gateway; an unlisted device and an absent route get the same "offline"
// answer without any work at the gateway (no oracle, CWE-203/CWE-204); the anonymous DIAL and PUNCH verbs answer as for
// an absent gateway; removing a device closes its live session at once (CWE-613); bad, replayed and malformed proofs
// are refused (CWE-287, CWE-294, CWE-20); per-source, per-route, rate, bandwidth and idle caps (CWE-400, CWE-770);
// memory-only state that goes with the control channel; a gateway with a list refuses an open relay (fail closed);
// logs and counters carry no address, route id or key (CWE-532).

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// newAllowKey returns a fresh Ed25519 key and its public half.
func newAllowKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, pub
}

// waitAllow polls cond for up to 5 s.
func waitAllow(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// startAllowTunnel runs a tunnel for key with list, forwarding port 7443 to an echo server, until ctx ends; it
// returns once the relay holds the route and has received updates allow messages in total.
func startAllowTunnel(t *testing.T, h *harness, ctx context.Context, key ed25519.PrivateKey, list *DialAllowList, updates uint64) {
	t.Helper()
	target := echoServer(t, ctx)
	go func() {
		_ = RunTunnel(ctx, TunnelConfig{RelayAddr: h.relayAddr, RelayName: testRelayName, RootCAs: h.pool, Key: key,
			Forward: map[int]string{7443: target}, Logf: h.logs.logf, DialAllow: list})
	}()
	waitAllow(t, "allow list at the relay", func() bool { return h.relay.DialAllowMetrics().AllowUpdates >= updates })
}

func (h *harness) deviceDialer(key ed25519.PrivateKey) *Dialer {
	return &Dialer{Relays: []RelayEndpoint{{Addr: h.relayAddr, Name: testRelayName}}, RootCAs: h.pool,
		Timeout: 3 * time.Second, DialerKey: key}
}

// echoAllow writes msg and expects it back.
func echoAllow(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(msg))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != msg {
		t.Fatalf("echo failed: %v", err)
	}
	_ = c.SetReadDeadline(time.Time{})
}

// rawDialK runs a DIALK exchange by hand: proof is called with the relay's nonce and returns the message to send.
// It returns the relay's answer line ("" when the relay just closes).
func rawDialK(t *testing.T, h *harness, line string, proof func(nonce string) controlMsg) string {
	t.Helper()
	c, err := dialRelay(context.Background(), h.relayAddr, testRelayName, "", h.pool, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, line+"\n")
	br := bufio.NewReader(c)
	first, err := br.ReadString('\n')
	if err != nil {
		return ""
	}
	if !strings.HasPrefix(first, "{") {
		return strings.TrimSpace(first) // refused before the challenge
	}
	var ch controlMsg
	if ch, err = readMsg(bufio.NewReader(strings.NewReader(first))); err != nil || ch.T != "challenge" || ch.Relay != testRelayName {
		t.Fatalf("bad challenge %q", first)
	}
	if err := writeMsg(c, proof(ch.Nonce)); err != nil {
		return ""
	}
	s, _ := br.ReadString('\n')
	return strings.TrimSpace(s)
}

// signedProof is a correct proof by key for route and port at the test relay.
func signedProof(key ed25519.PrivateKey, route string, port int) func(string) controlMsg {
	return func(nonce string) controlMsg {
		return controlMsg{T: "dial", PublicKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, dialPayload(nonce, testRelayName, route, port)))}
	}
}

func allowMode(c *RelayConfig) { c.DialAllowList = true }

func TestDialAllowAllowDenyAndNoOracle(t *testing.T) {
	h := newHarness(t, allowMode, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gwKey, gwPub := newAllowKey(t)
	devA, devAPub := newAllowKey(t)
	devB, _ := newAllowKey(t)
	list, err := NewDialAllowList([]ed25519.PublicKey{devAPub})
	if err != nil {
		t.Fatal(err)
	}
	startAllowTunnel(t, h, ctx, gwKey, list, 1)

	// The listed device reaches the gateway, end to end.
	c, err := h.deviceDialer(devA).DialDevice(ctx, gwPub, 7443)
	if err != nil {
		t.Fatalf("allowed device: %v", err)
	}
	echoAllow(t, c, strings.Repeat("ciphertext-", 5000))
	_ = c.Close()

	// An unlisted device and an absent route: the same error, the same answer line, and no work at the gateway.
	_, absentPub := newAllowKey(t)
	t0 := time.Now()
	_, errDenied := h.deviceDialer(devB).DialDevice(ctx, gwPub, 7443)
	dDenied := time.Since(t0)
	t0 = time.Now()
	_, errAbsent := h.deviceDialer(devA).DialDevice(ctx, absentPub, 7443)
	dAbsent := time.Since(t0)
	if !errors.Is(errDenied, ErrOffline) || !errors.Is(errAbsent, ErrOffline) {
		t.Fatalf("want offline for both: denied=%v absent=%v", errDenied, errAbsent)
	}
	route := RouteIDOf(gwPub)
	lineDenied := rawDialK(t, h, "DIALK "+route+" 7443", signedProof(devB, route, 7443))
	absent := RouteIDOf(absentPub)
	lineAbsent := rawDialK(t, h, "DIALK "+absent+" 7443", signedProof(devB, absent, 7443))
	if lineDenied != "ERR offline" || lineAbsent != lineDenied {
		t.Fatalf("answers differ: denied=%q absent=%q", lineDenied, lineAbsent)
	}
	// SECURITY: neither waits for the gateway (the connect timeout is 700 ms), so timing does not split them (CWE-208).
	if dDenied > 500*time.Millisecond || dAbsent > 500*time.Millisecond {
		t.Errorf("offline answers too slow: denied=%v absent=%v", dDenied, dAbsent)
	}
	if n := strings.Count(h.logs.all(), "reach tunnel kind=connect"); n != 1 {
		t.Errorf("the gateway saw %d connects, want 1 (only the allowed device)", n)
	}

	// The anonymous verbs answer as for an absent gateway, for a registered gateway too.
	gwID := GatewayIDOf(gwPub)
	if got, want := rawLine(t, h, "DIAL "+gwID+" 7443"), rawLine(t, h, "DIAL "+strings.Repeat("ab", 20)+" 7443"); got != "ERR no_gateway" || got != want {
		t.Errorf("legacy DIAL: registered=%q absent=%q", got, want)
	}
	m := h.relay.DialAllowMetrics()
	if m.DialsOK != 1 || m.DialsOffline != 4 || m.Routes != 1 {
		t.Errorf("metrics %+v", m)
	}
	// SECURITY: logs carry no address, route id or device key (CWE-532).
	logs := h.logs.all()
	for _, bad := range []string{"127.0.0.1", route, base64.StdEncoding.EncodeToString(devAPub)} {
		if strings.Contains(logs, bad) {
			t.Errorf("logs contain %q:\n%s", bad, logs)
		}
	}
}

func TestDialAllowPunchRefusedInAllowMode(t *testing.T) {
	h := newHarness(t, allowMode, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gwKey, gwPub := newAllowKey(t)
	list, _ := NewDialAllowList(nil)
	startAllowTunnel(t, h, ctx, gwKey, list, 1)
	c, err := dialRelay(ctx, h.relayAddr, testRelayName, "", h.pool, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, "PUNCH "+GatewayIDOf(gwPub)+"\n")
	m, err := readMsg(bufio.NewReader(c))
	if err != nil || m.T != "error" || m.Code != "no_gateway" {
		t.Fatalf("punch in allow mode: %+v %v", m, err)
	}
}

func TestDialAllowRevocationClosesLiveSession(t *testing.T) {
	h := newHarness(t, allowMode, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gwKey, gwPub := newAllowKey(t)
	devA, devAPub := newAllowKey(t)
	devC, devCPub := newAllowKey(t)
	list, _ := NewDialAllowList([]ed25519.PublicKey{devAPub, devCPub})
	startAllowTunnel(t, h, ctx, gwKey, list, 1)
	a, err := h.deviceDialer(devA).DialDevice(ctx, gwPub, 7443)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	cc, err := h.deviceDialer(devC).DialDevice(ctx, gwPub, 7443)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	echoAllow(t, a, "before")
	echoAllow(t, cc, "before")
	waitAllow(t, "two live sessions", func() bool { return h.relay.DialAllowMetrics().Sessions == 2 })

	// Remove device A: its live stream ends at once; device C's stream is untouched.
	start := time.Now()
	if err := list.Set([]ed25519.PublicKey{devCPub}); err != nil {
		t.Fatal(err)
	}
	_ = a.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := a.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked session still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("revoked session was not closed (read timed out)")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("revocation took %v", d)
	}
	echoAllow(t, cc, "after")
	waitAllow(t, "revocation metric", func() bool {
		m := h.relay.DialAllowMetrics()
		return m.SessionsRevoked == 1 && m.AllowUpdates >= 2
	})
	m := h.relay.DialAllowMetrics()
	if m.SessionsRevoked != 1 || m.AllowUpdates < 2 {
		t.Errorf("metrics %+v", m)
	}
	// A new dial by the removed device hears offline.
	if _, err := h.deviceDialer(devA).DialDevice(ctx, gwPub, 7443); !errors.Is(err, ErrOffline) {
		t.Errorf("removed device: %v", err)
	}
}

func TestDialAllowBadProofs(t *testing.T) {
	h := newHarness(t, allowMode, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gwKey, gwPub := newAllowKey(t)
	devA, devAPub := newAllowKey(t)
	devB, _ := newAllowKey(t)
	list, _ := NewDialAllowList([]ed25519.PublicKey{devAPub})
	startAllowTunnel(t, h, ctx, gwKey, list, 1)
	route := RouteIDOf(gwPub)
	aPub := base64.StdEncoding.EncodeToString(devAPub)
	cases := map[string]func(string) controlMsg{
		// The allowed key named, but signed by another key (impersonation, CWE-287).
		"wrong signer": func(n string) controlMsg {
			return controlMsg{T: "dial", PublicKey: aPub,
				Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(devB, dialPayload(n, testRelayName, route, 7443)))}
		},
		// Signed for another port, another route, another relay or another nonce (replay, CWE-294).
		"other port":  func(n string) controlMsg { return signedProof(devA, route, 7444)(n) },
		"other route": func(n string) controlMsg { return signedProof(devA, strings.Repeat("0", 64), 7443)(n) },
		"other relay": func(n string) controlMsg {
			return controlMsg{T: "dial", PublicKey: aPub,
				Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(devA, dialPayload(n, "other.test", route, 7443)))}
		},
		"old nonce": func(string) controlMsg { return signedProof(devA, route, 7443)(strings.Repeat("1", 64)) },
		// Strict shape (CWE-20): extra fields, non-canonical base64, wrong type.
		"extra field": func(n string) controlMsg { m := signedProof(devA, route, 7443)(n); m.Port = 7443; return m },
		"bad key":     func(n string) controlMsg { m := signedProof(devA, route, 7443)(n); m.PublicKey = "AAAA"; return m },
		"wrong type":  func(n string) controlMsg { m := signedProof(devA, route, 7443)(n); m.T = "register"; return m },
	}
	for name, proof := range cases {
		if got := rawDialK(t, h, "DIALK "+route+" 7443", proof); got != "ERR bad_request" {
			t.Errorf("%s: got %q", name, got)
		}
	}
	// Malformed request lines never get a challenge.
	for _, line := range []string{"DIALK " + strings.ToUpper(route) + " 7443", "DIALK " + route + " 07443", "DIALK " + route,
		"DIALK " + route[:40] + " 7443", "DIALK " + route + " 70000"} {
		if got := rawLine(t, h, line); got != "ERR bad_request" {
			t.Errorf("%q: got %q", line, got)
		}
	}
	// The correct proof still works after all that.
	if got := rawDialK(t, h, "DIALK "+route+" 7443", signedProof(devA, route, 7443)); got != "OK" {
		t.Errorf("good proof: %q", got)
	}
	if m := h.relay.DialAllowMetrics(); m.DialsBadProof != uint64(len(cases)+5) {
		t.Errorf("bad proofs counted %d", m.DialsBadProof)
	}
}

func TestDialAllowCaps(t *testing.T) {
	t.Run("per source", func(t *testing.T) {
		h := newHarness(t, func(c *RelayConfig) { c.DialAllowList = true; c.MaxPerSource = 1 }, true)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gwKey, gwPub := newAllowKey(t)
		dev, devPub := newAllowKey(t)
		list, _ := NewDialAllowList([]ed25519.PublicKey{devPub})
		startAllowTunnel(t, h, ctx, gwKey, list, 1)
		c, err := h.deviceDialer(dev).DialDevice(ctx, gwPub, 7443)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, err = h.deviceDialer(dev).DialDevice(ctx, gwPub, 7443)
		if !errors.Is(err, ErrRelayRefused) || !strings.Contains(err.Error(), "rate_limited") {
			t.Errorf("second session from the same source: %v", err)
		}
	})
	t.Run("per route", func(t *testing.T) {
		h := newHarness(t, func(c *RelayConfig) { c.DialAllowList = true; c.MaxPerGW = 1 }, true)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gwKey, gwPub := newAllowKey(t)
		dev, devPub := newAllowKey(t)
		other, otherPub := newAllowKey(t)
		list, _ := NewDialAllowList([]ed25519.PublicKey{devPub, otherPub})
		startAllowTunnel(t, h, ctx, gwKey, list, 1)
		c, err := h.deviceDialer(dev).DialDevice(ctx, gwPub, 7443)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, err = h.deviceDialer(other).DialDevice(ctx, gwPub, 7443)
		if !errors.Is(err, ErrRelayRefused) || !strings.Contains(err.Error(), "busy") {
			t.Errorf("second session on a full route: %v", err)
		}
	})
	t.Run("dials per minute", func(t *testing.T) {
		h := newHarness(t, func(c *RelayConfig) { c.DialAllowList = true; c.DialsPerMin = 2 }, true)
		dev, _ := newAllowKey(t)
		_, absentPub := newAllowKey(t)
		ctx := context.Background()
		for range 2 {
			if _, err := h.deviceDialer(dev).DialDevice(ctx, absentPub, 7443); !errors.Is(err, ErrOffline) {
				t.Fatalf("within budget: %v", err)
			}
		}
		if _, err := h.deviceDialer(dev).DialDevice(ctx, absentPub, 7443); !errors.Is(err, ErrRelayRefused) ||
			!strings.Contains(err.Error(), "rate_limited") {
			t.Errorf("over budget: %v", err)
		}
	})
	t.Run("bandwidth", func(t *testing.T) {
		h := newHarness(t, func(c *RelayConfig) { c.DialAllowList = true; c.RouteBytesPerSec = 64 << 10 }, true)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gwKey, gwPub := newAllowKey(t)
		dev, devPub := newAllowKey(t)
		list, _ := NewDialAllowList([]ed25519.PublicKey{devPub})
		startAllowTunnel(t, h, ctx, gwKey, list, 1)
		c, err := h.deviceDialer(dev).DialDevice(ctx, gwPub, 7443)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// 96 KiB each way = 192 KiB through a 64 KiB/s bucket that starts full: at least about 2 s.
		msg := strings.Repeat("x", 96<<10)
		start := time.Now()
		go func() { _, _ = io.WriteString(c, msg) }()
		b := make([]byte, len(msg))
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < 1200*time.Millisecond {
			t.Errorf("bandwidth cap not applied: 192 KiB in %v", d)
		}
	})
	t.Run("idle", func(t *testing.T) {
		h := newHarness(t, func(c *RelayConfig) { c.DialAllowList = true; c.IdleTimeout = 300 * time.Millisecond }, true)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gwKey, gwPub := newAllowKey(t)
		dev, devPub := newAllowKey(t)
		list, _ := NewDialAllowList([]ed25519.PublicKey{devPub})
		startAllowTunnel(t, h, ctx, gwKey, list, 1)
		c, err := h.deviceDialer(dev).DialDevice(ctx, gwPub, 7443)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		echoAllow(t, c, "hi")
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Error("idle stream not closed")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Error("idle stream not closed by the relay")
		}
	})
}

func TestDialAllowMemoryOnly(t *testing.T) {
	h := newHarness(t, allowMode, true)
	gwKey, gwPub := newAllowKey(t)
	dev, devPub := newAllowKey(t)
	list, _ := NewDialAllowList([]ed25519.PublicKey{devPub})
	tctx, stopTunnel := context.WithCancel(context.Background())
	startAllowTunnel(t, h, tctx, gwKey, list, 1)
	c, err := h.deviceDialer(dev).DialDevice(context.Background(), gwPub, 7443)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoAllow(t, c, "hi")

	// The gateway leaves: the route, its list and its live sessions go with the control channel.
	stopTunnel()
	waitAllow(t, "route dropped", func() bool { m := h.relay.DialAllowMetrics(); return m.Routes == 0 && m.Sessions == 0 })
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("session outlived its route")
	}
	if _, err := h.deviceDialer(dev).DialDevice(context.Background(), gwPub, 7443); !errors.Is(err, ErrOffline) {
		t.Errorf("after the gateway left: %v", err)
	}

	// The same gateway comes back with an empty list: the old list was not kept anywhere, nobody may dial.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	empty, _ := NewDialAllowList(nil)
	updates := h.relay.DialAllowMetrics().AllowUpdates
	startAllowTunnel(t, h, ctx2, gwKey, empty, updates+1)
	if _, err := h.deviceDialer(dev).DialDevice(context.Background(), gwPub, 7443); !errors.Is(err, ErrOffline) {
		t.Errorf("old list survived: %v", err)
	}

	// A fresh relay knows nothing (no file, no store).
	h2 := newHarness(t, allowMode, true)
	if m := h2.relay.DialAllowMetrics(); m != (DialAllowMetrics{}) {
		t.Errorf("fresh relay has state: %+v", m)
	}
}

func TestDialAllowGatewayRefusesOpenRelay(t *testing.T) {
	h := newHarness(t, nil, true) // allow-list mode off
	gwKey, _ := newAllowKey(t)
	list, _ := NewDialAllowList(nil)
	cfg := mustTunnelCfg(t, h, gwKey)
	cfg.DialAllow = list
	err := tunnelOnce(context.Background(), cfg, make(chan struct{}, 1), nil)
	var refused *refusedError
	if !errors.As(err, &refused) || refused.code != "dial_allow_unsupported" {
		t.Fatalf("want dial_allow_unsupported, got %v", err)
	}
	if h.relay.Registered(GatewayIDOf(gwKey.Public().(ed25519.PublicKey))) {
		t.Error("registered at an open relay")
	}
	// The library refuses a list next to a path around the relay.
	bad := cfg
	bad.Punch = true
	if _, err := tunnelDefaults(bad); err == nil {
		t.Error("allow-list with punch accepted")
	}
}

func TestDialAllowStrictLists(t *testing.T) {
	var keys []ed25519.PublicKey
	var texts []string
	for range MaxDialAllowKeys + 1 {
		_, pub := newAllowKey(t)
		keys = append(keys, pub)
		texts = append(texts, base64.StdEncoding.EncodeToString(pub))
	}
	if _, err := NewDialAllowList(keys); err == nil {
		t.Error("65 keys accepted")
	}
	if _, err := NewDialAllowList([]ed25519.PublicKey{make([]byte, 31)}); err == nil {
		t.Error("short key accepted")
	}
	if _, ok := parseAllowMsg(controlMsg{T: "allow", Keys: texts}); ok {
		t.Error("allow message with 65 keys accepted")
	}
	if _, ok := parseAllowMsg(controlMsg{T: "allow", Keys: texts[:2], Port: 1}); ok {
		t.Error("allow message with an extra field accepted")
	}
	if _, ok := parseAllowMsg(controlMsg{T: "allow", Keys: []string{strings.TrimRight(texts[0], "=")}}); ok {
		t.Error("non-canonical key accepted")
	}
	if m, ok := parseAllowMsg(controlMsg{T: "allow", Keys: []string{texts[0], texts[0]}}); !ok || len(m) != 1 {
		t.Error("duplicates not folded")
	}
	// The full 64-key list fits in one allow message.
	full, err := NewDialAllowList(keys[:MaxDialAllowKeys])
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	fullMsg, _ := full.message()
	if err := writeMsg(&sb, fullMsg); err != nil || sb.Len() > maxAllowMsg {
		t.Errorf("64-key message is %d bytes (limit %d): %v", sb.Len(), maxAllowMsg, err)
	}
	// File parsing: comments, blank lines; any bad line fails the whole file.
	got, err := ParseDialAllowKeys("# devices\n" + texts[0] + "  # laptop\n\n" + texts[1] + "\n")
	if err != nil || len(got) != 2 {
		t.Errorf("parse: %v %d", err, len(got))
	}
	if _, err := ParseDialAllowKeys(texts[0] + "\nnot-a-key\n"); err == nil {
		t.Error("bad line accepted")
	}
	if _, err := ParseDialAllowKeys(strings.Join(texts, "\n")); err == nil {
		t.Error("65-key file accepted")
	}
}

func TestDialAllowBadListEndsRegistration(t *testing.T) {
	h := newHarness(t, allowMode, true)
	gwKey, gwPub := newAllowKey(t)
	c, err := dialRelay(context.Background(), h.relayAddr, testRelayName, "", h.pool, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, "TUNNEL\n")
	br := bufio.NewReader(c)
	ch, err := readMsg(br)
	if err != nil || !ch.DialAllow {
		t.Fatalf("challenge %+v %v", ch, err)
	}
	_ = writeMsg(c, signRegistration(gwKey, ch.Nonce, testRelayName))
	if ok, err := readMsg(br); err != nil || ok.T != "ok" {
		t.Fatalf("register: %+v %v", ok, err)
	}
	id := GatewayIDOf(gwPub)
	if !h.relay.Registered(id) {
		t.Fatal("not registered")
	}
	_ = writeMsg(c, controlMsg{T: "allow", Keys: []string{"AAAA"}})
	waitAllow(t, "registration ended", func() bool { return !h.relay.Registered(id) })
}
