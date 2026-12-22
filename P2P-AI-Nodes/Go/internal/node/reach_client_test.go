package node

// reach_client_test.go: tests of the Go node's own reach dialer (ADR-026 phase 6, reach_client.go). A real relay
// (internal/reach.Relay) and a real gateway-side tunnel (reach.RunTunnel) run on loopback; the node reaches the
// gateway's TLS server through them with no p2preach process, discovery probes a gateway that names only its relay
// host, and auto mode hands the advert's relays to the dialer. Config refusals cover every rule of validateReach.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// reachTestCA makes a throwaway CA and a leaf for the given names / IPs, signed by it. Returns the leaf and the CA's
// PEM (for ca_file) and pool.
func reachTestCA(t *testing.T, dns []string, ips []net.IP) (tls.Certificate, []byte, *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "reach test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: dns, IPAddresses: ips,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pool
}

// reachRig is a loopback relay plus a tunnel for gateway key `key` that forwards port 8090 to target.
type reachRig struct {
	relayURL string
	caFile   string // the relay's private CA, PEM
	pool     *x509.CertPool
}

func startReachRig(t *testing.T, ctx context.Context, key []byte, target string, opts ...func(*reach.TunnelConfig)) reachRig {
	t.Helper()
	cert, caPEM, pool := reachTestCA(t, nil, []net.IP{net.ParseIP("127.0.0.1")})
	r, err := reach.NewRelay(reach.RelayConfig{Name: "127.0.0.1", TLS: &tls.Config{Certificates: []tls.Certificate{cert}},
		ConnectTimeout: 2 * time.Second, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = r.Serve(ctx, ln) }()
	caFile := filepath.Join(t.TempDir(), "relay-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	reg := make(chan struct{}, 4)
	tc := reach.TunnelConfig{RelayAddr: ln.Addr().String(), RelayName: "127.0.0.1", RootCAs: pool,
		Key: key, Forward: map[int]string{8090: target}, Logf: func(string, ...any) {},
		OnRegistered: func() { reg <- struct{}{} }}
	for _, opt := range opts {
		opt(&tc)
	}
	go func() { _ = reach.RunTunnel(ctx, tc) }()
	select {
	case <-reg:
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel did not register")
	}
	return reachRig{relayURL: "https://" + ln.Addr().String(), caFile: caFile, pool: pool}
}

// TestGatewayClientThroughOwnRelayDialer: the node's gateway client reaches a gateway behind NAT through the relay with
// no p2preach process: TLS to the relay is checked against ca_file (the relay private-CA option), and the gateway's
// own TLS is checked end to end inside the tunnel for its relay name.
func TestGatewayClientThroughOwnRelayDialer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gw := newTestGW(t, 9, 0)
	id := reach.GatewayIDOf(gw.pub)
	if id != gw.id {
		t.Fatalf("id rules differ: %s vs %s", id, gw.id)
	}
	// The gateway's TLS server, with a certificate for its relay name from its own CA.
	gwCert, gwCAPEM, _ := reachTestCA(t, []string{reach.RelayName(id)}, nil)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "path": r.URL.Path})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{gwCert}}
	srv.StartTLS()
	defer srv.Close()
	rig := startReachRig(t, ctx, gw.priv, srv.Listener.Addr().String())
	gwCA := filepath.Join(t.TempDir(), "gw-ca.pem")
	if err := os.WriteFile(gwCA, gwCAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	off := false
	r := ReachConfig{Relays: []string{rig.relayURL}, CAFile: rig.caFile, AllowPrivateRelay: true, Punch: &off}
	base := "https://" + reach.RelayName(id) + ":8090"
	c, err := NewGatewayClientReach(base, TLSConfig{CAFile: gwCA}, 5*time.Second, "", r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.JSON("GET", "/v1/hello-through-relay", nil, nil)
	if err != nil || got["ok"] != true || got["path"] != "/v1/hello-through-relay" {
		t.Fatalf("through relay: %v %v", got, err)
	}
	// SECURITY: without the relay's private CA, TLS to the relay fails (CWE-295).
	r.CAFile = ""
	c2, err := NewGatewayClientReach(base, TLSConfig{CAFile: gwCA}, 3*time.Second, "", r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.JSON("GET", "/x", nil, nil); err == nil {
		t.Fatal("relay with an unknown CA was trusted")
	}
	// SECURITY: the gateway's TLS is still checked inside the tunnel: the system roots do not know its CA (CWE-295).
	r.CAFile = rig.caFile
	c3, _ := NewGatewayClientReach(base, TLSConfig{}, 3*time.Second, "", r)
	if _, err := c3.JSON("GET", "/x", nil, nil); err == nil {
		t.Fatal("gateway certificate from an unknown CA was trusted inside the tunnel")
	}
	// SECURITY: the dialer reaches only relay names; a normal host never goes through a relay (CWE-441).
	if _, err := NewGatewayClientReach("https://gateway.example.org:8090", TLSConfig{}, time.Second, "", r); err == nil {
		t.Fatal("reach accepted a non-relay gateway URL")
	}
	if _, err := NewGatewayClientReach(base, TLSConfig{}, time.Second, "http://127.0.0.1:3128", r); err == nil {
		t.Fatal("reach and gateway_proxy accepted together")
	}
}

// TestGatewayClientDeviceKeyThroughAllowListRelay: with dialer_key_file and gateway_public_key the node's own dialer
// passes a relay in dial allow-list mode (SHP-N2); without them, or with a key the gateway did not list, the same relay
// refuses it.
func TestGatewayClientDeviceKeyThroughAllowListRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gwPub, gwKey, _ := ed25519.GenerateKey(rand.Reader)
	name := reach.RelayName(reach.GatewayIDOf(gwPub))
	gwCert, gwCAPEM, _ := reachTestCA(t, []string{name}, nil)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{gwCert}}
	srv.StartTLS()
	defer srv.Close()
	dir := t.TempDir()
	cert, pin, err := reach.LoadOrCreateRelayCert(filepath.Join(dir, "relay"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	quiet := func(string, ...any) {}
	relay, err := reach.NewRelay(reach.RelayConfig{Name: "127.0.0.1", TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, DialAllowList: true, Logf: quiet})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = relay.Serve(ctx, ln) }()
	// The node's identity key file is the device key, as a fleet log would list it.
	keyFile, otherKey := filepath.Join(dir, "node.key"), filepath.Join(dir, "other.key")
	id, err := LoadOrCreateIdentity(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(otherKey); err != nil {
		t.Fatal(err)
	}
	seed, err := reach.LoadSeedKey(keyFile)
	if err != nil {
		t.Fatalf("the identity key is not a device key file: %v (%T)", err, id)
	}
	allow, _ := reach.NewDialAllowList([]ed25519.PublicKey{seed.Public().(ed25519.PublicKey)})
	go func() {
		_ = reach.RunTunnel(ctx, reach.TunnelConfig{RelayAddr: ln.Addr().String(), RelayName: "127.0.0.1", RelayPin: pin, Key: gwKey,
			Forward: map[int]string{8090: srv.Listener.Addr().String()}, DialAllow: allow, Logf: quiet})
	}()
	for end := time.Now().Add(5 * time.Second); relay.DialAllowMetrics().AllowUpdates == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the gateway did not register")
		}
	}
	gwCA := filepath.Join(dir, "gw-ca.pem")
	_ = os.WriteFile(gwCA, gwCAPEM, 0o600)
	off := false
	r := ReachConfig{Relays: []string{"https://" + ln.Addr().String() + "/pin/" + pin}, AllowPrivateRelay: true, Punch: &off,
		DialerKeyFile: keyFile, GatewayPublicKey: base64.StdEncoding.EncodeToString(gwPub)}
	get := func(r ReachConfig) error {
		c, err := NewGatewayClientReach("https://"+name+":8090", TLSConfig{CAFile: gwCA}, 5*time.Second, "", r)
		if err != nil {
			return err
		}
		_, err = c.JSON("GET", "/x", nil, nil)
		return err
	}
	if err := get(r); err != nil {
		t.Fatalf("with the device key: %v", err)
	}
	unlisted, anonymous, missing := r, r, r
	unlisted.DialerKeyFile = otherKey
	anonymous.DialerKeyFile, anonymous.GatewayPublicKey = "", ""
	missing.DialerKeyFile = filepath.Join(dir, "none")
	for what, bad := range map[string]ReachConfig{"unlisted key": unlisted, "no key": anonymous, "missing key file": missing} {
		if get(bad) == nil {
			t.Errorf("%s reached the gateway", what)
		}
	}
}

// TestDiscoverProbesAndJoinsRelayedGateway: a gateway behind NAT whose advert names only its relay host is probed
// through its signed relays (before phase 6 it always failed the probe), and auto mode fills cfg.reach from the advert
// so the node's own dialer can join it.
func TestDiscoverProbesAndJoinsRelayedGateway(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gw := newTestGW(t, 10, 0)
	rig := startReachRig(t, ctx, gw.priv, gw.srv.Listener.Addr().String())
	old := discoveryRelayRoots
	discoveryRelayRoots = rig.pool
	defer func() { discoveryRelayRoots = old }()
	sum := sha256.Sum256(gw.srv.Certificate().Raw)
	name := "https://" + reach.RelayName(gw.id) + ":8090"
	ad := gw.advert(t, func(m map[string]any) {
		m["endpoints"] = map[string]any{"api": name + "/", "attach": name + "/", "probe": name + "/v1/probe"}
		m["reach"] = map[string]any{"relays": []any{rig.relayURL + "/"}, "rendezvous": []any{}}
		m["enrollment"], m["node_gateway_id"], m["node_public_key"] = "open", "nat-gw", strings.Repeat("cd", 32)
		m["tls_pin_sha256"] = hex.EncodeToString(sum[:])
	})
	dir := dirServer(t, ad)
	cfg := discCfg(dir.URL)
	cfg.Discovery, cfg.DiscoveryProbes = "auto", 2
	now := func() time.Time { return time.Unix(dNow, 0) }
	got, pick, err := ResolveAuto(ctx, cfg, now, trustClient(dir), true)
	if err != nil {
		t.Fatalf("relayed gateway not picked: %v", err)
	}
	if pick.GatewayID != gw.id || len(pick.Relays) != 1 || pick.MedianMS <= 0 {
		t.Fatalf("pick: %+v", pick)
	}
	if !got.Reach.Active() || got.Reach.Relays[0] != rig.relayURL+"/" || got.GatewayURL != name {
		t.Fatalf("auto mode did not hand the relays to the dialer: %+v", got.Reach)
	}
	// A normal gateway picked later never keeps the relayed gateway's relays (CWE-441).
	gw2 := newTestGW(t, 11, 0)
	dir2 := dirServer(t, gw2.advert(t, func(m map[string]any) { m["enrollment"] = "open" }))
	cfg2 := got
	cfg2.DiscoveryDirectories = []string{dir2.URL}
	got2, _, _, err := ReselectAutoWith(ctx, cfg2, "", now, trustClient(dir2, gw2.srv), true, NewGatewayHistory())
	if err != nil || got2.Reach.Active() {
		t.Fatalf("relays carried over to a direct gateway: %+v %v", got2.Reach, err)
	}
	// SECURITY: without a usable relay (a dead one) the relayed gateway still fails the probe, nothing is picked.
	dead := gw.advert(t, func(m map[string]any) {
		m["endpoints"] = map[string]any{"api": name + "/", "attach": name + "/", "probe": name + "/v1/probe"}
		m["reach"] = map[string]any{"relays": []any{"https://127.0.0.1:1/"}, "rendezvous": []any{}}
		m["enrollment"] = "open"
	})
	dir3 := dirServer(t, dead)
	cfg.DiscoveryDirectories = []string{dir3.URL}
	list, rejected := Discover(ctx, cfg, now, trustClient(dir3), true)
	if len(list) != 0 || rejected[gw.id] != "probe failed" {
		t.Fatalf("dead relay: %v %v", list, rejected)
	}
}

// TestReachConfigValidation covers every refusal of validateReach.
func TestReachConfigValidation(t *testing.T) {
	id := strings.Repeat("a", 40)
	relayURL := "https://" + id + ".reach.p2p-ai.invalid:8090"
	off := false
	dir := t.TempDir()
	secret, loose := filepath.Join(dir, "turn-secret"), filepath.Join(dir, "turn-loose")
	_ = os.WriteFile(secret, []byte("test-only-turn-shared-secret-0123456789"), 0o600)
	_ = os.WriteFile(loose, []byte("test-only-turn-shared-secret-0123456789"), 0o600)
	_ = os.Chmod(loose, 0o666)
	cases := []struct {
		name  string
		r     ReachConfig
		url   string
		proxy string
		auto  bool
		ok    bool
	}{
		{"off", ReachConfig{}, "https://gw.example.org", "", false, true},
		{"relay", ReachConfig{Relays: []string{"https://relay.example.org"}}, relayURL, "", false, true},
		{"rendezvous only", ReachConfig{Rendezvous: []string{"https://rv.example.org"}, STUN: []string{"stun.example.org:3478"}}, relayURL, "", false, true},
		{"rendezvous only, no stun", ReachConfig{Rendezvous: []string{"https://rv.example.org"}}, relayURL, "", false, false},
		{"rendezvous, punch off", ReachConfig{Relays: []string{"https://relay.example.org"}, Rendezvous: []string{"https://rv.example.org"}, Punch: &off}, relayURL, "", false, false},
		{"normal gateway url", ReachConfig{Relays: []string{"https://relay.example.org"}}, "https://gw.example.org", "", false, false},
		{"plain http", ReachConfig{Relays: []string{"https://relay.example.org"}}, "http://" + id + ".reach.p2p-ai.invalid:8090", "", false, false},
		{"with proxy", ReachConfig{Relays: []string{"https://relay.example.org"}}, relayURL, "http://127.0.0.1:3128", false, false},
		{"auto", ReachConfig{Relays: []string{"https://relay.example.org"}}, "", "", true, false},
		{"private relay", ReachConfig{Relays: []string{"https://10.0.0.1"}}, relayURL, "", false, false},
		{"private relay allowed", ReachConfig{Relays: []string{"https://10.0.0.1"}, AllowPrivateRelay: true}, relayURL, "", false, true},
		{"relay is a relay name", ReachConfig{Relays: []string{relayURL}}, relayURL, "", false, false},
		{"duplicate", ReachConfig{Relays: []string{"https://relay.example.org", "https://relay.example.org"}}, relayURL, "", false, false},
		{"five relays", ReachConfig{Relays: []string{"https://a.example", "https://b.example", "https://c.example", "https://d.example", "https://e.example"}}, relayURL, "", false, false},
		{"http relay", ReachConfig{Relays: []string{"http://relay.example.org"}}, relayURL, "", false, false},
		{"bad stun", ReachConfig{Relays: []string{"https://relay.example.org"}, STUN: []string{"stun.example.org"}}, relayURL, "", false, false},
		{"stun without relay", ReachConfig{STUN: []string{"stun.example.org:3478"}}, relayURL, "", false, false},
		{"missing ca file", ReachConfig{Relays: []string{"https://relay.example.org"}, CAFile: filepath.Join(t.TempDir(), "none.pem")}, relayURL, "", false, false},
		// phase 7: reach.turn
		{"turn borrow", ReachConfig{Relays: []string{"https://relay.example.org"}, TURN: &ReachTURNConfig{Borrow: true}}, relayURL, "", false, true},
		{"turn borrow in auto mode", ReachConfig{TURN: &ReachTURNConfig{Borrow: true}}, "", "", true, true},
		{"turn own", ReachConfig{Relays: []string{"https://relay.example.org"}, TURN: &ReachTURNConfig{URLs: []string{"turns:turn.example.org"}, SecretFile: secret, TTLSeconds: 300}}, relayURL, "", false, true},
		{"turn empty", ReachConfig{Relays: []string{"https://relay.example.org"}, TURN: &ReachTURNConfig{}}, relayURL, "", false, false},
		{"turn without relay", ReachConfig{TURN: &ReachTURNConfig{Borrow: true}}, "https://gw.example.org", "", false, false},
		{"turn with punch off", ReachConfig{Relays: []string{"https://relay.example.org"}, Punch: &off, TURN: &ReachTURNConfig{Borrow: true}}, relayURL, "", false, false},
		{"turn no secret", ReachConfig{Relays: []string{"https://relay.example.org"}, TURN: &ReachTURNConfig{URLs: []string{"turn:turn.example.org"}}}, relayURL, "", false, false},
		{"turn bad url", ReachConfig{Relays: []string{"https://relay.example.org"}, TURN: &ReachTURNConfig{URLs: []string{"stun:turn.example.org"}, SecretFile: secret}}, relayURL, "", false, false},
		{"turn ttl", ReachConfig{Relays: []string{"https://relay.example.org"}, TURN: &ReachTURNConfig{URLs: []string{"turn:turn.example.org"}, SecretFile: secret, TTLSeconds: 30}}, relayURL, "", false, false},
		// SHP-N3: reach.require_post_quantum is about the connection, so it needs https and nothing else.
		{"post-quantum, relay", ReachConfig{Relays: []string{"https://relay.example.org"}, RequirePostQuantum: true}, relayURL, "", false, true},
		{"post-quantum, direct https", ReachConfig{RequirePostQuantum: true}, "https://gw.example.org", "", false, true},
		{"post-quantum, gateway_proxy", ReachConfig{RequirePostQuantum: true}, "https://gw.example.org", "http://127.0.0.1:3128", false, true},
		{"post-quantum, auto mode", ReachConfig{RequirePostQuantum: true}, "", "", true, true},
		{"post-quantum, plain http", ReachConfig{RequirePostQuantum: true}, "http://gw.example.org", "", false, false},
		{"turn world-writable secret", ReachConfig{Relays: []string{"https://relay.example.org"}, TURN: &ReachTURNConfig{URLs: []string{"turn:turn.example.org"}, SecretFile: loose}}, relayURL, "", false, runtime.GOOS == "windows"},
	}
	// SHP-N2/N4: the device key for allow-list relays.
	gwPub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk := base64.StdEncoding.EncodeToString(gwPub)
	keyURL := "https://" + reach.RelayName(reach.GatewayIDOf(gwPub)) + ":8090"
	relays, on := []string{"https://relay.example.org"}, true
	for name, tc := range map[string]struct {
		r   ReachConfig
		url string
		ok  bool
	}{
		"device key":                {ReachConfig{Relays: relays, DialerKeyFile: "node.key", GatewayPublicKey: pk}, keyURL, true},
		"device key, other gateway": {ReachConfig{Relays: relays, DialerKeyFile: "node.key", GatewayPublicKey: pk}, relayURL, false},
		"device key alone":          {ReachConfig{Relays: relays, DialerKeyFile: "node.key"}, keyURL, false},
		"gateway key alone":         {ReachConfig{Relays: relays, GatewayPublicKey: pk}, keyURL, false},
		"bad gateway key":           {ReachConfig{Relays: relays, DialerKeyFile: "node.key", GatewayPublicKey: "x"}, keyURL, false},
		"device key and punch":      {ReachConfig{Relays: relays, DialerKeyFile: "node.key", GatewayPublicKey: pk, Punch: &on}, keyURL, false},
		"device key and rendezvous": {ReachConfig{Relays: relays, Rendezvous: []string{"https://rv.example.org"}, DialerKeyFile: "node.key", GatewayPublicKey: pk}, keyURL, false},
		"device key, no relay":      {ReachConfig{DialerKeyFile: "node.key", GatewayPublicKey: pk}, keyURL, false},
	} {
		if err := validateReach(tc.r, "reach", tc.url, "", false); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, err, tc.ok)
		}
	}
	for _, tc := range cases {
		err := validateReach(tc.r, "reach", tc.url, tc.proxy, tc.auto)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	// Through ParseConfig: a fixed relayed gateway with the block; the same block in auto mode is refused.
	good := `{"node_name":"n","gateway_url":"` + relayURL + `","gateway_id":"g","gateway_public_key_hex":"` + strings.Repeat("11", 32) + `","reach":{"relays":["https://relay.example.org"],"punch":false}}`
	if c, err := ParseConfig([]byte(good)); err != nil || !c.Reach.Active() || c.Reach.punchOn() {
		t.Fatalf("parse: %+v %v", c.Reach, err)
	}
	bad := `{"node_name":"n","discovery":"auto","discovery_directories":["https://dir.example.org"],"reach":{"relays":["https://relay.example.org"]}}`
	if _, err := ParseConfig([]byte(bad)); err == nil {
		t.Fatal("reach accepted in auto mode")
	}
	// SECURITY: a string "false" cannot set punch (strict types, CWE-1287).
	if _, err := ParseConfig([]byte(strings.Replace(good, `"punch":false`, `"punch":"false"`, 1))); err == nil {
		t.Fatal("string punch accepted")
	}
	// SHP-N3: the same for require_post_quantum: on, or a start error, never silently off.
	if c, err := ParseConfig([]byte(strings.Replace(good, `"punch":false`, `"require_post_quantum":true`, 1))); err != nil || !c.Reach.RequirePostQuantum {
		t.Fatalf("require_post_quantum not read: %+v %v", c.Reach, err)
	}
	for _, v := range []string{`"on"`, `"true"`, `1`} {
		if _, err := ParseConfig([]byte(strings.Replace(good, `"punch":false`, `"require_post_quantum":`+v, 1))); err == nil {
			t.Fatalf("require_post_quantum %s accepted", v)
		}
	}
}
