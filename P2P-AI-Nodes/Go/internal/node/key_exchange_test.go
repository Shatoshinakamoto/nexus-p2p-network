package node

// key_exchange_test.go: the node names the key exchange of its gateway connection and can refuse a classical one (plan
// row SHP-N3, key_exchange.go, docs/features/reach-post-quantum.md). A real relay, a real gateway-side agent and a mock
// gateway behind TLS run on loopback.
//
// Security cases: with reach.require_post_quantum on, a gateway without the hybrid gets no request at all (no session
// token, no prompt), over a relay and directly; the reason is in the log and in /status; a refusal by the gateway side
// is named; certificate and pin checks stay in force; auto mode never picks a gateway the node would refuse; reach_mode
// and auto mode keep the setting.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// kexGateway is a mock gateway behind TLS whose certificate names its relay name and 127.0.0.1.
type kexGateway struct {
	*testGW               // its key and gateway id
	mock     *MockGateway // answers hello, auth and heartbeats
	tls      *httptest.Server
	caFile   string
	pin      string
	requests atomic.Int64 // HTTP requests that reached the gateway
}

// startKexGateway starts it. mod changes the server's TLS settings (nil = Go's defaults, which have the hybrid).
func startKexGateway(t *testing.T, seed byte, mod func(*tls.Config)) *kexGateway {
	t.Helper()
	g := &kexGateway{testGW: newTestGW(t, seed, 0), mock: NewMockGateway()}
	t.Cleanup(g.mock.Close)
	cert, caPEM, _ := reachTestCA(t, []string{reach.RelayName(g.id)}, []net.IP{net.ParseIP("127.0.0.1")})
	g.tls = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.requests.Add(1)
		g.mock.Server.Config.Handler.ServeHTTP(w, r)
	}))
	g.tls.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	if mod != nil {
		mod(g.tls.TLS)
	}
	g.tls.Config.ErrorLog = log.New(io.Discard, "", 0)
	g.tls.StartTLS()
	t.Cleanup(g.tls.Close)
	sum := sha256.Sum256(cert.Certificate[0])
	g.pin = hex.EncodeToString(sum[:])
	g.caFile = filepath.Join(t.TempDir(), "gw-ca.pem")
	if err := os.WriteFile(g.caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return g
}

func (g *kexGateway) relayName() string { return "https://" + reach.RelayName(g.id) + ":8090" }

// newKexNode is a node for the gateway g at url with the given reach block and extra config keys.
func newKexNode(t *testing.T, g *kexGateway, url string, r map[string]any, extra map[string]any) *Node {
	t.Helper()
	ol := NewMockOllama(map[string]string{"llama3.2:1b": d1})
	t.Cleanup(ol.Close)
	m := map[string]any{"node_name": "t", "gateway_url": url, "gateway_id": "gw-1", "gateway_public_key_hex": hexStr(g.mock.Pub),
		"identity_key_file": filepath.Join(t.TempDir(), "k"), "ollama_url": ol.URL, "status_listen": "", "tls": map[string]any{"ca_file": g.caFile},
		"hardware": map[string]any{"cpu_cores": 4, "ram_gb": 16}, "max_cpu_util_pct": 100, "max_ram_util_pct": 100,
		"workspace_root": t.TempDir(), "reach": r}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	cfg, err := ParseConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Shutdown)
	return n
}

func onlyX25519(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }
func onlyTLS12(c *tls.Config)  { c.MaxVersion = tls.VersionTLS12 }

// TestNodeKeyExchangeWithItsGateway: over a relay and directly, against a gateway with the hybrid, one without it and
// one with TLS 1.2 only, with the switch off and on.
func TestNodeKeyExchangeWithItsGateway(t *testing.T) {
	for _, tc := range []struct {
		name    string
		gateway func(*tls.Config)
		relayed bool
		require bool
		word    string // in /status after one try
		reason  string // of the refusal, in the log; empty when the node registers
	}{
		{"relay, hybrid", nil, true, false, reach.KeyExchangeHybrid, ""},
		{"relay, hybrid, required", nil, true, true, reach.KeyExchangeHybrid, ""},
		{"relay, classical", onlyX25519, true, false, reach.KeyExchangeClassical, ""},
		{"relay, classical, required", onlyX25519, true, true, keyExchangeRefused, "post_quantum_required"},
		// A device-to-device session is TLS 1.3 only, with the switch off too; here the gateway ends it itself.
		{"relay, TLS 1.2", onlyTLS12, true, false, keyExchangeRefused, "no_tls13"},
		{"relay, TLS 1.2, required", onlyTLS12, true, true, keyExchangeRefused, "no_tls13"},
		{"direct, hybrid", nil, false, false, reach.KeyExchangeHybrid, ""},
		{"direct, hybrid, required", nil, false, true, reach.KeyExchangeHybrid, ""},
		{"direct, classical", onlyX25519, false, false, reach.KeyExchangeClassical, ""},
		{"direct, classical, required", onlyX25519, false, true, keyExchangeRefused, "post_quantum_required"},
		{"direct, TLS 1.2", onlyTLS12, false, false, reach.KeyExchangeClassical, ""},
		{"direct, TLS 1.2, required", onlyTLS12, false, true, keyExchangeRefused, "post_quantum_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			out := captureLog(t)
			g := startKexGateway(t, 21, tc.gateway)
			url, r := g.tls.URL, map[string]any{"require_post_quantum": tc.require}
			if tc.relayed {
				rig := startReachRig(t, ctx, g.priv, g.tls.Listener.Addr().String())
				url = g.relayName()
				r["relays"], r["ca_file"], r["allow_private_relay"], r["punch"] = []string{rig.relayURL}, rig.caFile, true, false
			}
			n := newKexNode(t, g, url, r, nil)
			if w := n.Status()["gateway_key_exchange"]; w != "" {
				t.Fatalf("before the first connection: %q", w)
			}
			err := n.Register()
			if works := tc.reason == ""; (err == nil) != works || n.Registered() != works {
				t.Fatalf("register: %v", err)
			}
			if w := n.Status()["gateway_key_exchange"]; w != tc.word {
				t.Errorf("status word %q, want %q", w, tc.word)
			}
			if tc.reason == "" {
				if !strings.Contains(out.String(), `key_exchange="`+tc.word+`"`) || strings.Contains(out.String(), "refused") {
					t.Errorf("the connection in the log:\n%s", out)
				}
				return
			}
			if !strings.Contains(out.String(), "tls: refused gateway session host=") || !strings.Contains(out.String(), "reason="+tc.reason+" ") {
				t.Errorf("the refusal in the log:\n%s", out)
			}
			// SECURITY: a refused gateway got no request: no enrolment token, no session token, no prompt.
			if got := g.requests.Load(); got != 0 {
				t.Errorf("%d requests reached the refused gateway", got)
			}
			// A second try is refused too, and does not repeat the line.
			lines := strings.Count(out.String(), "tls: refused gateway session")
			if n.Register() == nil || strings.Count(out.String(), "tls: refused gateway session") != lines {
				t.Errorf("second try:\n%s", out)
			}
		})
	}
}

// TestNodeNamesARefusalOfTheGatewaySide: the serving agent requires the hybrid and this node has none (it is built with
// an old Go, or restricted); the node says who refused.
func TestNodeNamesARefusalOfTheGatewaySide(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := captureLog(t)
	g := startKexGateway(t, 22, nil)
	rig := startReachRig(t, ctx, g.priv, g.tls.Listener.Addr().String(), func(c *reach.TunnelConfig) { c.RequirePostQuantum = true })
	r := map[string]any{"relays": []string{rig.relayURL}, "ca_file": rig.caFile, "allow_private_relay": true, "punch": false}
	n := newKexNode(t, g, g.relayName(), r, nil)
	onlyX25519(n.gw.hc.Transport.(*http.Transport).TLSClientConfig)
	if err := n.Register(); err == nil {
		t.Fatal("a classical node got past an agent that requires the hybrid")
	}
	if w := n.Status()["gateway_key_exchange"]; w != keyExchangeRefused || !strings.Contains(out.String(), "reason=refused_by_gateway_side") ||
		g.requests.Load() != 0 {
		t.Fatalf("word %q, %d requests, log:\n%s", w, g.requests.Load(), out)
	}
	// The same agent serves a node with the hybrid.
	if err := newKexNode(t, g, g.relayName(), r, nil).Register(); err != nil {
		t.Fatal(err)
	}
}

// TestKeyExchangeCheckKeepsCertificateChecks: the check adds a refusal and replaces none: a wrong pin, and a CA that did
// not sign the gateway's certificate, are refused as before, with the hybrid in place.
func TestKeyExchangeCheckKeepsCertificateChecks(t *testing.T) {
	g := startKexGateway(t, 23, nil)
	captureLog(t)
	get := func(c TLSConfig) error {
		cl, err := NewGatewayClientReach(g.tls.URL, c, 5*time.Second, "", ReachConfig{RequirePostQuantum: true})
		if err != nil {
			return err
		}
		_, err = cl.JSON("POST", "/v1/node/hello", map[string]any{"client_nonce_hex": "00", "identity": map[string]any{"public_key_hex": "00"}}, nil)
		return err
	}
	for name, c := range map[string]TLSConfig{"CA": {CAFile: g.caFile}, "pin only": {PinSHA256: g.pin, PinOnly: true}, "CA and pin": {CAFile: g.caFile, PinSHA256: g.pin}} {
		if err := get(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	before := g.requests.Load()
	wrong := strings.Repeat("ab", 32)
	for name, c := range map[string]TLSConfig{"no CA": {}, "other CA": {CAFile: otherCAFile(t)}, "wrong pin only": {PinSHA256: wrong, PinOnly: true},
		"wrong pin": {CAFile: g.caFile, PinSHA256: wrong}} {
		if get(c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if g.requests.Load() != before {
		t.Error("a request reached a gateway whose certificate was refused")
	}
	// SECURITY: plain http has no key exchange; the client is not even made (CWE-319).
	if _, err := NewGatewayClientReach("http://127.0.0.1:1", TLSConfig{}, time.Second, "", ReachConfig{RequirePostQuantum: true}); err == nil {
		t.Error("plain http accepted")
	}
}

// TestUpstreamKeyExchangeInStatus: each gateway of a node has its own word in the upstreams list.
func TestUpstreamKeyExchangeInStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	captureLog(t)
	g1, g2 := startKexGateway(t, 24, nil), startKexGateway(t, 25, onlyX25519)
	g2.mock.ID, g2.mock.GatewayIDRep = "gw-2", "gw-2"
	rig := startReachRig(t, ctx, g1.priv, g1.tls.Listener.Addr().String())
	n := newKexNode(t, g1, g1.relayName(),
		map[string]any{"relays": []string{rig.relayURL}, "ca_file": rig.caFile, "allow_private_relay": true, "punch": false},
		map[string]any{"upstreams": []any{map[string]any{"name": "gw2", "gateway_url": g2.tls.URL, "gateway_id": "gw-2",
			"gateway_public_key_hex": hexStr(g2.mock.Pub), "tls": map[string]any{"ca_file": g2.caFile}}}})
	if err := n.Register(); err != nil {
		t.Fatal(err)
	}
	if err := n.Sessions()[0].Register(); err != nil {
		t.Fatal(err)
	}
	// As a reader of GET /status sees it.
	var st struct {
		Main      string `json:"gateway_key_exchange"`
		Upstreams []struct {
			Name        string `json:"name"`
			KeyExchange string `json:"key_exchange"`
		} `json:"upstreams"`
	}
	b, _ := json.Marshal(n.Status())
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, u := range st.Upstreams {
		got[u.Name] = u.KeyExchange
	}
	if st.Main != reach.KeyExchangeHybrid || got[MainUpstream] != reach.KeyExchangeHybrid || got["gw2"] != reach.KeyExchangeClassical {
		t.Fatalf("%q %v", st.Main, got)
	}
}

// TestDiscoveryHonoursRequirePostQuantum: with the switch on, a probe refuses what the join would refuse, for a relayed
// and for a directly reached gateway, with a reason a person can read; and auto mode carries the switch over to the
// gateway it picks.
func TestDiscoveryHonoursRequirePostQuantum(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := func() time.Time { return time.Unix(dNow, 0) }
	for _, relayed := range []bool{true, false} {
		for _, classical := range []bool{false, true} {
			name := map[bool]string{true: "relayed", false: "direct"}[relayed] + map[bool]string{true: ", classical", false: ", hybrid"}[classical]
			t.Run(name, func(t *testing.T) {
				gw := newTestGW(t, 26, 0)
				// The probe answers of newTestGW, behind TLS settings of our own.
				srv := httptest.NewUnstartedServer(gw.srv.Config.Handler)
				srv.Config.ErrorLog = log.New(io.Discard, "", 0)
				if srv.TLS = new(tls.Config); classical {
					onlyX25519(srv.TLS)
				}
				srv.StartTLS()
				defer srv.Close()
				sum := sha256.Sum256(srv.Certificate().Raw)
				base, reachBlock := srv.URL, map[string]any(nil)
				if relayed {
					rig := startReachRig(t, ctx, gw.priv, srv.Listener.Addr().String())
					old := discoveryRelayRoots
					discoveryRelayRoots = rig.pool
					defer func() { discoveryRelayRoots = old }()
					base = "https://" + reach.RelayName(gw.id) + ":8090"
					reachBlock = map[string]any{"relays": []any{rig.relayURL + "/"}, "rendezvous": []any{}}
				}
				dir := dirServer(t, gw.advert(t, func(m map[string]any) {
					m["endpoints"] = map[string]any{"api": base + "/", "attach": base + "/", "probe": base + "/v1/probe"}
					if relayed {
						m["reach"] = reachBlock
					}
					m["enrollment"], m["tls_pin_sha256"] = "open", hex.EncodeToString(sum[:])
				}))
				for _, require := range []bool{false, true} {
					cfg := discCfg(dir.URL)
					cfg.Discovery, cfg.DiscoveryProbes, cfg.Reach = "auto", 1, ReachConfig{RequirePostQuantum: require}
					got, pick, err := ResolveAuto(ctx, cfg, now, trustClient(dir), true)
					if classical && require {
						list, rejected := Discover(ctx, cfg, now, trustClient(dir), true)
						if err == nil || len(list) != 0 || rejected[gw.id] != probeNoPostQuantum {
							t.Fatalf("a gateway the node would refuse was picked: %v %v", err, rejected)
						}
						continue
					}
					if err != nil || pick.GatewayID != gw.id || got.Reach.RequirePostQuantum != require || got.Reach.Active() != relayed {
						t.Fatalf("require=%v: %+v %v", require, got.Reach, err)
					}
				}
			})
		}
	}
}

// TestReachModeKeepsRequirePostQuantum: the ceiling drops paths, never a refusal the operator asked for (CWE-636).
func TestReachModeKeepsRequirePostQuantum(t *testing.T) {
	base := `{"node_name":"n","gateway_url":"https://gw.example.org","gateway_id":"g",` + rmKey +
		`,"upstreams":[{"name":"gw2","gateway_url":"https://gw2.example.org","gateway_id":"g2","gateway_public_key_hex":"` + strings.Repeat("22", 32) +
		`","reach":{"require_post_quantum":true}}]`
	for _, mode := range []string{"auto", "public", "off"} {
		c, err := ParseConfig([]byte(base + `,"reach":{"require_post_quantum":true},"reach_mode":"` + mode + `"}`))
		if err != nil || !c.Reach.RequirePostQuantum || !c.Upstreams[0].Reach.RequirePostQuantum || len(c.ReachModeOff) != 0 {
			t.Errorf("%s: %+v off=%v %v", mode, c.Reach, c.ReachModeOff, err)
		}
	}
	// With paths in the block they go, and the setting stays.
	c := Defaults()
	c.GatewayURL, c.ReachMode = "https://gw.example.org", "public"
	c.Reach = ReachConfig{TURN: &ReachTURNConfig{Borrow: true}, RequirePostQuantum: true}
	if err := applyReachMode(&c); err != nil || c.Reach.TURN != nil || !c.Reach.RequirePostQuantum || strings.Join(c.ReachModeOff, ",") != "reach" {
		t.Errorf("%+v off=%v %v", c.Reach, c.ReachModeOff, err)
	}
}
