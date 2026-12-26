// main_test.go -- tests of p2pegress's configuration parsing (docs/commands/p2pegress.md).
//
// Security: the settings are the volunteer's trusted input, but every one fails closed when out of range
// (NIST CM-6, CWE-20); these tests pin the ranges, so a later change to a ceiling is a visible, reviewed
// change.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/egress"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// TestMaxConnSecondsRange checks the tunnel lifetime setting: default, both ends of the range, and the
// first value outside each end.
func TestMaxConnSecondsRange(t *testing.T) {
	cases := []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"", 120 * time.Second, true},
		{"5", 5 * time.Second, true},
		{"900", 900 * time.Second, true},
		{"14400", 4 * time.Hour, true},
		{"4", 0, false},
		{"14401", 0, false},
		{"1e3", 0, false},
	}
	for _, c := range cases {
		t.Setenv("P2P_EGRESS_MODE", "docs")
		t.Setenv("P2P_EGRESS_ALLOW_DEFAULTS", "0")
		t.Setenv("P2P_EGRESS_ALLOW_HOSTS", ".microsoft.com")
		t.Setenv("P2P_EGRESS_MAX_CONN_S", c.value)
		cfg, _, err := loadConfig()
		if c.ok {
			if err != nil {
				t.Errorf("MAX_CONN_S=%q: unexpected error %v", c.value, err)
			} else if cfg.MaxConnTime != c.want {
				t.Errorf("MAX_CONN_S=%q: got %v, want %v", c.value, cfg.MaxConnTime, c.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "P2P_EGRESS_MAX_CONN_S") {
			t.Errorf("MAX_CONN_S=%q: want a P2P_EGRESS_MAX_CONN_S error, got %v", c.value, err)
		}
	}
}

// TestMicrosoftOnlyAllowList checks the configuration compose.windows.yml gives the Windows VM's proxy: the
// built-in list off and only names below microsoft.com allowed.
func TestMicrosoftOnlyAllowList(t *testing.T) {
	t.Setenv("P2P_EGRESS_MODE", "docs")
	t.Setenv("P2P_EGRESS_ALLOW_DEFAULTS", "0")
	t.Setenv("P2P_EGRESS_ALLOW_HOSTS", ".microsoft.com")
	t.Setenv("P2P_EGRESS_MAX_CONN_S", "14400")
	cfg, _, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	for _, host := range []string{"www.microsoft.com", "software-static.download.prss.microsoft.com", "go.microsoft.com"} {
		if !cfg.Policy.Allow.Match(host) {
			t.Errorf("%s should be allowed", host)
		}
	}
	for _, host := range []string{"archive.org", "dl.bobpony.com", "microsoft.com.example.org", "evilmicrosoft.com", "pypi.org"} {
		if cfg.Policy.Allow.Match(host) {
			t.Errorf("%s should not be allowed", host)
		}
	}
}

// TestGatewayModeReachRelays: P2P_EGRESS_REACH_RELAYS turns on the relay-name dialer (ADR-026 phase 1) and every
// bad value stops the start (fail closed, NIST CM-6).
func TestGatewayModeReachRelays(t *testing.T) {
	t.Setenv("P2P_EGRESS_GATEWAY_TARGETS", "0123456789abcdef0123456789abcdef01234567.reach.p2p-ai.invalid:8090")
	cfg, _, err := loadRelayConfig()
	if err != nil || cfg.ReachDial != nil {
		t.Fatalf("no relays: %v, dialer set %v", err, cfg.ReachDial != nil)
	}
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://relay.example.org/, https://relay2.example.org:8443/")
	if cfg, _, err = loadRelayConfig(); err != nil || cfg.ReachDial == nil {
		t.Fatalf("relays: %v", err)
	}
	for _, bad := range []string{"http://relay.example.org/", "https://10.0.0.1/", "https://a.org/ https://b.org/ https://c.org/ https://d.org/ https://e.org/"} {
		t.Setenv("P2P_EGRESS_REACH_RELAYS", bad)
		if _, _, err := loadRelayConfig(); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// SECURITY: the private-address switch also decides where a relay's name may lead (CWE-918).
	for _, private := range []bool{false, true} {
		if d, err := buildReachDialer("x", "https://relay.example.org/", "", reachShared{}, private); err != nil || d.PublicOnly == private {
			t.Errorf("private %v: %v", private, err)
		}
	}
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://relay.example.org/")
	t.Setenv("P2P_EGRESS_REACH_CA", t.TempDir()+"/missing.pem")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("missing CA file accepted")
	}
	t.Setenv("P2P_EGRESS_REACH_CA", "")
	// Phase 3b: a rendezvous beside the relays, or alone with STUN servers.
	t.Setenv("P2P_EGRESS_REACH_RENDEZVOUS", "https://hub.example.org:8443/")
	if cfg, _, err = loadRelayConfig(); err != nil || cfg.ReachDial == nil {
		t.Fatalf("relay plus rendezvous: %v", err)
	}
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("rendezvous only without STUN accepted")
	}
	t.Setenv("P2P_EGRESS_REACH_STUN", "stun.example.org:3478")
	if cfg, _, err = loadRelayConfig(); err != nil || cfg.ReachDial == nil {
		t.Fatalf("rendezvous only: %v", err)
	}
	for k, bad := range map[string]string{"P2P_EGRESS_REACH_STUN": "stun.example.org", "P2P_EGRESS_REACH_RENDEZVOUS": "http://hub.example.org/",
		"P2P_EGRESS_REACH_PUNCH": "0"} {
		prev := os.Getenv(k)
		t.Setenv(k, bad)
		if _, _, err := loadRelayConfig(); err == nil {
			t.Errorf("accepted %s=%q", k, bad)
		}
		t.Setenv(k, prev)
	}
	t.Setenv("P2P_EGRESS_REACH_RENDEZVOUS", "https://10.0.0.1/")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("private rendezvous accepted")
	}
}

// SHP-N2/N4: the device key for a relay in dial allow-list mode. Both settings or neither, relays only, and the dialer
// then refuses every other gateway instead of dialling it anonymously (CWE-636, CWE-441).
func TestGatewayModeDeviceKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	other := strings.Repeat("a", 40) + reach.ReachSuffix + ":8090"
	keyFile := filepath.Join(t.TempDir(), "device-key")
	if _, _, err := reach.LoadOrCreateSeedKey(keyFile); err != nil {
		t.Fatal(err)
	}
	t.Setenv("P2P_EGRESS_GATEWAY_TARGETS", reach.RelayName(reach.GatewayIDOf(pub))+":8090")
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://relay.example.org/")
	t.Setenv("P2P_EGRESS_REACH_DIALER_KEY_FILE", keyFile)
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("a device key without the gateway key was accepted")
	}
	t.Setenv("P2P_EGRESS_REACH_GATEWAY_KEY", base64.StdEncoding.EncodeToString(pub))
	cfg, _, err := loadRelayConfig()
	if err != nil || cfg.ReachDial == nil {
		t.Fatalf("device key: %v", err)
	}
	if _, err := cfg.ReachDial(context.Background(), other); err == nil || !strings.Contains(err.Error(), "another gateway") {
		t.Errorf("another gateway: %v", err)
	}
	for k, bad := range map[string]string{"P2P_EGRESS_REACH_GATEWAY_KEY": "x", "P2P_EGRESS_REACH_DIALER_KEY_FILE": keyFile + ".none",
		"P2P_EGRESS_REACH_RELAYS": "", "P2P_EGRESS_REACH_RENDEZVOUS": "https://hub.example.org/"} {
		prev := os.Getenv(k)
		t.Setenv(k, bad)
		if _, _, err := loadRelayConfig(); err == nil {
			t.Errorf("accepted %s=%q", k, bad)
		}
		t.Setenv(k, prev)
	}
}

// ADR-039 follow-up: P2P_EGRESS_REACH_EXTRA gives each extra relayed gateway (a node's extra upstream) its own relays
// and rendezvous. Hostile cases: malformed entries, bad or repeated ids, too many entries, private or plain-http URLs,
// rendezvous without STUN (CWE-20, CWE-918, CWE-770); a relay name with no dialer is refused, never sent through
// another gateway's relays (CWE-441).
func TestGatewayModeReachExtra(t *testing.T) {
	idA, idB := strings.Repeat("a", 40), strings.Repeat("b", 40)
	t.Setenv("P2P_EGRESS_GATEWAY_TARGETS", idA+".reach.p2p-ai.invalid:8090,"+idB+".reach.p2p-ai.invalid:8090")
	t.Setenv("P2P_EGRESS_REACH_EXTRA", idA+"|https://relay.example.org/|;"+idB+"||https://hub.example.org/")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Fatal("a rendezvous-only extra without STUN accepted")
	}
	t.Setenv("P2P_EGRESS_REACH_STUN", "stun.example.org:3478")
	cfg, _, err := loadRelayConfig()
	if err != nil || cfg.ReachDial == nil {
		t.Fatalf("extras only: %v", err)
	}
	// No default dialer: a relay name that is not listed is refused at once, without touching any relay.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := cfg.ReachDial(ctx, strings.Repeat("c", 40)+".reach.p2p-ai.invalid:8090"); err == nil || !strings.Contains(err.Error(), "no relay configured") {
		t.Fatalf("unlisted gateway: %v", err)
	}
	// The default list and extras together.
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://relay0.example.org/")
	if _, _, err := loadRelayConfig(); err != nil {
		t.Fatalf("default plus extras: %v", err)
	}
	many := []string{}
	for i := 0; i < 8; i++ {
		many = append(many, fmt.Sprintf("%040x|https://r.example.org/|", i+1))
	}
	for name, bad := range map[string]string{
		"two fields":   idA + "|https://relay.example.org/",
		"bad id":       "ABC|https://relay.example.org/|",
		"name not id":  idA + ".reach.p2p-ai.invalid|https://relay.example.org/|",
		"twice":        idA + "|https://relay.example.org/|;" + idA + "|https://relay2.example.org/|",
		"empty":        idA + "||",
		"http relay":   idA + "|http://relay.example.org/|",
		"private":      idA + "|https://10.0.0.1/|",
		"five relays":  idA + "|https://a.org/,https://b.org/,https://c.org/,https://d.org/,https://e.org/|",
		"eight":        strings.Join(many, ";"),
		"injected sep": idA + "|https://relay.example.org/|https://hub.example.org/|x",
	} {
		t.Setenv("P2P_EGRESS_REACH_EXTRA", bad)
		if _, _, err := loadRelayConfig(); err == nil {
			t.Errorf("%s: accepted %q", name, bad)
		}
	}
	t.Setenv("P2P_EGRESS_REACH_EXTRA", idA+"||https://hub.example.org/")
	t.Setenv("P2P_EGRESS_REACH_PUNCH", "0")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("rendezvous with punching off accepted")
	}
}

// SHP-N3: P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM is 0 or 1, and 1 without a relayed gateway stops the start, because
// nothing would be checked (CWE-636).
func TestGatewayModeRequirePostQuantumSetting(t *testing.T) {
	const name = "P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM"
	t.Setenv("P2P_EGRESS_GATEWAY_TARGETS", "gw.example.org:8090")
	for _, relays := range []string{"", "https://relay.example.org/"} {
		t.Setenv("P2P_EGRESS_REACH_RELAYS", relays)
		for value, ok := range map[string]bool{"": true, "0": true, "1": relays != "", "on": false, "true": false, "yes": false, "2": false} {
			t.Setenv(name, value)
			if _, _, err := loadRelayConfig(); (err == nil) != ok {
				t.Errorf("relays %q, %s=%q: %v", relays, name, value, err)
			}
		}
	}
}

// TestGatewayModeKeyExchange: a node's TLS session through the gateway relay, a real reach relay and a real agent. The
// log line names its key exchange; with the switch on a gateway without the hybrid is refused and the node's TLS reports
// why; a refusal by the gateway side is named too.
func TestGatewayModeKeyExchange(t *testing.T) {
	x25519 := []tls.CurveID{tls.X25519}
	for _, tc := range []struct {
		name            string
		node, gateway   []tls.CurveID // nil = Go's defaults, which have the hybrid
		relayRequires   bool
		gatewayRequires bool
		works           bool
		log             string
	}{
		{"hybrid", nil, nil, false, false, true, `outcome=ok .* key_exchange="post-quantum hybrid"`},
		{"hybrid, required", nil, nil, true, true, true, `outcome=ok .* key_exchange="post-quantum hybrid"`},
		{"classical gateway", nil, x25519, false, false, true, `outcome=ok .* key_exchange="classical"`},
		{"classical gateway, required", nil, x25519, true, false, false, `outcome=refused:post_quantum_required bytes_up=.* key_exchange="classical"`},
		{"classical node, required", x25519, nil, true, false, false, `outcome=refused:post_quantum_required bytes_up=.* key_exchange="classical"`},
		{"classical node, required by the gateway side", x25519, nil, false, true, false, `outcome=refused:post_quantum_required by=gateway bytes_up=.* key_exchange="classical"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			quiet := func(string, ...any) {}
			// The gateway: a TLS server behind an agent; the certificate of httptest names example.com.
			gw := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "gateway") }))
			gw.TLS = &tls.Config{CurvePreferences: tc.gateway}
			gw.Config.ErrorLog = log.New(io.Discard, "", 0)
			gw.StartTLS()
			defer gw.Close()
			// The relay and the agent.
			cert, pin, err := reach.LoadOrCreateRelayCert(filepath.Join(t.TempDir(), "relay"), "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			relay, err := reach.NewRelay(reach.RelayConfig{Name: "127.0.0.1", TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Logf: quiet})
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = relay.Serve(ctx, ln) }()
			pub, key, _ := ed25519.GenerateKey(rand.Reader)
			registered := make(chan struct{}, 4)
			go func() {
				_ = reach.RunTunnel(ctx, reach.TunnelConfig{RelayAddr: ln.Addr().String(), RelayName: "127.0.0.1", RelayPin: pin, Key: key,
					Forward: map[int]string{8090: gw.Listener.Addr().String()}, RequirePostQuantum: tc.gatewayRequires, Logf: quiet,
					OnRegistered: func() { registered <- struct{}{} }})
			}()
			select {
			case <-registered:
			case <-time.After(10 * time.Second):
				t.Fatal("the agent did not register")
			}
			// This program, configured as the all-in-one stack does it.
			target := reach.RelayName(reach.GatewayIDOf(pub)) + ":8090"
			t.Setenv("P2P_EGRESS_GATEWAY_TARGETS", target)
			t.Setenv("P2P_EGRESS_GATEWAY_ALLOW_PRIVATE", "1")
			t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://"+ln.Addr().String()+"/pin/"+pin)
			t.Setenv("P2P_EGRESS_REACH_PUNCH", "0")
			t.Setenv("P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM", map[bool]string{true: "1", false: "0"}[tc.relayRequires])
			cfg, _, err := loadRelayConfig()
			if err != nil {
				t.Fatal(err)
			}
			lines := make(chan string, 4)
			cfg.Logf = func(f string, a ...any) { lines <- fmt.Sprintf(f, a...) }
			h, err := egress.NewRelay(cfg)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(h)
			defer srv.Close()
			// The node.
			pool := x509.NewCertPool()
			pool.AddCert(gw.Certificate())
			proxy, _ := url.Parse(srv.URL)
			tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com", CurvePreferences: tc.node}}
			res, err := (&http.Client{Timeout: 20 * time.Second, Transport: tr}).Get("https://" + target + "/")
			if (err == nil) != tc.works {
				t.Fatalf("request: %v", err)
			}
			if err == nil {
				res.Body.Close()
			} else if !strings.Contains(err.Error(), "insufficient security level") {
				t.Errorf("the node is not told why: %v", err)
			}
			select {
			case line := <-lines:
				if !regexp.MustCompile("^egress kind=relay target=" + regexp.QuoteMeta(target) + " " + tc.log + "$").MatchString(line) {
					t.Errorf("log line %q, want %s", line, tc.log)
				}
			case <-time.After(10 * time.Second):
				t.Error("no log line")
			}
		})
	}
}

// TestNotLending (DSV-72): the proxy follows the file for "web"; with own gateways named it leaves the choice to the node in
// front, but a file that breaks later still stops it (SECURITY: CWE-636).
func TestNotLending(t *testing.T) {
	now := time.Now()
	p := filepath.Join(t.TempDir(), "limits.json")
	write := func(s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute) // past the moment the last answer may be kept
	}
	write(`{"format":"nexus-lend-limits-v1","off":["web"]}`)
	g, err := lendlimits.OpenFile(p, true, nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ask := notLending(g)
	if ask() != "service_off" {
		t.Error("web is off")
	}
	write(`{"format":"nexus-lend-limits-v1","off":["web"],"own_gateways":["gw-home"]}`)
	if ask() != "" {
		t.Error("with own gateways the node in front decides")
	}
	write(`{"format":"nexus-lend-limits-v1","own_gateways":["gw-home"],`)
	if ask() != "limits_unreadable" {
		t.Error("a broken file must stop the proxy")
	}
	if notLending(nil)() != "" {
		t.Error("no settings folder: no limits")
	}
}
