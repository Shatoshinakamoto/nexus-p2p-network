// discovered_addr_test.go -- a gateway that discovery picked is somebody else's choice of address: the node's own
// connections to it, to its relays and to its rendezvous services go to public addresses only (CWE-918, CWE-367).
package node

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

func TestDiscoveredGatewayIsReachedAtPublicAddressesOnly(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	trust := TLSConfig{PinSHA256: hex.EncodeToString(sum[:]), PinOnly: true}
	get := func(r ReachConfig) error {
		c, err := NewGatewayClientReach(srv.URL, trust, 5*time.Second, "", r)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.JSON("GET", "/v1/x", nil, nil)
		return err
	}
	if err := get(ReachConfig{}); err != nil { // the operator's own gateway_url
		t.Fatal(err)
	}
	// SECURITY: a stranger's advert can carry the pin of a device on this network, so the pin alone is no protection.
	if err := get(ReachConfig{publicGateway: true}); !errors.Is(err, netguard.ErrAddress) {
		t.Fatalf("discovered gateway on this machine: %v", err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("%d requests arrived, want 1", n)
	}
	// Behind the gateway relay the node connects to that relay, which judges the address itself (p2pegress).
	c, err := NewGatewayClientReach("https://gw.example.org:8090", trust, time.Second, "http://127.0.0.1:3128", ReachConfig{publicGateway: true})
	if err != nil || c.hc.Transport.(*http.Transport).DialContext != nil {
		t.Fatalf("with gateway_proxy: %v", err)
	}
	// No configuration file can set or clear the switch.
	var r ReachConfig
	if err := json.Unmarshal([]byte(`{"publicGateway":true,"public_gateway":true}`), &r); err != nil || r.publicGateway {
		t.Fatalf("set from JSON: %v %v", r.publicGateway, err)
	}
	for _, private := range []bool{false, true} {
		d, err := reachDialer(ReachConfig{Relays: []string{"https://relay.example.org/"}, AllowPrivateRelay: private}, nil)
		if err != nil || d.PublicOnly == private {
			t.Fatalf("allow_private_relay %v: %v", private, err)
		}
	}
}

// Auto mode marks a gateway that came from a directory; one that answered on the LAN keeps its literal address.
func TestAutoModeMarksGatewaysFromDirectories(t *testing.T) {
	gw := newTestGW(t, 41, 0)
	base := "https://gw.example.org"
	dir := dirServer(t, gw.advert(t, func(m map[string]any) {
		m["enrollment"], m["node_public_key"] = "open", strings.Repeat("ab", 32)
		m["endpoints"] = map[string]any{"api": base + "/", "attach": base + "/", "probe": base + "/v1/probe"}
	}))
	pool := x509.NewCertPool()
	pool.AddCert(dir.Certificate())
	hosts := map[string]string{"gw.example.org:443": gw.srv.Listener.Addr().String(), "dir.example.org:443": dir.Listener.Addr().String()}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, hosts[addr])
		}}}
	cfg := discCfg("https://dir.example.org")
	cfg.Discovery, cfg.DiscoveryProbes = "auto", 1
	got, _, err := ResolveAuto(context.Background(), cfg, func() time.Time { return time.Unix(dNow, 0) }, client, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.GatewayURL != base || !got.Reach.publicGateway {
		t.Fatalf("picked %s, publicGateway %v", got.GatewayURL, got.Reach.publicGateway)
	}
}
