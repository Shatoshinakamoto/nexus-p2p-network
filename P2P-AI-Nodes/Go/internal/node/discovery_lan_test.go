// discovery_lan_test.go: LAN discovery end to end on loopback (ADR-026 option B): an mDNS-style answer, the signed
// advert fetched from the gateway, the pin bound to the served certificate, and the probe and join through the LAN
// address. Security tests: a wrong pin, an advert for another id and an unsigned (tampered) advert are refused.
package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/lanfind"
)

// lanRig starts a TLS gateway that serves its advert (made by mk with the served certificate's pin) and the signed
// probe, plus a lanfind responder on loopback UDP for answerID, and points lanGroup at it.
func lanRig(t *testing.T, seed byte, answerID func(gw *testGW) string, mk func(gw *testGW, srvURL, pin string) string) (*testGW, *httptest.Server) {
	t.Helper()
	gw := newTestGW(t, seed, 0)
	var text string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/discovery/advert" {
			_, _ = w.Write([]byte(text))
			return
		}
		gw.srv.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	text = mk(gw, srv.URL, hex.EncodeToString(sum[:]))
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = lanfind.Serve(ctx, pc, lanfind.Info{GatewayID: answerID(gw), Port: port}, nil)
		close(done)
	}()
	old := lanGroup
	lanGroup = pc.LocalAddr()
	t.Cleanup(func() { cancel(); <-done; pc.Close(); lanGroup = old })
	return gw, srv
}

func lanAdvertFor(gw *testGW, srvURL, pin string, mod func(m map[string]any)) string {
	return gw.advert(nil, func(m map[string]any) {
		m["enrollment"], m["node_gateway_id"], m["node_public_key"] = "open", "lan-gw", strings.Repeat("ab", 32)
		m["endpoints"] = map[string]any{"api": "https://192.168.1.10:8080/", "attach": "https://192.168.1.10:8090/", "probe": "https://192.168.1.10:8080/v1/probe"}
		m["tls_pin_sha256"] = pin
		if mod != nil {
			mod(m)
		}
	})
}

func lanCfg() Config {
	c := Defaults()
	c.Discovery, c.DiscoveryLAN, c.DiscoveryDirectories, c.DiscoveryProbes = "auto", true, nil, 2
	return c
}

func TestLANDiscoveryFindsAndJoinsAGatewayOnTheLAN(t *testing.T) {
	gw, srv := lanRig(t, 21, func(g *testGW) string { return g.id }, func(g *testGW, u, pin string) string { return lanAdvertFor(g, u, pin, nil) })
	now := func() time.Time { return time.Unix(dNow, 0) }
	cfg := lanCfg()
	if err := validateDiscoveryConfig(cfg); err != nil {
		t.Fatalf("LAN-only discovery refused: %v", err)
	}
	// allowPrivate=false: the LAN path is allowed by its own rules, not by the test switch.
	got, pick, err := ResolveAuto(context.Background(), cfg, now, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimRight(srv.URL, "/")
	sum := sha256.Sum256(srv.Certificate().Raw)
	if pick.GatewayID != gw.id || got.GatewayURL != want || got.TLS.PinSHA256 != hex.EncodeToString(sum[:]) || !got.TLS.PinOnly ||
		got.GatewayID != "lan-gw" || len(got.Reach.Relays) != 0 || got.Reach.publicGateway {
		t.Fatalf("bad LAN pick: url=%s pick=%+v tls=%+v", got.GatewayURL, pick, got.TLS)
	}
}

func TestLANDiscoveryRefusesForgedAnswers(t *testing.T) {
	now := func() time.Time { return time.Unix(dNow, 0) }
	cases := map[string]struct {
		answer func(g *testGW) string
		mk     func(g *testGW, u, pin string) string
		reason string
	}{
		"pin of another certificate": {func(g *testGW) string { return g.id },
			func(g *testGW, u, _ string) string { return lanAdvertFor(g, u, strings.Repeat("cd", 32), nil) }, "lan: certificate does not match the signed pin"},
		"no pin": {func(g *testGW) string { return g.id },
			func(g *testGW, u, _ string) string {
				return lanAdvertFor(g, u, "", func(m map[string]any) { delete(m, "tls_pin_sha256") })
			}, "lan: advert has no certificate pin"},
		"answer names another gateway": {func(*testGW) string { return strings.Repeat("e", 40) },
			func(g *testGW, u, pin string) string { return lanAdvertFor(g, u, pin, nil) }, "lan: advert is for another gateway"},
		"tampered advert": {func(g *testGW) string { return g.id },
			func(g *testGW, u, pin string) string {
				return strings.Replace(lanAdvertFor(g, u, pin, nil), `"eu"`, `"us"`, 1)
			}, "lan: bad_signature"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _ = lanRig(t, 22, c.answer, c.mk)
			list, rejected := Discover(context.Background(), lanCfg(), now, nil, false)
			if len(list) != 0 {
				t.Fatalf("forged LAN gateway accepted: %+v", list)
			}
			found := false
			for k, v := range rejected {
				if strings.HasPrefix(k, "lan:") && v == c.reason {
					found = true
				}
			}
			if !found {
				t.Fatalf("want reason %q, got %v", c.reason, rejected)
			}
		})
	}
}

func TestLANDiscoveryConfig(t *testing.T) {
	c := Defaults()
	c.DiscoveryLAN = true
	if validateDiscoveryConfig(c) == nil {
		t.Fatal("discovery_lan with discovery off accepted")
	}
	c = Defaults()
	c.Discovery, c.DiscoveryProbes = "suggest", 3
	if validateDiscoveryConfig(c) == nil {
		t.Fatal("no directories and no LAN accepted")
	}
}
