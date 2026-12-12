// witness_test.go — unit tests of the witness checker (witness.go, ENW-5): the SSRF guard refuses non-public
// addresses at connect time (CWE-918), the checker hashes and searches pages correctly when a test server is
// explicitly allowed, and witness set-up refuses a key that is not the node key.
package embodiedhands

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedwitness"
)

func TestPublicIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"::1", "fe80::1", "fc00::1", "224.0.0.1", "198.18.0.1", "240.0.0.1"} {
		if publicIP(net.ParseIP(s)) {
			t.Fatalf("%s must not be public", s)
		}
	}
	for _, s := range []string{"93.184.215.14", "1.1.1.1", "2606:4700:4700::1111"} {
		if !publicIP(net.ParseIP(s)) {
			t.Fatalf("%s must be public", s)
		}
	}
}

func TestHTTPSCheckerGuardAndKinds(t *testing.T) {
	page := []byte("<html>Order 1234 saved</html>")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(page) }))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	// The criterion grammar needs a public-looking https name on port 443; the transport maps it to the test server.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	crit := embodiedwitness.Criterion{Kind: embodiedwitness.KindPageContains, URL: "https://shop.example.org/orders", Value: "Order 1234 saved"}
	mapped := func(c *HTTPSChecker) {
		inner := c.client.Transport.(*http.Transport).DialContext
		c.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, n, _ string) (net.Conn, error) { return inner(ctx, n, addr) }
		c.client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com" // httptest certificate name
	}
	// SECURITY: without the test allowance the guard refuses the loopback address actually dialled (CWE-918).
	g := newHTTPSChecker(nil, tr.Clone())
	mapped(g)
	if _, err := g.Check(context.Background(), crit); err == nil || !strings.Contains(err.Error(), "address not public") {
		t.Fatalf("loopback must be refused at connect time, got %v", err)
	}
	c := newHTTPSChecker(map[string]bool{addr: true}, tr.Clone())
	mapped(c)
	if ok, err := c.Check(context.Background(), crit); err != nil || !ok {
		t.Fatalf("page_contains: %v %v", ok, err)
	}
	crit.Value = "Order 9999 saved"
	if ok, err := c.Check(context.Background(), crit); err != nil || ok {
		t.Fatalf("missing text must be false: %v %v", ok, err)
	}
	sum := sha256.Sum256(page)
	h := embodiedwitness.Criterion{Kind: embodiedwitness.KindURLSHA256, URL: crit.URL, Value: hex.EncodeToString(sum[:])}
	if ok, err := c.Check(context.Background(), h); err != nil || !ok {
		t.Fatalf("url_sha256: %v %v", ok, err)
	}
}

func TestWitnessSetup(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	node := hex.EncodeToString(pub)
	p := &Provider{Advert: Advert{NodeKey: node, Witness: true}}
	if p.checkWitnessSetup() == nil {
		t.Fatal("advert witness without a Witness must be refused")
	}
	p.Witness = &Witness{Key: other}
	if p.checkWitnessSetup() == nil {
		t.Fatal("witness key that is not the node key must be refused")
	}
	p.Witness.Key = priv
	if err := p.checkWitnessSetup(); err != nil {
		t.Fatal(err)
	}
}
