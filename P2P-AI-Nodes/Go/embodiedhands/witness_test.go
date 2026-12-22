// witness_test.go — unit tests of the witness checker (witness.go, ENW-5): the SSRF guard refuses non-public
// addresses at connect time (CWE-918), the checker hashes and searches pages correctly when a test server is
// explicitly allowed, and witness set-up refuses a key that is not the node key.
package embodiedhands

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedwitness"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

func TestHTTPSCheckerGuardAndKinds(t *testing.T) {
	page := []byte("<html>Order 1234 saved</html>")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "https://inside.example.org/orders", http.StatusFound)
			return
		}
		_, _ = w.Write(page)
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	inside := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the redirect reached the inside server") }))
	defer inside.Close()
	// The criterion grammar needs a public-looking https name on port 443; the transport maps it to the test server.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	crit := embodiedwitness.Criterion{Kind: embodiedwitness.KindPageContains, URL: "https://shop.example.org/orders", Value: "Order 1234 saved"}
	mapped := func(c *HTTPSChecker) {
		inner := c.client.Transport.(*http.Transport).DialContext
		c.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, n, name string) (net.Conn, error) {
			if strings.HasPrefix(name, "inside.") {
				return inner(ctx, n, inside.Listener.Addr().String())
			}
			return inner(ctx, n, addr)
		}
		c.client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com" // httptest certificate name
	}
	// SECURITY: without the test allowance the guard refuses the loopback address actually dialled (CWE-918).
	g := newHTTPSChecker(nil, tr.Clone())
	mapped(g)
	if _, err := g.Check(context.Background(), crit); !errors.Is(err, netguard.ErrAddress) {
		t.Fatalf("loopback must be refused at connect time, got %v", err)
	}
	c := newHTTPSChecker(map[string]bool{addr: true}, tr.Clone())
	mapped(c)
	if ok, err := c.Check(context.Background(), crit); err != nil || !ok {
		t.Fatalf("page_contains: %v %v", ok, err)
	}
	// SECURITY: the guard runs again for the address a redirect leads to.
	moved := crit
	moved.URL = "https://shop.example.org/moved"
	if _, err := c.Check(context.Background(), moved); !errors.Is(err, netguard.ErrAddress) {
		t.Fatalf("redirect to an inside address: %v", err)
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
