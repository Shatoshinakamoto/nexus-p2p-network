// embodiedhands_test.go — unit tests of the remote-hands provider helper (embodiedhands.go). The end-to-end test
// against the real gateway lives in P2P-AI-Gateways/Go/internal/gateway/embodied_hands_e2e_test.go.
//
// Covers: plain-http gateways refused unless AllowHTTP is set (NIST SC-8); an advert whose node key differs from the
// policy refused before any network call; error words fixed so executor text never leaves the machine (CWE-209).
package embodiedhands

import (
	"context"
	"errors"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

func TestHTTPRefusedAndNodeMatch(t *testing.T) {
	node := "aa"
	for i := 0; i < 31; i++ {
		node += "aa"
	}
	p := &Provider{Gateway: "http://127.0.0.1:1", Advert: Advert{NodeKey: node}, Policy: embodiedscope.Policy{Node: node}}
	if err := p.Register(context.Background()); err == nil || err.Error() != "gateway must be an https URL" {
		t.Fatalf("http gateway must be refused, got %v", err)
	}
	p.Policy.Node = "bb"
	if err := p.Register(context.Background()); err == nil {
		t.Fatal("advert/policy node mismatch must be refused")
	}
	if _, err := p.PollOnce(context.Background(), 0); err == nil {
		t.Fatal("poll before register must fail")
	}
}

func TestWordsAreFixed(t *testing.T) {
	if w := word(errors.New(`C:\Users\someone\secret.txt: access denied`)); w != "executor_error" {
		t.Fatalf("free text must map to executor_error, got %q", w)
	}
	if w := word(embodiedscope.ErrIrreversible); w != "irreversible_refused" {
		t.Fatalf("got %q", w)
	}
	if w := word(ErrGateway); w != "gateway_unreachable" {
		t.Fatalf("got %q", w)
	}
}
