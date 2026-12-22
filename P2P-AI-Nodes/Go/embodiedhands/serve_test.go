// serve_test.go -- unit tests of how Provider.Serve comes back after the gateway dropped the provider (ErrGone,
// registerAgain in embodiedhands.go). The test with the real gateway is TestHandsE2EComesBack in
// P2P-AI-Gateways/Go/internal/gateway/embodied_hands_e2e_test.go.
//
// Covers:
//   - PollOnce says ErrGone for a 404 and nothing else;
//   - Serve registers again after "gone", under a new provider id, and tells OnRegister;
//   - SECURITY: the new registration asks for exactly the time that is left of the offer, never more (consent with
//     an end, CWE-613, NIST AC-12), and when less than a minute is left Serve ends with ErrOfferEnded instead of
//     registering; a registration always names its lifetime;
//   - a gateway that cannot be reached while registering again is tried again later;
//   - SECURITY: Serve ends with the offer by the provider's own clock, also when the gateway still lists the
//     provider or answers nothing useful (CWE-613).
package embodiedhands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

// regGateway is a fake gateway that registers providers and answers their polls with no tasks.
type regGateway struct {
	srv *httptest.Server

	mu       sync.Mutex
	adverts  []map[string]any // the registrations, in order; registration n gets the id hp_<n as 16 hex>
	polls    map[string]int   // polls per provider id
	gone     map[string]bool  // ids the gateway has dropped: their polls get 404
	pollCode int              // when not 0: every poll gets this status
	failReg  int              // this many registrations fail with 500 first
}

func newRegGateway(t *testing.T) *regGateway {
	g := &regGateway{polls: map[string]int{}, gone: map[string]bool{}}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/embodied/hands":
			if g.failReg > 0 {
				g.failReg--
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, "{}")
				return
			}
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			m := map[string]any{}
			_ = json.Unmarshal(raw, &m)
			g.adverts = append(g.adverts, m)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": fmt.Sprintf("hp_%016x", len(g.adverts))})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tasks"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/embodied/hands/"), "/tasks")
			g.polls[id]++
			switch {
			case g.pollCode != 0:
				w.WriteHeader(g.pollCode)
				_, _ = io.WriteString(w, "{}")
			case g.gone[id]:
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, "{}")
			default:
				time.Sleep(10 * time.Millisecond) // stands in for the long poll, so Serve does not spin
				_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
			}
		default:
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(g.srv.Close)
	return g
}

// await waits until ok() holds (checked under the gateway's lock).
func (g *regGateway) await(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		g.mu.Lock()
		done := ok()
		g.mu.Unlock()
		if done {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func newServeProvider(g *regGateway, off *atomic.Int64) *Provider {
	node := strings.Repeat("ab", 32)
	// SECURITY-WARNING: AllowHTTP is for this loopback test server only (INSECURE - DEV ONLY).
	return &Provider{Gateway: g.srv.URL, Key: "test", AllowHTTP: true,
		Advert: Advert{NodeKey: node, OS: "linux", Capabilities: []string{"desktop.app"}, Apps: []string{"notepad"}, Sandboxes: []string{"vm"}},
		Policy: embodiedscope.Policy{Node: node},
		Now:    func() time.Time { return time.Now().Add(time.Duration(off.Load())) }}
}

// shortBackoff makes Serve's pauses short for one test.
func shortBackoff(t *testing.T) {
	g, e := goneBackoff, errBackoff
	goneBackoff, errBackoff = 10*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { goneBackoff, errBackoff = g, e })
}

func TestPollOnceSaysGone(t *testing.T) {
	g := newRegGateway(t)
	var off atomic.Int64
	p := newServeProvider(g, &off)
	if err := p.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.PollOnce(context.Background(), 0); err != nil {
		t.Fatalf("a live provider's poll: %v", err)
	}
	// Any other refusal is not "gone": Serve must not register again because the gateway had a bad moment.
	for _, code := range []int{http.StatusInternalServerError, http.StatusUnauthorized, http.StatusTooManyRequests} {
		g.mu.Lock()
		g.pollCode = code
		g.mu.Unlock()
		if _, err := p.PollOnce(context.Background(), 0); err == nil || errors.Is(err, ErrGone) {
			t.Fatalf("status %d must be an error but not ErrGone: %v", code, err)
		}
	}
	g.mu.Lock()
	g.pollCode, g.gone[p.ID()] = 0, true
	g.mu.Unlock()
	if _, err := p.PollOnce(context.Background(), 0); !errors.Is(err, ErrGone) {
		t.Fatalf("a dropped provider's poll must say ErrGone: %v", err)
	}
}

// TestServeRegistersAgain: the gateway drops the provider 30 minutes into a 2 hour offer; Serve registers again for
// the 90 minutes that are left. Dropped again with half a minute left, Serve ends: the offer is over.
func TestServeRegistersAgain(t *testing.T) {
	shortBackoff(t)
	g := newRegGateway(t)
	var off atomic.Int64
	p := newServeProvider(g, &off)
	again := make(chan string, 4)
	p.OnRegister = func(id string) { again <- id }
	if err := p.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := p.ID()
	// SECURITY: the lifetime is always named, so the provider and the gateway count the same offer.
	if ttl := g.adverts[0]["ttl_s"]; ttl != float64(7200) {
		t.Fatalf("an advert without a ttl must ask for the 2 hour default, got %v", ttl)
	}
	ended := make(chan error, 1)
	go func() { ended <- p.Serve(context.Background()) }()
	g.await(t, "the first polls", func() bool { return g.polls[first] >= 2 })

	// 30 minutes in, the gateway drops the provider (say the machine slept). One registration fails first.
	off.Add(int64(30 * time.Minute))
	g.mu.Lock()
	g.gone[first], g.failReg = true, 1
	g.mu.Unlock()
	var second string
	select {
	case second = <-again:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not register again")
	}
	if second == first || second != p.ID() {
		t.Fatalf("the new registration must have a new id: first %s, told %s, ID() %s", first, second, p.ID())
	}
	g.mu.Lock()
	n, ttl := len(g.adverts), g.adverts[len(g.adverts)-1]["ttl_s"].(float64)
	g.mu.Unlock()
	// SECURITY: exactly the rest of the offer (90 minutes), give or take the seconds the test itself took.
	if n != 2 || ttl > 5400 || ttl < 5400-30 {
		t.Fatalf("registering again must ask for the time left (5400 s): %d registrations, ttl_s %v", n, ttl)
	}
	g.await(t, "polls of the new registration", func() bool { return g.polls[second] >= 2 })

	// Half a minute before the offer ends the provider is dropped again: too little is left, the offer is over.
	off.Add(int64(89*time.Minute + 30*time.Second))
	g.mu.Lock()
	g.gone[second] = true
	g.mu.Unlock()
	select {
	case err := <-ended:
		if !errors.Is(err, ErrOfferEnded) {
			t.Fatalf("Serve at the end of the offer: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not end with the offer")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.adverts) != 2 {
		t.Fatalf("no registration past the end of the offer, got %d", len(g.adverts))
	}
}

// TestServeKeepsTheOwnersTTL: an owner who offers the body for ten minutes gets ten minutes, also across a drop.
func TestServeKeepsTheOwnersTTL(t *testing.T) {
	shortBackoff(t)
	g := newRegGateway(t)
	var off atomic.Int64
	p := newServeProvider(g, &off)
	p.Advert.TTLSeconds = 600
	again := make(chan string, 1)
	p.OnRegister = func(id string) { again <- id }
	if err := p.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- p.Serve(ctx) }()
	off.Add(int64(4 * time.Minute))
	g.mu.Lock()
	g.gone[p.ID()] = true
	g.mu.Unlock()
	select {
	case <-again:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not register again")
	}
	g.mu.Lock()
	ttl := g.adverts[1]["ttl_s"].(float64)
	g.mu.Unlock()
	if ttl > 360 || ttl < 360-30 {
		t.Fatalf("6 of the owner's 10 minutes are left, the new registration asked for %v s", ttl)
	}
	if p.Advert.TTLSeconds != 600 {
		t.Fatalf("the owner's advert must not be changed: %d", p.Advert.TTLSeconds)
	}
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve after cancel: %v", err)
	}
}

// TestServeEndsWithTheOffer: the end of the offer is the provider's own business. A gateway that still lists the
// provider, or one that only answers errors, does not keep Serve going past the time the owner chose.
func TestServeEndsWithTheOffer(t *testing.T) {
	for name, code := range map[string]int{"gateway still lists the provider": 0, "gateway only answers errors": http.StatusBadGateway} {
		t.Run(name, func(t *testing.T) {
			shortBackoff(t)
			g := newRegGateway(t)
			var off atomic.Int64
			p := newServeProvider(g, &off)
			p.Advert.TTLSeconds = 600
			if err := p.Register(context.Background()); err != nil {
				t.Fatal(err)
			}
			id := p.ID()
			g.mu.Lock()
			g.pollCode = code
			g.mu.Unlock()
			ended := make(chan error, 1)
			go func() { ended <- p.Serve(context.Background()) }()
			g.await(t, "polls inside the offer", func() bool { return g.polls[id] >= 3 })
			select {
			case err := <-ended:
				t.Fatalf("Serve ended inside the offer: %v", err)
			default:
			}
			off.Add(int64(10 * time.Minute)) // the ten minutes are over
			select {
			case err := <-ended:
				if !errors.Is(err, ErrOfferEnded) {
					t.Fatalf("Serve at the end of the offer: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Serve went on past the end of the offer")
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if len(g.adverts) != 1 {
				t.Fatalf("no registration at the end of the offer, got %d", len(g.adverts))
			}
		})
	}
}
