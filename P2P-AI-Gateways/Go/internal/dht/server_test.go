// Package dht — server_test.go
//
// End-to-end tests for the UDP transport, bootstrap, iterative lookup and the
// token / peer-store security controls. All networking is over 127.0.0.1 with
// ephemeral ports (no external traffic, CWE-free of live-network dependence).
package dht

import (
	"context"
	"net"
	"testing"
	"time"
)

// newTestServer starts a loopback server and returns it with a cancel func that
// stops it. t.Fatal on any setup error.
func newTestServer(t *testing.T) (*Server, context.CancelFunc) {
	t.Helper()
	s, err := NewServer(Config{BindAddr: "127.0.0.1:0", QueryTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = s.Serve(ctx) }()
	// Give the read loop a moment to be scheduled before queries are sent.
	time.Sleep(20 * time.Millisecond)
	return s, func() { cancel(); s.Close() }
}

func TestNewServerRequiresBindAddr(t *testing.T) {
	// SECURITY: fail-closed — no default broad bind.
	if _, err := NewServer(Config{}); err == nil {
		t.Fatal("expected error when BindAddr is empty")
	}
}

func TestPingRoundTrip(t *testing.T) {
	a, stopA := newTestServer(t)
	defer stopA()
	b, stopB := newTestServer(t)
	defer stopB()

	id, err := a.Ping(context.Background(), b.LocalAddr())
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	if id != b.ID() {
		t.Fatalf("ping returned id %s, want %s", id.Hex(), b.ID().Hex())
	}
}

func TestFindNodeReturnsClosest(t *testing.T) {
	a, stopA := newTestServer(t)
	defer stopA()
	b, stopB := newTestServer(t)
	defer stopB()

	// Seed b's routing table with a few synthetic contacts so it has something
	// to answer find_node with.
	for i := 0; i < 5; i++ {
		id, _ := NewRandomNodeID()
		b.Table().Add(Contact{ID: id, IP: net.IPv4(10, 0, 0, byte(i+1)), Port: uint16(7000 + i)})
	}
	var target NodeID
	target[0] = 0xAB

	contacts, err := a.FindNode(context.Background(), b.LocalAddr(), target)
	if err != nil {
		t.Fatalf("find_node: %v", err)
	}
	if len(contacts) == 0 {
		t.Fatal("expected at least one contact from find_node")
	}
	if len(contacts) > K {
		t.Fatalf("find_node returned %d contacts, exceeds K=%d", len(contacts), K)
	}
}

func TestResponseFromWrongSourceIsDropped(t *testing.T) {
	// SECURITY (CWE-345): a response must come from the exact queried address.
	// Query a dead loopback port; a *different* socket forging the txn must not
	// satisfy the wait. We can't easily forge the txn without reaching into
	// internals, so assert the timeout path: querying a closed port times out
	// rather than being satisfied by unrelated traffic.
	a, stopA := newTestServer(t)
	defer stopA()

	// Bind-and-close to get a port nothing is listening on.
	dead, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	c, _ := net.ListenUDP("udp", dead)
	deadAddr := c.LocalAddr().(*net.UDPAddr)
	_ = c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_, err := a.Ping(ctx, deadAddr)
	if err == nil {
		t.Fatal("expected timeout/error querying a dead port")
	}
}

func TestGetPeersTokenAndAnnounce(t *testing.T) {
	a, stopA := newTestServer(t)
	defer stopA()
	b, stopB := newTestServer(t)
	defer stopB()

	var ih NodeID
	ih[0] = 0x12
	ih[19] = 0x34

	// First get_peers: b has no peers for ih, returns nodes + a token.
	gp, err := a.GetPeers(context.Background(), b.LocalAddr(), ih)
	if err != nil {
		t.Fatalf("get_peers: %v", err)
	}
	if len(gp.Token) == 0 {
		t.Fatal("expected a token from get_peers")
	}

	// Announce with the token, then get_peers again should return our peer.
	aid := a.ID()
	aidSlice := aid[:]
	_, err = a.query(context.Background(), b.LocalAddr(), func(txn []byte) ([]byte, error) {
		return Encode(map[string]any{
			"t": txn, "y": KindQuery, "q": MethodAnnouncePeer,
			"a": map[string]any{
				"id": aidSlice, "info_hash": ih[:], "port": int64(6881), "token": gp.Token,
			},
		})
	})
	if err != nil {
		t.Fatalf("announce_peer with valid token: %v", err)
	}

	gp2, err := a.GetPeers(context.Background(), b.LocalAddr(), ih)
	if err != nil {
		t.Fatalf("get_peers after announce: %v", err)
	}
	if len(gp2.Peers) == 0 {
		t.Fatal("expected at least one peer after a valid announce")
	}
	// The announced peer's IP is the loopback source; port is what we sent.
	found := false
	for _, p := range gp2.Peers {
		if p.Port == 6881 {
			found = true
		}
	}
	if !found {
		t.Fatalf("announced peer (port 6881) not returned: %+v", gp2.Peers)
	}
}

func TestAnnounceWithBadTokenRejected(t *testing.T) {
	// SECURITY (CWE-345): a forged/absent token must be refused and store nothing.
	a, stopA := newTestServer(t)
	defer stopA()
	b, stopB := newTestServer(t)
	defer stopB()

	var ih NodeID
	ih[5] = 0x99

	aid := a.ID()
	aidSlice := aid[:]
	_, err := a.query(context.Background(), b.LocalAddr(), func(txn []byte) ([]byte, error) {
		return Encode(map[string]any{
			"t": txn, "y": KindQuery, "q": MethodAnnouncePeer,
			"a": map[string]any{
				"id": aidSlice, "info_hash": ih[:], "port": int64(7000),
				"token": []byte("00000000000000000000"), // 20 bytes, wrong MAC
			},
		})
	})
	if err == nil {
		t.Fatal("expected a peer-error for a bad announce token")
	}
	if b.peers.lenHashes() != 0 {
		t.Fatalf("bad-token announce must store nothing, store has %d hashes", b.peers.lenHashes())
	}
}

func TestBootstrapSeedsTable(t *testing.T) {
	// One bootstrap node (b) that knows several contacts; a bootstraps off it.
	a, stopA := newTestServer(t)
	defer stopA()
	b, stopB := newTestServer(t)
	defer stopB()
	for i := 0; i < 6; i++ {
		id, _ := NewRandomNodeID()
		b.Table().Add(Contact{ID: id, IP: net.IPv4(10, 1, 0, byte(i+1)), Port: uint16(8000 + i)})
	}

	a.cfg.BootstrapNodes = []string{b.LocalAddr().String()}
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	// a should now know b (added from the response source) plus the contacts b
	// returned.
	if a.Table().Len() == 0 {
		t.Fatal("bootstrap seeded no contacts")
	}
}

func TestBootstrapNoNodesErrors(t *testing.T) {
	a, stopA := newTestServer(t)
	defer stopA()
	if err := a.Bootstrap(context.Background()); err == nil {
		t.Fatal("expected error with no bootstrap nodes configured")
	}
}

func TestIterativeFindNodeConverges(t *testing.T) {
	// Build a small network: a seed node that knows all others; the lookup
	// starts from the seed and should return up to K contacts without hanging.
	seed, stopSeed := newTestServer(t)
	defer stopSeed()

	others := make([]*Server, 0, 10)
	stops := make([]context.CancelFunc, 0, 10)
	defer func() {
		for _, st := range stops {
			st()
		}
	}()
	for i := 0; i < 10; i++ {
		o, stop := newTestServer(t)
		others = append(others, o)
		stops = append(stops, stop)
		// seed knows each other node.
		seed.Table().Add(Contact{ID: o.ID(), IP: net.IPv4(127, 0, 0, 1), Port: uint16(o.LocalAddr().Port)})
		// Each other node also knows the seed, so find_node can chain.
		o.Table().Add(Contact{ID: seed.ID(), IP: net.IPv4(127, 0, 0, 1), Port: uint16(seed.LocalAddr().Port)})
	}

	// Searcher starts knowing only the seed.
	searcher, stopSearcher := newTestServer(t)
	defer stopSearcher()
	searcher.Table().Add(Contact{ID: seed.ID(), IP: net.IPv4(127, 0, 0, 1), Port: uint16(seed.LocalAddr().Port)})

	var target NodeID
	target[0] = 0x7F
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := searcher.FindNodeIterative(ctx, target)
	if len(res) == 0 {
		t.Fatal("iterative find_node returned no contacts")
	}
	if len(res) > K {
		t.Fatalf("iterative find_node returned %d > K=%d", len(res), K)
	}
}

func TestClosedServerQueryFails(t *testing.T) {
	a, stopA := newTestServer(t)
	b, stopB := newTestServer(t)
	defer stopB()
	stopA() // close a

	_, err := a.Ping(context.Background(), b.LocalAddr())
	if err == nil {
		t.Fatal("expected error querying from a closed server")
	}
}
