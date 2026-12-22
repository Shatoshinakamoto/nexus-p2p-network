// Package dht — server.go
//
// Purpose: the UDP transport and node engine of the Mainline DHT (BEP-5). It
// owns the UDP socket, matches queries to responses by transaction id, drives
// bootstrap, and answers inbound queries from a bounded routing table and peer
// store. The iterative find_node / get_peers lookups live in lookup.go and call
// the query helpers here.
//
// Where it fits: this is the global peer-discovery transport the swarm layer
// asked for, built on this package's own bencode/krpc/routing_table/node
// foundation with no third-party dependency (coordinator decision: reuse the
// hardened layer, no libp2p/iroh).
//
// Trust boundary: every inbound datagram comes from an unauthenticated peer over
// the internet. Bytes are parsed by the bounded bencode/KRPC layer; a response
// is delivered to a waiting caller only when BOTH its transaction id is live AND
// its UDP source address equals the address that query was sent to. Discovered
// contacts are address hints only — never dialed or trusted for identity here;
// authority stays with the signed-advert path elsewhere (CWE-345).
//
// Security controls:
//   - Fail-closed bind: Config.BindAddr is required, so a socket is never opened
//     on an unintended interface by default (least exposure; operator makes a
//     conscious choice). Tests bind 127.0.0.1:0.
//   - Bounded reads: a fixed receive buffer caps the datagram size processed
//     (CWE-400); oversize datagrams are truncated, and the bencode decoder is
//     itself size/depth/element-bounded.
//   - Transaction-table bound: at most MaxConcurrentTxn in-flight queries
//     (CWE-400/CWE-770); a new query over the cap fails rather than growing
//     state without limit.
//   - Spoof resistance: a response must match a live txn AND arrive from the
//     exact address queried (CWE-345); unsolicited or mismatched responses are
//     dropped, so an off-path attacker cannot inject lookup results without
//     guessing the 2-byte txn AND the source socket.
//   - Timeouts everywhere: every outbound query waits with a deadline (CWE-400);
//     the read loop uses a short read deadline so shutdown is prompt.
//   - announce_peer is accepted only with a valid, IP-bound token (token.go);
//     stored peers are capped and expiring (peerstore.go).
//   - The node id is drawn from crypto/rand in node.go (CWE-330).
//   - Errors returned to callers and peers carry no attacker bytes (CWE-209).
//
// Dependencies: Go standard library only (context, encoding/binary, errors, fmt,
// net, sync, time).
package dht

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	// recvBufLen caps the bytes read from one datagram (CWE-400). BEP-5 messages
	// are well under 1500; 2048 covers any legitimate reply with margin.
	recvBufLen = 2048
	// defaultQueryTimeout bounds how long one outbound query waits for a reply.
	defaultQueryTimeout = 3 * time.Second
	// defaultMaxConcurrentTxn bounds in-flight queries (CWE-770).
	defaultMaxConcurrentTxn = 512
	// readDeadlineTick keeps the read loop responsive to shutdown without busy
	// spinning: the socket wakes at least this often to check for Close.
	readDeadlineTick = 500 * time.Millisecond
)

// ErrServer is returned for transport-level failures that carry no peer bytes
// (CWE-209): closed server, transaction table full, query timeout.
var (
	ErrServerClosed = errors.New("dht: server closed")
	ErrTxnFull      = errors.New("dht: transaction table full")
	ErrQueryTimeout = errors.New("dht: query timed out")
)

// Config configures a Server. BindAddr is required (fail-closed; no default
// broad bind).
type Config struct {
	// BindAddr is the local UDP address to listen on, e.g. "0.0.0.0:6881" for a
	// publicly reachable node or "127.0.0.1:0" for a test/loopback node.
	// SECURITY: required on purpose so a node is never exposed on all interfaces
	// by accident; choosing 0.0.0.0 is a deliberate, documented exposure.
	BindAddr string
	// SelfID is the local node id; a zero value means "generate a random id".
	SelfID NodeID
	// BootstrapNodes are host:port UDP addresses used to seed the routing table.
	BootstrapNodes []string
	// QueryTimeout bounds each outbound query (default defaultQueryTimeout).
	QueryTimeout time.Duration
	// MaxConcurrentTxn bounds in-flight queries (default defaultMaxConcurrentTxn).
	MaxConcurrentTxn int
	// TokenRotate is the announce-token secret rotation interval.
	TokenRotate time.Duration
	// PeerTTL is how long an announced peer is retained.
	PeerTTL time.Duration
	// now is an injectable clock for tests; nil means time.Now.
	now func() time.Time
}

// pending is a registered outbound query awaiting a response.
type pending struct {
	expect *net.UDPAddr  // the only source address whose reply we accept
	ch     chan *Message // buffered(1) delivery channel
}

// Server is a BEP-5 DHT node over UDP. Safe for concurrent use.
type Server struct {
	cfg    Config
	self   NodeID
	conn   *net.UDPConn
	rt     *RoutingTable
	tokens *tokenManager
	peers  *peerStore

	mu      sync.Mutex
	pend    map[string]*pending // key: string(txn)
	txnSeq  uint16
	closed  bool
	closeCh chan struct{}
	wg      sync.WaitGroup
	now     func() time.Time
}

// NewServer validates the config, opens the UDP socket and builds the node
// state. It does not start serving; call Serve.
//
// Security: BindAddr is required (fail-closed). The node id is drawn from
// crypto/rand when not supplied (CWE-330).
func NewServer(cfg Config) (*Server, error) {
	if cfg.BindAddr == "" {
		return nil, errors.New("dht: Config.BindAddr is required (no default broad bind)")
	}
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = defaultQueryTimeout
	}
	if cfg.MaxConcurrentTxn <= 0 {
		cfg.MaxConcurrentTxn = defaultMaxConcurrentTxn
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}

	self := cfg.SelfID
	if self == (NodeID{}) {
		var err error
		if self, err = NewRandomNodeID(); err != nil {
			return nil, fmt.Errorf("dht: node id: %w", err)
		}
	}

	udpAddr, err := net.ResolveUDPAddr("udp", cfg.BindAddr)
	if err != nil {
		return nil, fmt.Errorf("dht: resolve bind addr: %w", err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("dht: listen: %w", err)
	}

	tm, err := newTokenManager(cfg.TokenRotate, cfg.now)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dht: token manager: %w", err)
	}

	return &Server{
		cfg:     cfg,
		self:    self,
		conn:    conn,
		rt:      NewRoutingTable(self),
		tokens:  tm,
		peers:   newPeerStore(cfg.PeerTTL, cfg.now),
		pend:    make(map[string]*pending),
		closeCh: make(chan struct{}),
		now:     cfg.now,
	}, nil
}

// ID returns the local node id.
func (s *Server) ID() NodeID { return s.self }

// LocalAddr returns the bound UDP address (useful when BindAddr used port 0).
func (s *Server) LocalAddr() *net.UDPAddr { return s.conn.LocalAddr().(*net.UDPAddr) }

// Table returns the routing table (read-only use by callers/tests).
func (s *Server) Table() *RoutingTable { return s.rt }

// Serve runs the UDP read loop until ctx is cancelled or Close is called.
// It returns nil on a clean shutdown.
func (s *Server) Serve(ctx context.Context) error {
	s.wg.Add(1)
	defer s.wg.Done()

	// A watcher goroutine closes the socket when ctx is cancelled so the
	// blocking ReadFromUDP unblocks promptly.
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			s.Close()
		case <-s.closeCh:
		case <-stop:
		}
	}()
	defer close(stop)

	buf := make([]byte, recvBufLen)
	for {
		if s.isClosed() {
			return nil
		}
		// Short read deadline so Close/ctx cancel is noticed quickly without a
		// busy loop (CWE-400: bounded wait).
		_ = s.conn.SetReadDeadline(s.now().Add(readDeadlineTick))
		n, src, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue // deadline tick; loop to re-check closed
			}
			if s.isClosed() {
				return nil
			}
			// Transient read error: keep serving.
			continue
		}
		// Copy the exact bytes read; buf is reused next iteration.
		payload := make([]byte, n)
		copy(payload, buf[:n])
		s.handleDatagram(payload, src)
	}
}

// Close stops the server and releases the socket. Idempotent.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.closeCh)
	// Fail any waiting queries so callers unblock with ErrServerClosed.
	for k, p := range s.pend {
		close(p.ch)
		delete(s.pend, k)
	}
	s.mu.Unlock()
	_ = s.conn.Close()
	s.wg.Wait()
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// handleDatagram parses one datagram and dispatches it. Malformed datagrams are
// dropped silently (no error reflected to the peer, CWE-209/anti-amplification).
func (s *Server) handleDatagram(payload []byte, src *net.UDPAddr) {
	m, err := ParseMessage(payload)
	if err != nil {
		return // bounded parse already rejected it; drop
	}
	// Any validly-shaped message from a peer is an address hint: record the
	// sender (bounded table). It is still never dialed/trusted here (CWE-345).
	if p, ok := port16(src.Port); ok && src.IP != nil {
		s.rt.Add(Contact{ID: m.SenderID, IP: src.IP.To4(), Port: p})
	}
	switch m.Kind {
	case KindResponse, KindError:
		s.routeResponse(m, src)
	case KindQuery:
		s.handleQuery(m, src)
	}
}

// routeResponse delivers a response to its waiting caller iff the txn is live
// and the source address matches the address the query was sent to.
//
// Security: the source-address check (CWE-345) means an off-path attacker must
// guess the 2-byte txn AND spoof the exact queried socket to inject a result.
func (s *Server) routeResponse(m *Message, src *net.UDPAddr) {
	s.mu.Lock()
	p, ok := s.pend[string(m.Txn)]
	if ok {
		delete(s.pend, string(m.Txn))
	}
	s.mu.Unlock()
	if !ok {
		return // no such in-flight query: drop (unsolicited)
	}
	if !sameUDPAddr(p.expect, src) {
		// Txn matched but from the wrong source: drop and do not deliver.
		return
	}
	p.ch <- m // buffered(1): never blocks
}

// handleQuery answers an inbound query from local state. Replies are bounded.
func (s *Server) handleQuery(m *Message, src *net.UDPAddr) {
	switch m.Method {
	case MethodPing:
		s.reply(m.Txn, map[string]any{"id": s.self[:]}, src)
	case MethodFindNode:
		nodes, _ := EncodeCompactNodes(s.rt.Closest(m.Target, K))
		s.reply(m.Txn, map[string]any{"id": s.self[:], "nodes": nodes}, src)
	case MethodGetPeers:
		r := map[string]any{"id": s.self[:], "token": s.tokens.Issue(src.IP)}
		if peers := s.peers.Get(m.InfoHash, K); len(peers) > 0 {
			vals := make([]any, 0, len(peers))
			for _, p := range peers {
				if b, err := encodeCompactPeer(p); err == nil {
					vals = append(vals, b)
				}
			}
			r["values"] = vals
		} else {
			nodes, _ := EncodeCompactNodes(s.rt.Closest(m.InfoHash, K))
			r["nodes"] = nodes
		}
		s.reply(m.Txn, r, src)
	case MethodAnnouncePeer:
		// SECURITY: accept only with a valid IP-bound token (CWE-345); otherwise
		// reply with a BEP-5 protocol error (203) and store nothing.
		if !s.tokens.Verify(src.IP, m.Token) {
			if b, err := BuildErrorMessage(m.Txn, 203, "bad token"); err == nil {
				_, _ = s.conn.WriteToUDP(b, src)
			}
			return
		}
		p, ok := port16(m.Port)
		if !ok {
			return // ParseMessage already bounds it; never store a wrapped port
		}
		s.peers.Put(m.InfoHash, PeerAddr{IP: src.IP.To4(), Port: p})
		s.reply(m.Txn, map[string]any{"id": s.self[:]}, src)
	}
}

// reply encodes and sends a KRPC response. Encoding failure is dropped silently.
func (s *Server) reply(txn []byte, r map[string]any, src *net.UDPAddr) {
	b, err := Encode(map[string]any{"t": txn, "y": KindResponse, "r": r})
	if err != nil {
		return
	}
	_, _ = s.conn.WriteToUDP(b, src)
}

// ---- outbound queries ----

// nextTxn returns a fresh 2-byte transaction id. A monotonic counter keeps
// in-flight ids distinct; wraparound is harmless because the txn table rejects a
// collision with a live entry.
func (s *Server) nextTxn() []byte {
	s.txnSeq++
	var t [2]byte
	binary.BigEndian.PutUint16(t[:], s.txnSeq)
	return t[:]
}

// query sends a built KRPC query to addr and waits for the matching response.
//
// Security: registers the expected source address with the txn (CWE-345),
// bounds the table size (CWE-770), and waits with a deadline (CWE-400).
func (s *Server) query(ctx context.Context, addr *net.UDPAddr, build func(txn []byte) ([]byte, error)) (*Message, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrServerClosed
	}
	if len(s.pend) >= s.cfg.MaxConcurrentTxn {
		s.mu.Unlock()
		return nil, ErrTxnFull
	}
	// Find an unused txn id (bounded attempts; table is far smaller than 65536).
	var txn []byte
	for i := 0; i < 65536; i++ {
		cand := s.nextTxn()
		if _, exists := s.pend[string(cand)]; !exists {
			txn = cand
			break
		}
	}
	if txn == nil {
		s.mu.Unlock()
		return nil, ErrTxnFull
	}
	p := &pending{expect: addr, ch: make(chan *Message, 1)}
	s.pend[string(txn)] = p
	s.mu.Unlock()

	// Ensure the registration is cleaned up on every exit path.
	cleanup := func() {
		s.mu.Lock()
		if cur, ok := s.pend[string(txn)]; ok && cur == p {
			delete(s.pend, string(txn))
		}
		s.mu.Unlock()
	}

	msg, err := build(txn)
	if err != nil {
		cleanup()
		return nil, err
	}
	if _, err := s.conn.WriteToUDP(msg, addr); err != nil {
		cleanup()
		if s.isClosed() {
			return nil, ErrServerClosed
		}
		return nil, fmt.Errorf("dht: send: %w", err)
	}

	timer := time.NewTimer(s.cfg.QueryTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		cleanup()
		return nil, ctx.Err()
	case <-timer.C:
		cleanup()
		return nil, ErrQueryTimeout
	case resp, ok := <-p.ch:
		// cleanup already done by routeResponse (it deleted the entry) or by
		// Close (which closed the channel); call cleanup to be safe/idempotent.
		if !ok {
			return nil, ErrServerClosed
		}
		if resp.Kind == KindError {
			return resp, fmt.Errorf("dht: peer error %d", resp.ErrorCode)
		}
		return resp, nil
	}
}

// Ping sends a ping and returns the responder's node id.
func (s *Server) Ping(ctx context.Context, addr *net.UDPAddr) (NodeID, error) {
	resp, err := s.query(ctx, addr, func(txn []byte) ([]byte, error) {
		return BuildPingQuery(txn, s.self)
	})
	if err != nil {
		return NodeID{}, err
	}
	return resp.SenderID, nil
}

// FindNode sends find_node(target) to addr and returns the contacts it reports.
func (s *Server) FindNode(ctx context.Context, addr *net.UDPAddr, target NodeID) ([]Contact, error) {
	resp, err := s.query(ctx, addr, func(txn []byte) ([]byte, error) {
		return BuildFindNodeQuery(txn, s.self, target)
	})
	if err != nil {
		return nil, err
	}
	return ParseCompactNodes(resp.Nodes)
}

// GetPeersResult is what a get_peers response yields: either peers (values) or
// closer nodes to continue the search, plus the token for a later announce.
type GetPeersResult struct {
	Peers []PeerAddr
	Nodes []Contact
	Token []byte
}

// GetPeers sends get_peers(infoHash) to addr and returns its result.
func (s *Server) GetPeers(ctx context.Context, addr *net.UDPAddr, infoHash NodeID) (GetPeersResult, error) {
	resp, err := s.query(ctx, addr, func(txn []byte) ([]byte, error) {
		return BuildGetPeersQuery(txn, s.self, infoHash)
	})
	if err != nil {
		return GetPeersResult{}, err
	}
	var out GetPeersResult
	out.Token = resp.Token
	if len(resp.Values) > 0 {
		if peers, err := ParseCompactPeers(resp.Values); err == nil {
			out.Peers = peers
		}
	}
	if len(resp.Nodes) > 0 {
		if nodes, err := ParseCompactNodes(resp.Nodes); err == nil {
			out.Nodes = nodes
		}
	}
	return out, nil
}

// Bootstrap seeds the routing table by sending find_node(self) to each
// configured bootstrap node. It resolves each host:port, queries it, and adds
// any contacts returned. Errors for individual bootstrap nodes are tolerated
// (best effort); it returns an error only if no bootstrap node could be reached.
//
// Security: host:port strings are the operator's own configured bootstrap list
// (trusted input), resolved with the standard resolver; discovered contacts are
// address hints added to the bounded table, never dialed/trusted (CWE-345).
func (s *Server) Bootstrap(ctx context.Context) error {
	if len(s.cfg.BootstrapNodes) == 0 {
		return errors.New("dht: no bootstrap nodes configured")
	}
	var reached int
	var lastErr error
	for _, hp := range s.cfg.BootstrapNodes {
		addr, err := net.ResolveUDPAddr("udp", hp)
		if err != nil {
			lastErr = err
			continue
		}
		contacts, err := s.FindNode(ctx, addr, s.self)
		if err != nil {
			lastErr = err
			continue
		}
		reached++
		for _, c := range contacts {
			s.rt.Add(c)
		}
	}
	if reached == 0 {
		return fmt.Errorf("dht: no bootstrap node reachable: %w", lastErr)
	}
	return nil
}

// ---- helpers ----

// sameUDPAddr reports whether two UDP addresses have the same IP and port.
func sameUDPAddr(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Port == b.Port && a.IP.Equal(b.IP)
}

// encodeCompactPeer serialises one PeerAddr to the 6-byte compact peer form.
func encodeCompactPeer(p PeerAddr) ([]byte, error) {
	ip4 := p.IP.To4()
	if ip4 == nil {
		return nil, ErrNodeInfo
	}
	out := make([]byte, 0, compactPeerLen)
	out = append(out, ip4...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], p.Port)
	out = append(out, pb[:]...)
	return out, nil
}

// port16 converts a port number to uint16 only when it fits (0-65535).
//
// SECURITY: an explicit range check before the narrowing conversion, so a value can never wrap into a different
// port (CWE-190, gosec G115). Both callers' values are already bounded (UDP source ports by the kernel, announce
// ports by ParseMessage); this keeps the bound visible at the conversion.
func port16(p int) (uint16, bool) {
	if p < 0 || p > 65535 {
		return 0, false
	}
	return uint16(p), true
}
