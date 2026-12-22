package reach

// watchconn.go: names, and on request refuses, the key exchange of a TLS session that another program runs inside a
// relayed stream (plan row SHP-N3, docs/features/reach-post-quantum.md).
//
// On a relayed path reach adds no encryption of its own: the program behind `p2preach dial` and the gateway behind
// `p2preach serve` have their TLS session with each other, and the relay forwards it. watchedConn sits on such a stream
// at either end and reads the two hello messages as they pass (tlshello.go):
//
//	program (TLS client) -> dial: watchedConn -> relay -> serve: watchedConn -> gateway (TLS server)
//
// It has two ways to work. Watching only, it changes, delays and holds back nothing. With require on it holds the first
// bytes of each direction until its hello has been read, and lets them go only when the client offers TLS 1.3 with a
// post-quantum hybrid and the server picks one; so a stream that is not TLS at all, which the relay could read, never
// gets one byte across.
//
// Inputs / trust boundaries: both directions are untrusted bytes. The two hellos are part of the transcript that both
// TLS ends sign, so a relay that changes a group to mislead this check breaks the handshake it is part of.
// Outputs: the same bytes, one of the words of keyexchange.go, or a refusal: an error for our side and, for the TLS
// client, the standard alert insufficient_security (RFC 8446 section 6.2).
//
// Security controls:
//   - CWE-757, CWE-319, NIST SC-8: with require on nothing is forwarded before the check, and anything that is not a
//     post-quantum TLS 1.3 handshake is refused (fail closed, CWE-636): plain text, TLS 1.2, a classical group, data sent
//     before the server's answer (it would rest on an older session's keys).
//   - CWE-400, CWE-770: at most one hello per direction is held (tlshello.go caps it); the caller's idle deadline runs
//     on as before.
//   - What it does not do: it reads the hellos only. A program that starts a handshake on purpose and then sends
//     something else in it is not caught; both ends belong to the person who switched the check on.
//
// Dependencies: Go standard library only.

import (
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

// watchedConn is a relayed stream whose TLS hellos are read as they pass. Use newWatchedConn.
type watchedConn struct {
	net.Conn
	agent   bool // true: the TLS client is at the far end of Conn (serving agent); false: it is the caller (dialer)
	require bool

	mu      sync.Mutex
	in      watchedDir // read from Conn
	out     watchedDir // written to Conn
	refusal error      // set once: nothing passes any more
	told    bool       // the TLS client has been sent the alert
}

// watchedDir is one direction of a watchedConn.
type watchedDir struct {
	scan  helloScan
	held  []byte // require only: bytes that wait for the check, or passed it and wait to be read
	open  bool   // require only: the check passed
	ended bool   // require only: after held nothing follows (the server's alert ended the session)
}

// newWatchedConn watches c. agent tells which end this is; require turns the refusal on.
func newWatchedConn(c net.Conn, agent, require bool) *watchedConn {
	w := &watchedConn{Conn: c, agent: agent, require: require}
	w.in.scan.server, w.out.scan.server = !agent, agent
	return w
}

// hellos returns the scans of the TLS client's and the TLS server's direction. Callers hold mu.
func (w *watchedConn) hellos() (client, server *helloScan) {
	if w.agent {
		return &w.in.scan, &w.out.scan
	}
	return &w.out.scan, &w.in.scan
}

// Read gives the bytes of the far end.
func (w *watchedConn) Read(p []byte) (int, error) {
	d := &w.in
	w.mu.Lock()
	switch {
	case w.refusal != nil:
		defer w.mu.Unlock()
		return 0, w.refusal
	case d.open && len(d.held) > 0:
		n := copy(p, d.held)
		d.held = d.held[n:]
		w.mu.Unlock()
		return n, nil
	case d.ended:
		w.mu.Unlock()
		return 0, io.EOF
	case d.open || (!w.require && d.scan.state != scanMore):
		w.mu.Unlock()
		return w.Conn.Read(p)
	}
	w.mu.Unlock()
	if !w.require {
		n, err := w.Conn.Read(p)
		w.mu.Lock()
		d.scan.feed(p[:n])
		w.mu.Unlock()
		return n, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	// SECURITY: the caller sees nothing of this direction until its hello passed the check (CWE-757).
	buf := make([]byte, 4096)
	for {
		n, err := w.Conn.Read(buf)
		w.mu.Lock()
		d.scan.feed(buf[:n])
		d.held = append(d.held, buf[:n]...)
		if d.scan.state != scanMore {
			if rerr := w.judge(d); rerr != nil {
				w.mu.Unlock()
				w.tellFarClient()
				return 0, rerr
			}
			n = copy(p, d.held)
			d.held = d.held[n:]
			w.mu.Unlock()
			return n, nil
		}
		w.mu.Unlock()
		if err != nil {
			return 0, err
		}
	}
}

// Write sends bytes to the far end.
func (w *watchedConn) Write(p []byte) (int, error) {
	d := &w.out
	w.mu.Lock()
	switch {
	case w.refusal != nil:
		defer w.mu.Unlock()
		return 0, w.refusal
	case d.ended:
		w.mu.Unlock()
		return 0, io.ErrClosedPipe
	case d.open || (!w.require && d.scan.state != scanMore):
		w.mu.Unlock()
		return w.Conn.Write(p)
	}
	d.scan.feed(p)
	if !w.require {
		w.mu.Unlock()
		return w.Conn.Write(p)
	}
	// SECURITY: nothing of this direction leaves for the relay until its hello passed the check (CWE-319, CWE-757).
	d.held = append(d.held, p...)
	if d.scan.state == scanMore {
		w.mu.Unlock()
		return len(p), nil
	}
	if err := w.judge(d); err != nil {
		w.mu.Unlock()
		w.tellFarClient()
		return 0, err
	}
	b := d.held
	d.held = nil
	w.mu.Unlock()
	if _, err := w.Conn.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

// judge decides about a direction whose scan has settled (require only). Callers hold mu.
//
// Security: only a hello that leads to a post-quantum TLS 1.3 session passes; every other outcome refuses.
func (w *watchedConn) judge(d *watchedDir) error {
	s := &d.scan
	ok := false
	switch s.state {
	case scanHello:
		if s.server {
			ok = s.info.word() == KeyExchangeHybrid
		} else {
			// SECURITY: early data is protected by the keys of an older session that nobody checked here.
			ok = s.info.offersHybrid() && !s.info.earlyData
		}
	case scanAlert:
		// The server ended the session itself. Its alert (no secret) goes to the client, and nothing after it: a
		// client may skip a warning and take a hello that follows, which would then be unchecked.
		ok, d.ended = true, true
	}
	if !ok {
		w.refusal, d.held = ErrPostQuantumRequired, nil
		return w.refusal
	}
	d.open = true
	return nil
}

// tellFarClient sends the TLS client at the far end (agent side) the alert that explains the refusal.
func (w *watchedConn) tellFarClient() {
	if w.agent && w.takeAlert() {
		_ = w.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = w.Conn.Write(alertInsufficientSecurity)
	}
}

// takeAlert reports, once, that a refusal must be told to the TLS client. A client that sent no TLS hello gets nothing:
// it could not read an alert.
func (w *watchedConn) takeAlert() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	client, _ := w.hellos()
	if w.refusal == nil || w.told || client.state != scanHello {
		return false
	}
	w.told = true
	return true
}

// TellRefused writes the standard TLS alert insufficient_security to client when conn, a connection of a Dialer that
// carries client's TLS session, was refused for its key exchange. It does nothing in every other case. Code that copies
// between the two (splice here, the relay of internal/egress) calls it before it closes client, so the program there
// reports "insufficient security level" instead of a connection that just ended.
func TellRefused(client, conn net.Conn) {
	w, ok := conn.(*watchedConn)
	if !ok || w.agent || !w.takeAlert() {
		return
	}
	_ = client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = client.Write(alertInsufficientSecurity)
}

// KeyExchange names the key exchange of the TLS session inside the stream; "unknown" until its handshake went through,
// and for a stream that carries no TLS.
//
// Security: the word comes from the server's hello, and only when the client's hello offered that group, so stray bytes
// that look like one hello alone name nothing.
func (w *watchedConn) KeyExchange() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	client, server := w.hellos()
	if client.state != scanHello {
		return KeyExchangeUnknown
	}
	// A session that was refused has no server hello. A client without a hybrid could only have had a classical one.
	if (w.refusal != nil || server.state == scanAlert) && !client.info.offersHybrid() {
		return KeyExchangeClassical
	}
	if server.state != scanHello {
		return KeyExchangeUnknown
	}
	if server.info.tls13 && (len(server.info.groups) != 1 || !slices.Contains(client.info.groups, server.info.groups[0])) {
		return KeyExchangeUnknown
	}
	return server.info.word()
}

// keyExchangeRefusal is why the session was refused, by this side or by the other one, or nil.
func (w *watchedConn) keyExchangeRefusal() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.refusal != nil {
		return w.refusal
	}
	client, server := w.hellos()
	// The other side's agent answers a classical client with this alert. A client that did offer a hybrid got it for
	// another reason, which is not ours to explain.
	if server.state == scanAlert && server.info.alert == insufficientSec && client.state == scanHello && !client.info.offersHybrid() {
		return ErrPeerRequiresPostQuantum
	}
	return nil
}
