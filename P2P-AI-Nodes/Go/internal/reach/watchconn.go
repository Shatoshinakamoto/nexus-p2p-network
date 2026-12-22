package reach

// watchconn.go: names, and on request refuses, the key exchange of a TLS session as it passes over a stream (plan row
// SHP-N3, docs/features/reach-post-quantum.md).
//
// On a relayed path reach adds no encryption of its own: the program behind `p2preach dial` and the gateway behind
// `p2preach serve` have their TLS session with each other, and the relay forwards it. watchedConn sits on such a stream
// at either end and reads the two hello messages as they pass (tlshello.go):
//
//	program (TLS client) -> dial: watchedConn -> relay -> serve: watchedConn -> gateway (TLS server)
//
// The direct TCP path (punch.go) uses it the same way, under its own TLS, so that a refusal there is told during the
// handshake too.
//
// It has two ways to work. Watching only, it changes, delays and holds back nothing. With require on it holds the first
// bytes of each direction until its hello has been read, and lets them go only when the client offers TLS 1.3 with a
// post-quantum hybrid and the server picks one; so a stream that is not TLS at all, which the relay could read, never
// gets one byte across.
//
// A refusal is told to both ends with one and the same record, the standard TLS alert insufficient_security: the TLS
// client gets it in place of the server's hello, the serving end gets it in place of the client's hello or right after
// it. The end that receives it names the reason in its own log (keyExchangeRefusal).
//
// Inputs / trust boundaries: both directions are untrusted bytes. The two hellos are part of the transcript that both
// TLS ends sign, so a relay that changes a group to mislead this check breaks the handshake it is part of. An alert is
// not part of it: whoever is on the path can forge one. That ends a session, which such a party can do anyway, and
// puts a wrong reason in a log; it never lets a session through.
// Outputs: the same bytes, one of the words of keyexchange.go, or a refusal.
//
// Security controls:
//   - CWE-757, CWE-319, NIST SC-8: with require on nothing is forwarded before the check, and anything that is not a
//     post-quantum TLS 1.3 handshake is refused (fail closed, CWE-636): plain text, TLS 1.2, a classical group, data sent
//     before the server's answer (it would rest on an older session's keys), and whatever follows an alert.
//   - CWE-400, CWE-770: at most one hello per direction is held (tlshello.go caps it); the caller's idle deadline runs
//     on as before; waiting for a refusal to arrive is bounded in time and bytes.
//   - What it does not do: it reads the hellos only. A program that starts a handshake on purpose and then sends
//     something else in it is not caught; both ends belong to the person who switched the check on.
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	refusalLinger = 2 * time.Second // how long Close waits for a refusal to reach the other end
	refusalDrain  = 1 << 20         // and how many bytes it throws away meanwhile (a server's hello flight is a few KiB)
)

// watchedConn is a stream whose TLS hellos are read as they pass. Use newWatchedConn.
type watchedConn struct {
	net.Conn
	agent   bool // true: the TLS client is at the far end of Conn (serving side); false: it is at this end (dialing side)
	require bool

	mu      sync.Mutex
	in      watchedDir // read from Conn: what the far end sends
	out     watchedDir // written to Conn
	refusal error      // set once: nothing passes any more
	told    bool       // the TLS client at this end has been sent the alert (TellRefused)
	farTold bool       // the far end has been sent the alert

	// rmu lets one goroutine at a time read Conn: a caller of Read, or Close while it waits for the far end. The
	// connection of a Dialer has a buffered reader, which two must not use at once (CWE-362).
	rmu       sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

// watchedDir is one direction of a watchedConn.
type watchedDir struct {
	scan  helloScan
	tail  []byte // a client's direction: the first bytes after its hello, as many as an alert record has
	held  []byte // require only: bytes that wait for the check, or passed it and wait to be read
	open  bool   // require only: the check passed
	ended bool   // require only: nothing follows after held (the server's alert ended the session)
}

// feed gives the next bytes of the direction to the scan and returns how many of them followed the hello or alert.
func (d *watchedDir) feed(p []byte) int {
	rest := d.scan.feed(p)
	if d.scan.state == scanHello && !d.scan.server {
		d.tail = append(d.tail, rest[:min(len(rest), len(alertInsufficientSecurity)-len(d.tail))]...)
	}
	return len(rest)
}

// settled reports that the direction has nothing more to tell.
func (d *watchedDir) settled() bool {
	return d.scan.state != scanMore &&
		(d.scan.state != scanHello || d.scan.server || len(d.tail) == len(alertInsufficientSecurity))
}

// newWatchedConn watches c. agent tells which end this is; require turns the refusal on.
func newWatchedConn(c net.Conn, agent, require bool) *watchedConn {
	w := &watchedConn{Conn: c, agent: agent, require: require}
	w.in.scan.server, w.out.scan.server = !agent, agent
	return w
}

// hellos returns the TLS client's and the TLS server's direction. Callers hold mu.
func (w *watchedConn) hellos() (client, server *watchedDir) {
	if w.agent {
		return &w.in, &w.out
	}
	return &w.out, &w.in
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
	}
	pass, settled := !w.require || d.open, d.settled()
	w.mu.Unlock()
	if pass {
		n, err := w.readConn(p)
		if !settled {
			w.mu.Lock()
			d.feed(p[:n])
			w.mu.Unlock()
		}
		return n, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	// SECURITY: the caller sees nothing of this direction until its hello passed the check (CWE-757).
	buf := make([]byte, 4096)
	for {
		n, err := w.readConn(buf)
		w.mu.Lock()
		d.held = append(d.held, buf[:n]...)
		rest := d.feed(buf[:n])
		if d.scan.state != scanMore {
			if rerr := w.judge(d, rest); rerr != nil {
				w.mu.Unlock()
				w.tellFar()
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

// readConn reads the underlying connection.
func (w *watchedConn) readConn(p []byte) (int, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	return w.Conn.Read(p)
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
	}
	rest := 0
	if !d.settled() {
		rest = d.feed(p)
	}
	if !w.require || d.open {
		w.mu.Unlock()
		return w.Conn.Write(p)
	}
	// SECURITY: nothing of this direction leaves for the relay until its hello passed the check (CWE-319, CWE-757).
	d.held = append(d.held, p...)
	if d.scan.state == scanMore {
		w.mu.Unlock()
		return len(p), nil
	}
	if err := w.judge(d, rest); err != nil {
		w.mu.Unlock()
		w.tellFar()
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

// judge decides about a direction whose scan has settled (require only); rest is how many of the held bytes followed the
// record that settled it. Callers hold mu.
//
// Security: only a hello that leads to a post-quantum TLS 1.3 session passes; every other outcome refuses.
func (w *watchedConn) judge(d *watchedDir, rest int) error {
	s := &d.scan
	ok := false
	switch {
	case s.state == scanHello && s.server:
		ok = s.info.word() == KeyExchangeHybrid
	case s.state == scanHello:
		// SECURITY: early data is protected by the keys of an older session that nobody checked here.
		ok = s.info.offersHybrid() && !s.info.earlyData
	case s.state == scanAlert && s.server:
		// The server ended the session itself, and its client may see why (an alert holds no secret).
		// SECURITY: the alert alone, and nothing after it, not even from the same segment. Anyone on the path can put an
		// alert in front of a server's hello, and a client may skip a warning and accept the hello (CWE-757).
		d.held = d.held[:len(d.held)-rest]
		ok, d.ended = true, true
	}
	if !ok {
		w.refusal, d.held = ErrPostQuantumRequired, nil
		if w.farRefused() { // the other end said it first
			w.refusal = ErrPeerRequiresPostQuantum
		}
		return w.refusal
	}
	d.open = true
	return nil
}

// farRefused reports whether the far end sent the alert that stands for its refusal. Callers hold mu.
func (w *watchedConn) farRefused() bool {
	s := &w.in.scan
	return s.state == scanAlert && s.info.alert == insufficientSec || bytes.Equal(w.in.tail, alertInsufficientSecurity)
}

// tellFar sends the far end the alert that explains this side's refusal: once, and only this side's own.
//
// The dialing side may send it at any time, because it holds a hello back until it is complete, so the alert is either
// the first record or the one after the hello. The serving side sends it to a TLS client only; a program that sent
// something else could not read it.
func (w *watchedConn) tellFar() {
	w.mu.Lock()
	client, _ := w.hellos()
	send := w.refusal == ErrPostQuantumRequired && !w.farTold && (!w.agent || client.scan.state == scanHello)
	w.farTold = w.farTold || send
	w.mu.Unlock()
	if send {
		_ = w.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second)) // SECURITY: no slow reader (CWE-400)
		_, _ = w.Conn.Write(alertInsufficientSecurity)
	}
}

// Close closes the stream. After a refusal it first gives the other end a moment to read the alert and close: closing a
// TCP socket that still holds unread bytes resets the connection, and the reset can overtake the alert.
//
// Security: bounded in time and bytes, and it happens once, however many callers there are (CWE-400). A goroutine that is
// still blocked in Read is woken by the same time limit.
func (w *watchedConn) Close() error {
	w.closeOnce.Do(func() {
		w.mu.Lock()
		linger := w.farTold
		w.mu.Unlock()
		if linger {
			t := time.AfterFunc(refusalLinger, func() { _ = w.Conn.Close() })
			_, _ = io.Copy(io.Discard, io.LimitReader(readerFunc(w.readConn), refusalDrain))
			t.Stop()
		}
		w.closeErr = w.Conn.Close()
	})
	return w.closeErr
}

// readerFunc is an io.Reader made of a function.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// TellRefused writes the standard TLS alert insufficient_security to client when conn, a connection of a Dialer that
// carries client's TLS session, was refused by this side for its key exchange. It does nothing in every other case (a
// client that sent no TLS hello could not read an alert). Code that copies between the two (splice here, the relay of
// internal/egress) calls it before it closes client, so the program there reports "insufficient security level" instead
// of a connection that just ended.
func TellRefused(client, conn net.Conn) {
	w, ok := conn.(*watchedConn)
	if !ok || w.agent {
		return
	}
	w.mu.Lock()
	hello, _ := w.hellos()
	send := w.refusal != nil && !w.told && hello.scan.state == scanHello
	w.told = w.told || send
	w.mu.Unlock()
	if send {
		_ = client.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = client.Write(alertInsufficientSecurity)
	}
}

// KeyExchange names the key exchange of the TLS session inside the stream; "unknown" until its handshake went through,
// and for a stream that carries no TLS.
//
// Security: the word comes from the server's hello, and only when the client's hello offered that group, so stray bytes
// that look like one hello alone name nothing.
func (w *watchedConn) KeyExchange() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	cd, sd := w.hellos()
	client, server := &cd.scan, &sd.scan
	if client.state != scanHello {
		return KeyExchangeUnknown
	}
	// A session that was refused may have no server hello. A client without a hybrid could only have had a classical one.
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
	if w.refusal == nil && w.farRefused() {
		return ErrPeerRequiresPostQuantum
	}
	return w.refusal
}

// outcome is the outcome= part of the serving side's log line about the session: "ok" or the refusal, with by=dialer
// when the dialing side refused. Fixed words only (CWE-117).
func (w *watchedConn) outcome() string {
	switch w.keyExchangeRefusal() {
	case nil:
		return "ok"
	case ErrPostQuantumRequired:
		return refusedPostQuantum
	}
	return refusedPostQuantum + " by=dialer"
}
