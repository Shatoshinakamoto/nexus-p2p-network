package reach

// watchconn_test.go: tests of watchconn.go (plan row SHP-N3): the key exchange of a TLS session that passes through is
// named right at both ends, and with the switch on a session without a post-quantum key exchange is refused by either
// end, before anything of it gets across, with the reason told to both.

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// chain is the whole way of a relayed session in one process:
//
//	program -- dial side (watched) == wire == serving side (watched) -- gateway
type chain struct {
	program, gateway net.Conn     // the ends of the two programs
	dial, serve      *watchedConn // the two watchers
	up, down         *sniffConn   // everything that crossed the wire, dial side to serving side and back
	done             chan struct{}
}

func newChain(t *testing.T, dialRequires, serveRequires bool) *chain {
	t.Helper()
	program, dialLocal := tcpPair(t)
	wireA, wireB := tcpPair(t)
	serveLocal, gateway := tcpPair(t)
	c := &chain{program: program, gateway: gateway, up: &sniffConn{Conn: wireA}, down: &sniffConn{Conn: wireB}, done: make(chan struct{})}
	c.dial, c.serve = newWatchedConn(c.up, false, dialRequires), newWatchedConn(c.down, true, serveRequires)
	one := make(chan struct{})
	go func() { splice(dialLocal, dialLocal, c.dial, 10*time.Second); close(one) }()
	go func() { splice(c.serve, c.serve, serveLocal, 10*time.Second); <-one; close(c.done) }()
	return c
}

// wait ends the two programs' connections and waits until both splices are over.
func (c *chain) wait(t *testing.T) {
	t.Helper()
	_ = c.program.Close()
	_ = c.gateway.Close()
	select {
	case <-c.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the connections did not end")
	}
}

func TestWatchedConnNamesTheKeyExchange(t *testing.T) {
	none := func(*tls.Config) {}
	only := func(g ...tls.CurveID) func(*tls.Config) { return func(c *tls.Config) { c.CurvePreferences = g } }
	old := func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }
	for _, tc := range []struct {
		name            string
		program, server func(*tls.Config)
		word            string
	}{
		{"both have the hybrid", none, none, KeyExchangeHybrid},
		{"program without it", only(tls.X25519), none, KeyExchangeClassical},
		{"gateway without it", none, only(tls.X25519), KeyExchangeClassical},
		{"gateway asks for a new hello", none, only(tls.CurveP256), KeyExchangeClassical},
		{"TLS 1.2 program", old, none, KeyExchangeClassical},
		{"TLS 1.2 gateway", none, old, KeyExchangeClassical},
	} {
		for _, require := range []bool{false, true} {
			if require && tc.word != KeyExchangeHybrid {
				continue // TestWatchedConnRefuses
			}
			t.Run(tc.name+map[bool]string{false: ", watching", true: ", required"}[require], func(t *testing.T) {
				client, server := tlsPair(t)
				tc.program(client)
				tc.server(server)
				c := newChain(t, require, require)
				p, g := tls.Client(c.program, client), tls.Server(c.gateway, server)
				msg := make([]byte, 300<<10) // many records, both ways at once
				for i := range msg {
					msg[i] = byte(rand.IntN(256))
				}
				_ = p.SetDeadline(time.Now().Add(10 * time.Second))
				_ = g.SetDeadline(time.Now().Add(10 * time.Second))
				go func() { _, _ = io.Copy(g, g) }()
				go func() { _, _ = p.Write(msg) }()
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(p, got); err != nil || !bytes.Equal(got, msg) {
					t.Fatalf("the bytes did not come back as they went: %v", err)
				}
				for end, w := range map[string]*watchedConn{"dial": c.dial, "serve": c.serve} {
					if w.KeyExchange() != tc.word || w.keyExchangeRefusal() != nil || w.outcome() != "ok" {
						t.Errorf("%s side: %q, %v, %s; want %q", end, w.KeyExchange(), w.keyExchangeRefusal(), w.outcome(), tc.word)
					}
				}
				if want := KeyExchange(p.ConnectionState()); want != tc.word {
					t.Errorf("the program's own TLS says %q", want)
				}
				c.wait(t)
			})
		}
	}
}

// SECURITY: with the switch on at either end, a session without a post-quantum key exchange does not come about, the
// part of it that would have crossed the refusing end does not cross, and both ends can say why (CWE-757, CWE-319).
func TestWatchedConnRefuses(t *testing.T) {
	none := func(*tls.Config) {}
	x25519 := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }
	p256 := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} }
	old := func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }
	for _, tc := range []struct {
		name            string
		dial, serve     bool
		program, server func(*tls.Config)
		dialErr         error
		serveOutcome    string
		dialWord        string
		serveWord       string
	}{
		{"dial side requires, program without it", true, false, x25519, none,
			ErrPostQuantumRequired, refusedPostQuantum + " by=dialer", KeyExchangeClassical, KeyExchangeUnknown},
		{"dial side requires, gateway without it", true, false, none, x25519,
			ErrPostQuantumRequired, refusedPostQuantum + " by=dialer", KeyExchangeClassical, KeyExchangeClassical},
		{"dial side requires, gateway asks for a classical hello", true, false, none, p256,
			ErrPostQuantumRequired, refusedPostQuantum + " by=dialer", KeyExchangeClassical, KeyExchangeClassical},
		{"dial side requires, TLS 1.2 program", true, false, old, none,
			ErrPostQuantumRequired, refusedPostQuantum + " by=dialer", KeyExchangeClassical, KeyExchangeUnknown},
		{"dial side requires, TLS 1.2 gateway", true, false, none, old,
			ErrPostQuantumRequired, refusedPostQuantum + " by=dialer", KeyExchangeClassical, KeyExchangeClassical},
		{"serving side requires, program without it", false, true, x25519, none,
			ErrPeerRequiresPostQuantum, refusedPostQuantum, KeyExchangeClassical, KeyExchangeClassical},
		{"serving side requires, gateway without it", false, true, none, x25519,
			ErrPeerRequiresPostQuantum, refusedPostQuantum, KeyExchangeUnknown, KeyExchangeClassical},
		{"serving side requires, TLS 1.2 program", false, true, old, none,
			ErrPeerRequiresPostQuantum, refusedPostQuantum, KeyExchangeClassical, KeyExchangeClassical},
		{"both require, program without it", true, true, x25519, none,
			ErrPostQuantumRequired, refusedPostQuantum + " by=dialer", KeyExchangeClassical, KeyExchangeUnknown},
		{"both require, gateway without it", true, true, none, x25519,
			ErrPeerRequiresPostQuantum, refusedPostQuantum, KeyExchangeUnknown, KeyExchangeClassical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := tlsPair(t)
			tc.program(client)
			tc.server(server)
			c := newChain(t, tc.dial, tc.serve)
			g := &sniffConn{Conn: c.gateway}
			go func() {
				s := tls.Server(g, server)
				_ = s.SetDeadline(time.Now().Add(5 * time.Second))
				_ = s.Handshake()
				_ = s.Close()
			}()
			p := tls.Client(c.program, client)
			_ = p.SetDeadline(time.Now().Add(5 * time.Second))
			// The program hears a TLS reason, in words of its own TLS library.
			if err := p.Handshake(); err == nil || !strings.Contains(err.Error(), "insufficient security level") {
				t.Errorf("the program was told: %v", err)
			}
			_ = p.Close() // as every TLS program does after a failed handshake
			<-c.done
			if err := ConnRefusal(c.dial); !errors.Is(err, tc.dialErr) {
				t.Errorf("dial side: %v, want %v", err, tc.dialErr)
			}
			if got := c.serve.outcome(); got != tc.serveOutcome {
				t.Errorf("serving side: %q, want %q", got, tc.serveOutcome)
			}
			if d, s := c.dial.KeyExchange(), c.serve.KeyExchange(); d != tc.dialWord || s != tc.serveWord {
				t.Errorf("words: dial %q, serve %q; want %q, %q", d, s, tc.dialWord, tc.serveWord)
			}
			// SECURITY: a refused hello stays on the refusing side; the other end gets the alert in its place.
			up, down := c.up.bytes(), c.down.bytes()
			clientHello, _ := scanOf(up, false, whole)
			serverHello, _ := scanOf(down, true, whole)
			switch {
			case tc.dial && tc.dialWord == KeyExchangeClassical && tc.serveWord == KeyExchangeUnknown: // the program's hello
				if !bytes.Equal(up, alertInsufficientSecurity) || len(down) != 0 {
					t.Errorf("%d bytes went up and %d down; want the alert alone", len(up), len(down))
				}
			case tc.serve && tc.serveWord == KeyExchangeClassical && tc.dialWord == KeyExchangeUnknown: // the gateway's hello
				if serverHello.state != scanAlert || !bytes.Equal(down, alertInsufficientSecurity) {
					t.Errorf("the refused server hello went out: %d bytes", len(down))
				}
			case tc.dial: // the gateway's hello reached the dial side and stopped there
				if clientHello.state != scanHello || !bytes.HasSuffix(up, alertInsufficientSecurity) {
					t.Error("the serving side was not told")
				}
			default: // the program's hello reached the serving side and stopped there
				if !bytes.Equal(down, alertInsufficientSecurity) || len(g.bytes()) != 0 {
					t.Errorf("%d bytes came back, the gateway wrote %d", len(down), len(g.bytes()))
				}
			}
		})
	}
}

// SECURITY: a program that speaks no TLS at all gets nothing across while the switch is on: that is the one case where a
// relay could read everything (CWE-319). With the switch off it works, and its key exchange is "unknown".
func TestWatchedConnPlainText(t *testing.T) {
	secret := []byte("GET /private HTTP/1.1\r\nAuthorization: marker-of-this-test\r\n\r\n")
	for _, tc := range []struct{ dial, serve bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		c := newChain(t, tc.dial, tc.serve)
		_, _ = c.program.Write(secret)
		_ = c.gateway.SetReadDeadline(time.Now().Add(3 * time.Second))
		got, _ := io.ReadAll(io.LimitReader(c.gateway, int64(len(secret))))
		wire := c.up.bytes()
		if !tc.dial && !tc.serve {
			if !bytes.Equal(got, secret) || !bytes.Equal(wire, secret) || c.dial.KeyExchange() != KeyExchangeUnknown ||
				c.serve.KeyExchange() != KeyExchangeUnknown || c.serve.outcome() != "ok" {
				t.Errorf("off: the gateway got %q", got)
			}
			c.wait(t)
			continue
		}
		if bytes.Contains(got, []byte("marker")) || (tc.dial && bytes.Contains(wire, []byte("marker"))) {
			t.Errorf("%+v: plain text crossed: gateway %q, wire %q", tc, got, wire)
		}
		c.wait(t)
		if !strings.HasPrefix(c.serve.outcome(), refusedPostQuantum) || (tc.dial && !errors.Is(ConnRefusal(c.dial), ErrPostQuantumRequired)) {
			t.Errorf("%+v: serving side %q, dial side %v", tc, c.serve.outcome(), ConnRefusal(c.dial))
		}
		// A program that sent no TLS is not sent a TLS alert, which would be noise to it.
		_ = c.program.SetReadDeadline(time.Now().Add(time.Second))
		if b, _ := io.ReadAll(c.program); len(b) != 0 {
			t.Errorf("%+v: the program was sent %q", tc, b)
		}
	}
	// A server that speaks first (SSH, SMTP) is held back as well.
	a, b := tcpPair(t)
	w := newWatchedConn(a, true, true)
	if _, err := w.Write([]byte("SSH-2.0-marker\r\n")); !errors.Is(err, ErrPostQuantumRequired) {
		t.Errorf("a banner was sent: %v", err)
	}
	_ = w.Close()
	if got, _ := io.ReadAll(b); len(got) != 0 {
		t.Errorf("the far end got %q", got)
	}
}

// farBytes gives w the bytes the far end sends, cut into pieces, and returns what a reader of w gets.
func farBytes(t *testing.T, w *watchedConn, far net.Conn, pieces ...[]byte) ([]byte, error) {
	t.Helper()
	go func() {
		for _, p := range pieces {
			_, _ = far.Write(p)
			time.Sleep(10 * time.Millisecond) // so that each piece is a read of its own
		}
		_ = far.(*net.TCPConn).CloseWrite()
	}()
	return io.ReadAll(w)
}

// SECURITY: an alert is not signed by anyone, so a relay can put one in front of a gateway's hello. The reader of a
// session that must be post-quantum gets the alert and nothing more, however the bytes are cut (CWE-757).
func TestWatchedConnAlertCannotSmuggleAHello(t *testing.T) {
	for name, alert := range map[string][]byte{"fatal": alertInsufficientSecurity, "warning, user_canceled": {recordAlert, 3, 3, 0, 2, 1, 90}} {
		all := slices.Concat(alert, classicalSrv)
		cuts := map[string][][]byte{"one segment": {all}, "two segments": {alert, classicalSrv},
			"cut inside the alert": {all[:3], all[3:]}, "cut inside the hello": {all[:20], all[20:]}}
		for cut, pieces := range cuts {
			a, b := tcpPair(t)
			w := newWatchedConn(a, false, true)
			if _, err := w.Write(goodClient); err != nil {
				t.Fatal(err)
			}
			got, err := farBytes(t, w, b, pieces...)
			if !bytes.Equal(got, alert) || err != nil {
				t.Errorf("%s, %s: the program got %d bytes (%v), want the alert alone", name, cut, len(got), err)
			}
			if w.KeyExchange() == KeyExchangeHybrid {
				t.Errorf("%s, %s: called a hybrid", name, cut)
			}
			// The same at the serving side, where the gateway itself sends it.
			a, b = tcpPair(t)
			w = newWatchedConn(a, true, true)
			for _, p := range pieces {
				_, _ = w.Write(p)
			}
			_ = w.Close()
			if got, _ := io.ReadAll(b); !bytes.Equal(got, alert) {
				t.Errorf("%s, %s: the serving side sent %d bytes, want the alert alone", name, cut, len(got))
			}
		}
	}
}

// SECURITY: early data travels under the keys of an older session, which nobody checked here.
func TestWatchedConnRefusesEarlyData(t *testing.T) {
	hello := record(recordHandshake, hsMsg(helloClientHello, clientHelloBody(extBlock(versionsExt(0x0304), groupsExt(gHybrid), extension(extEarlyData, nil)))))
	a, _ := tcpPair(t)
	if _, err := newWatchedConn(a, false, true).Write(hello); !errors.Is(err, ErrPostQuantumRequired) {
		t.Errorf("required: %v", err)
	}
	if _, err := newWatchedConn(a, false, false).Write(hello); err != nil {
		t.Errorf("watching: %v", err)
	}
}

// A hostile peer cannot get a word it did not earn: the word needs both hellos, and they must fit each other.
func TestWatchedConnWordNeedsBothHellos(t *testing.T) {
	for name, tc := range map[string]struct {
		client, server []byte
		want           string
	}{
		"both":                             {goodClient, goodServer, KeyExchangeHybrid},
		"the server's alone":               {[]byte("hello"), goodServer, KeyExchangeUnknown},
		"the client's alone":               {goodClient, []byte("hello"), KeyExchangeUnknown},
		"a group the client did not offer": {classicalCli, goodServer, KeyExchangeUnknown},
		"nothing":                          {nil, nil, KeyExchangeUnknown},
	} {
		a, b := tcpPair(t)
		w := newWatchedConn(a, false, false)
		if _, err := w.Write(tc.client); err != nil {
			t.Fatal(err)
		}
		if got, err := farBytes(t, w, b, tc.server); err != nil || !bytes.Equal(got, tc.server) {
			t.Fatalf("%s: watching changed the bytes: %q %v", name, got, err)
		}
		if w.KeyExchange() != tc.want {
			t.Errorf("%s: %q, want %q", name, w.KeyExchange(), tc.want)
		}
	}
}

// The other end's refusal is recognised however its seven bytes arrive, and only when they are exactly those.
func TestWatchedConnHearsTheOtherEnd(t *testing.T) {
	al := alertInsufficientSecurity
	other := slices.Clone(al)
	other[6] = 40 // handshake_failure: a TLS server's own business
	for name, tc := range map[string]struct {
		pieces  [][]byte
		refused bool
	}{
		"in place of the hello":            {[][]byte{al}, true},
		"right after the hello":            {[][]byte{goodClient, al}, true},
		"in one segment with the hello":    {[][]byte{slices.Concat(goodClient, al)}, true},
		"in pieces":                        {[][]byte{goodClient, al[:2], al[2:5], al[5:]}, true},
		"another alert":                    {[][]byte{goodClient, other}, false},
		"not all of it":                    {[][]byte{goodClient, al[:6]}, false},
		"later in the session":             {[][]byte{goodClient, []byte("0123456"), al}, false},
		"no TLS, then something like it":   {[][]byte{[]byte("GET /"), al}, false},
		"an ordinary session goes on fine": {[][]byte{goodClient, record(20, []byte{1}), record(23, make([]byte, 40))}, false},
	} {
		for _, require := range []bool{false, true} {
			a, b := tcpPair(t)
			w := newWatchedConn(a, true, require)
			got, _ := farBytes(t, w, b, tc.pieces...)
			if want := slices.Concat(tc.pieces...); !require && !bytes.Equal(got, want) {
				t.Errorf("%s: watching changed the bytes (%d of %d)", name, len(got), len(want))
			}
			if refused := errors.Is(w.keyExchangeRefusal(), ErrPeerRequiresPostQuantum); refused != tc.refused {
				t.Errorf("%s (require=%v): refused by the other end: %v", name, require, refused)
			}
			// SECURITY: the gateway behind a serving side that requires it gets nothing of a refused session.
			if require && name == "in place of the hello" && len(got) != 0 {
				t.Errorf("%s: %d bytes were delivered", name, len(got))
			}
		}
	}
}

// Watching holds nothing back: each byte is at the other end before the next one is written.
func TestWatchedConnWatchingDelaysNothing(t *testing.T) {
	a, b := tcpPair(t)
	w := newWatchedConn(a, false, false)
	one := make([]byte, 1)
	for i, x := range goodClient[:60] {
		if _, err := w.Write([]byte{x}); err != nil {
			t.Fatal(err)
		}
		_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(b, one); err != nil || one[0] != x {
			t.Fatalf("byte %d was held back: %v", i, err)
		}
	}
}

// SECURITY: telling the other end costs a bounded time, also when that end never reads, never closes or sends without
// end, and however many callers close the connection at once (CWE-400).
func TestWatchedConnCloseIsBounded(t *testing.T) {
	for _, flood := range []bool{false, true} {
		a, b := tcpPair(t)
		w := newWatchedConn(a, true, true)
		if _, err := b.Write(classicalCli); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Read(make([]byte, 10)); !errors.Is(err, ErrPostQuantumRequired) {
			t.Fatalf("not refused: %v", err)
		}
		if flood {
			go func() {
				for b.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
					if _, err := b.Write(make([]byte, 64<<10)); err != nil {
						return
					}
				}
			}()
		}
		start := time.Now()
		done := make(chan struct{}, 3)
		for range 3 {
			go func() { _ = w.Close(); done <- struct{}{} }()
		}
		for range 3 {
			select {
			case <-done:
			case <-time.After(refusalLinger + 5*time.Second):
				t.Fatal("Close hangs")
			}
		}
		if took := time.Since(start); took > refusalLinger+2*time.Second {
			t.Errorf("flood=%v: Close took %v", flood, took)
		}
		if n, err := w.Read(make([]byte, 1)); n != 0 || !errors.Is(err, ErrPostQuantumRequired) {
			t.Errorf("after Close: %d, %v", n, err)
		}
		if n, err := w.Write([]byte("x")); n != 0 || !errors.Is(err, ErrPostQuantumRequired) {
			t.Errorf("after Close: %d, %v", n, err)
		}
	}
	// Nothing was refused: Close does not wait at all.
	a, _ := tcpPair(t)
	w := newWatchedConn(a, true, true)
	start := time.Now()
	if err := w.Close(); err != nil || time.Since(start) > time.Second {
		t.Errorf("a plain Close: %v after %v", err, time.Since(start))
	}
}
