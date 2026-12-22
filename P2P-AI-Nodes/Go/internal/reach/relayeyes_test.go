package reach

// relayeyes_test.go: what a relay can see (plan row SHP-N3, docs/features/reach-post-quantum.md).
//
// relayEyes stands exactly where a relay stands: it has the relay's certificate, ends the TLS of everybody who connects
// to the relay, writes down every byte in both directions, and passes it on to the real relay. So its notes are
// everything the relay's operator, or somebody who broke into the relay, could have written down.
//
// The tests send a known text through real sessions (the plain relay, the allow-list relay, a port forward) and look
// for it in the notes, and check that each session's hellos, which the relay does see, offered and picked the hybrid
// key exchange. Two controls keep the result honest: the same notes do hold the text when a program without TLS uses
// the path, and TestWhatARelayStillLearns lists what a relay learns all the same. TestRelayCannotWeakenTheKeyExchange
// is about a relay that does more than listen.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// relayEyes records everything that passes the relay's place.
type relayEyes struct {
	addr   string
	change func(hello []byte) // not nil: also rewrites the hello of every dialed connection in place, after it was noted down
	mu     sync.Mutex
	cons   []*seenConn
}

// seenConn is one connection to the relay: what the peer sent (up) and what it got (down), after the outer TLS.
type seenConn struct{ up, down sniffBuf }

type sniffBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *sniffBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *sniffBuf) bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.b.Bytes())
}

// openEyes puts the recorder in front of h's relay; tunnels and dialers started afterwards go through it.
func openEyes(t *testing.T, h *harness, cert tls.Certificate) *relayEyes {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &relayEyes{addr: ln.Addr().String()}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	relay := h.relayAddr
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				in := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				defer in.Close()
				if in.HandshakeContext(ctx) != nil {
					return
				}
				out, err := dialRelay(ctx, relay, testRelayName, "", h.pool, 5*time.Second)
				if err != nil {
					return
				}
				defer out.Close()
				s := &seenConn{}
				e.mu.Lock()
				e.cons = append(e.cons, s)
				e.mu.Unlock()
				stop := context.AfterFunc(ctx, func() { _ = in.Close(); _ = out.Close() })
				defer stop()
				go func() {
					_, _ = io.Copy(out, &changedHello{r: io.TeeReader(in, &s.up), change: e.change})
					_ = out.Close()
					_ = in.Close()
				}()
				_, _ = io.Copy(in, io.TeeReader(out, &s.down))
			}()
		}
	}()
	h.relayAddr = e.addr
	return e
}

// changedHello passes r on and lets change rewrite the first TLS hello in it when r is a dialed connection (the others
// carry the agent's side). The lines before the hello are text, so the first byte of a handshake record is its start.
type changedHello struct {
	r      io.Reader
	change func([]byte)
	begun  bool
	held   []byte // the hello so far
	ready  []byte // to be read
}

func (c *changedHello) Read(p []byte) (int, error) {
	for c.change != nil && len(c.ready) == 0 {
		n, err := c.r.Read(p)
		if err != nil {
			return 0, err
		}
		got := p[:n]
		if !c.begun && !bytes.HasPrefix(got, []byte("DIAL")) {
			c.change = nil
			return n, nil
		}
		c.begun = true
		if i := bytes.IndexByte(got, recordHandshake); len(c.held) == 0 && i != 0 {
			if i < 0 {
				return n, nil
			}
			c.ready, got = bytes.Clone(got[:i]), got[i:] // the relay's own line, then the start of the hello
		}
		c.held = append(c.held, got...)
		if s, _ := scanOf(c.held, false, whole); s.state == scanHello {
			c.change(c.held)
			c.ready, c.held, c.change = append(c.ready, c.held...), nil, nil
		}
	}
	if len(c.ready) > 0 {
		n := copy(p, c.ready)
		c.ready = c.ready[n:]
		return n, nil
	}
	return c.r.Read(p)
}

func (e *relayEyes) seen() []*seenConn {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.cons)
}

// holds reports whether any direction of any connection contains text.
func (e *relayEyes) holds(text []byte) bool {
	for _, c := range e.seen() {
		if bytes.Contains(c.up.bytes(), text) || bytes.Contains(c.down.bytes(), text) {
			return true
		}
	}
	return false
}

// seenSession is the inner TLS session of one dialed connection, read from the notes like a relay could.
type seenSession struct {
	client, server helloInfo
	up, down       int // bytes after the hellos started
}

// sessions finds the TLS sessions inside the dialed connections ("DIAL" and "DIALK" lines).
func (e *relayEyes) sessions() []seenSession {
	var out []seenSession
	for _, c := range e.seen() {
		up, down := c.up.bytes(), c.down.bytes()
		if !bytes.HasPrefix(up, []byte("DIAL")) {
			continue
		}
		ci, client := findHello(up, false)
		si, server := findHello(down, true)
		if client != nil {
			s := seenSession{client: client.info, up: len(up) - ci}
			if server != nil {
				s.server, s.down = server.info, len(down)-si
			}
			out = append(out, s)
		}
	}
	return out
}

// findHello returns where the first TLS hello in b starts, and what it says.
func findHello(b []byte, server bool) (int, *helloScan) {
	for i := range b {
		if b[i] != recordHandshake {
			continue
		}
		if s, _ := scanOf(b[i:], server, whole); s.state == scanHello {
			return i, s
		}
	}
	return 0, nil
}

// marker is a random text of 64 characters that appears nowhere by chance.
func marker(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return []byte(hex.EncodeToString(b))
}

// checkBlind fails when the notes hold a marker or any 16 characters of one.
func (e *relayEyes) checkBlind(t *testing.T, marks ...[]byte) {
	t.Helper()
	for _, m := range marks {
		for i := 0; i+16 <= len(m); i += 8 {
			if e.holds(m[i : i+16]) {
				t.Fatal("SECURITY: the relay saw the plain text")
			}
		}
	}
}

// eyesHarness is a relay with the recorder in front of it and no tunnel yet. The recorder has the relay's certificate.
func eyesHarness(t *testing.T, mod func(*RelayConfig)) (*harness, *relayEyes) {
	t.Helper()
	var cert tls.Certificate
	h := newHarness(t, func(c *RelayConfig) {
		cert = c.TLS.Certificates[0]
		if mod != nil {
			mod(c)
		}
	}, true)
	return h, openEyes(t, h, cert)
}

// serveTunnel runs an agent for h's key until the test ends and returns once it is registered.
func serveTunnel(t *testing.T, h *harness, mod func(*TunnelConfig)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	reg := make(chan struct{}, 4)
	tc := TunnelConfig{RelayAddr: h.relayAddr, RelayName: testRelayName, RootCAs: h.pool, Key: h.key, Logf: h.logs.logf,
		Forward: map[int]string{}, OnRegistered: func() { reg <- struct{}{} }}
	mod(&tc)
	go func() { _ = RunTunnel(ctx, tc) }()
	select {
	case <-reg:
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel did not register")
	}
	if tc.DialAllow != nil {
		waitAllow(t, "allow list at the relay", func() bool { return h.relay.DialAllowMetrics().AllowUpdates >= 1 })
	}
}

// answerServer is the gateway: it reads up bytes from a connection and answers with down. With conf it speaks TLS.
func answerServer(t *testing.T, conf *tls.Config, up int, down []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if conf != nil {
					c = tls.Server(c, conf)
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := io.CopyN(io.Discard, c, int64(up)); err == nil {
					_, _ = c.Write(down)
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// sendAndAnswer sends up over c and reads down back.
func sendAndAnswer(c net.Conn, up, down []byte) error {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	go func() {
		if _, err := c.Write(up); err != nil {
			_ = c.Close() // as a program does; it also ends the read below
		}
	}()
	got := make([]byte, len(down))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, down) {
		return errors.New("the answer changed on the way")
	}
	return nil
}

// nodeTLS is the TLS config of a node towards gateway name (internal/node uses SessionTLS the same way).
func nodeTLS(t *testing.T, name string) (client, server *tls.Config) {
	t.Helper()
	cert, pool := testCertFor(t, name)
	return SessionTLS(&tls.Config{RootCAs: pool, ServerName: name}), &tls.Config{Certificates: []tls.Certificate{cert}}
}

// TestRelaySeesOnlyCiphertext is the proof the plan row asks for: a session of a node through the plain relay and
// through an allow-list relay, with the relay's operator writing everything down.
func TestRelaySeesOnlyCiphertext(t *testing.T) {
	for _, allow := range []bool{false, true} {
		for _, require := range []bool{false, true} {
			t.Run(fmt.Sprintf("allow_list_relay=%v,required=%v", allow, require), func(t *testing.T) {
				var mod func(*RelayConfig)
				if allow {
					mod = allowMode
				}
				h, eyes := eyesHarness(t, mod)
				client, server := nodeTLS(t, RelayName(h.id))
				sent, answered := marker(t), marker(t)
				up, down := bytes.Repeat(sent, 4000), bytes.Repeat(answered, 4000) // 256 KB each way: many TLS records
				gw := answerServer(t, server, len(up), down)
				dev, devPub := newAllowKey(t)
				serveTunnel(t, h, func(c *TunnelConfig) {
					c.Forward[7443], c.RequirePostQuantum = gw, require
					if allow {
						c.DialAllow, _ = NewDialAllowList([]ed25519.PublicKey{devPub})
					}
				})
				d := h.dialer()
				if allow {
					d = h.deviceDialer(dev)
					d.Target = h.key.Public().(ed25519.PublicKey)
				}
				d.RequirePostQuantum = require
				for range 3 {
					rc, err := d.DialGateway(context.Background(), h.id, 7443)
					if err != nil {
						t.Fatal(err)
					}
					c := tls.Client(rc, client)
					if err := sendAndAnswer(c, up, down); err != nil {
						t.Fatalf("the session failed: %v (%v)", err, ConnRefusal(rc))
					}
					if word, _ := ConnKeyExchange(rc); word != KeyExchangeHybrid || KeyExchange(c.ConnectionState()) != KeyExchangeHybrid {
						t.Errorf("dial side: %q, the node's own TLS: %q", word, KeyExchange(c.ConnectionState()))
					}
					_ = c.Close()
				}
				waitLog(t, h.logs, `outcome=ok bytes_in=`)
				if n := strings.Count(h.logs.all(), `key_exchange="post-quantum hybrid"`); n == 0 || strings.Contains(h.logs.all(), KeyExchangeClassical) {
					t.Errorf("serving side's log:\n%s", h.logs.all())
				}
				got := eyes.sessions()
				if len(got) != 3 {
					t.Fatalf("the relay saw %d sessions, want 3", len(got))
				}
				for _, s := range got {
					if s.up < len(up) || s.down < len(down) {
						t.Errorf("the notes hold %d and %d bytes: the session did not pass here", s.up, s.down)
					}
					if !s.client.tls13 || !slices.Contains(s.client.groups, tls.X25519MLKEM768) {
						t.Errorf("the hello the relay saw offers %v", s.client.groups)
					}
					if !slices.Equal(s.server.groups, []tls.CurveID{tls.X25519MLKEM768}) || s.server.word() != KeyExchangeHybrid {
						t.Errorf("the answer the relay saw picks %v", s.server.groups)
					}
				}
				eyes.checkBlind(t, sent, answered)
			})
		}
	}
}

// TestRelaySeesOnlyCiphertextOfAPortForward: the same for a port forward: the web page, the address and the headers of
// the request, and the forward's own messages.
func TestRelaySeesOnlyCiphertextOfAPortForward(t *testing.T) {
	for _, require := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%v", require), func(t *testing.T) {
			asked, page := marker(t), marker(t)
			web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/"+string(asked) {
					http.Error(w, "wrong path", http.StatusNotFound)
					return
				}
				_, _ = w.Write(bytes.Repeat(page, 1000))
			}))
			defer web.Close()
			port := web.Listener.Addr().(*net.TCPAddr).Port
			h, eyes := eyesHarness(t, nil)
			dev, devPub := newAllowKey(t)
			keys, _ := NewDialAllowList([]ed25519.PublicKey{devPub})
			logs := &logSink{}
			srv, err := NewPortForwardServer(PortForwardConfig{Key: h.key, Ports: []int{port}, Keys: keys, RequirePostQuantum: require, Logf: logs.logf})
			if err != nil {
				t.Fatal(err)
			}
			svc, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = srv.Serve(ctx, svc) }()
			serveTunnel(t, h, func(c *TunnelConfig) {
				c.Forward[DefaultPortForwardService] = svc.Addr().String()
				c.RequirePostQuantum, c.OwnTLS = require, map[int]bool{DefaultPortForwardService: true}
			})
			d := h.dialer()
			d.RequirePostQuantum, d.OwnTLS = require, true
			local, id, done := runForward(t, ctx, &PortForwardClient{Key: dev, ServerKey: h.key.Public().(ed25519.PublicKey), RemotePort: port,
				Timeout: 5 * time.Second, RequirePostQuantum: require,
				Dial: func(ctx context.Context) (net.Conn, error) {
					return d.DialGateway(ctx, h.id, DefaultPortForwardService)
				}})
			if id == "" {
				t.Fatalf("open failed: %v", <-done)
			}
			body, err := httpGet(t, local, "/"+string(asked))
			if err != nil || !strings.Contains(body, string(page)) {
				t.Fatalf("fetch: %d bytes, %v", len(body), err)
			}
			if l := srv.List(); len(l) != 1 || l[0].KeyExchange != KeyExchangeHybrid {
				t.Errorf("list: %+v", l)
			}
			got := eyes.sessions()
			if len(got) < 2 { // the control stream and the page
				t.Fatalf("the relay saw %d sessions", len(got))
			}
			for _, s := range got {
				if !slices.Contains(s.client.groups, tls.X25519MLKEM768) || s.server.word() != KeyExchangeHybrid {
					t.Errorf("a stream offers %v and gets %v", s.client.groups, s.server.groups)
				}
			}
			eyes.checkBlind(t, asked, page, []byte("127.0.0.1:"+fmt.Sprint(port)), []byte(id))
			if eyes.holds([]byte("HTTP/1.1")) || eyes.holds([]byte(`"forward"`)) {
				t.Error("SECURITY: the relay saw the request or the forward's own messages")
			}
		})
	}
}

// TestRelayEyesAreOpen is the control: a program without TLS on the same path. reach adds no encryption of its own to a
// relayed stream, so the relay reads it, the recorder finds it (which shows that it would), the word is "unknown", and
// --require-post-quantum on either side keeps the text at home.
func TestRelayEyesAreOpen(t *testing.T) {
	for _, tc := range []struct{ dial, serve bool }{{false, false}, {true, false}, {false, true}} {
		t.Run(fmt.Sprintf("dial=%v,serve=%v", tc.dial, tc.serve), func(t *testing.T) {
			h, eyes := eyesHarness(t, nil)
			sent, answered := marker(t), marker(t)
			gw := answerServer(t, nil, len(sent), answered)
			serveTunnel(t, h, func(c *TunnelConfig) { c.Forward[7443], c.RequirePostQuantum = gw, tc.serve })
			d := h.dialer()
			d.RequirePostQuantum = tc.dial
			rc, err := d.DialGateway(context.Background(), h.id, 7443)
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			err = sendAndAnswer(rc, sent, answered)
			if !tc.dial && !tc.serve {
				word, _ := ConnKeyExchange(rc)
				if err != nil || !eyes.holds(sent) || !eyes.holds(answered) || word != KeyExchangeUnknown {
					t.Fatalf("the control does not show the text (%v, %q): the other tests prove nothing", err, word)
				}
				_ = rc.Close()
				waitLog(t, h.logs, `outcome=ok bytes_in=64 bytes_out=64`)
				waitLog(t, h.logs, `key_exchange="unknown"`)
				return
			}
			if err == nil {
				t.Fatal("a plain-text program got through")
			}
			if eyes.holds(answered) || (tc.dial && eyes.holds(sent)) {
				t.Error("SECURITY: plain text crossed the relay")
			}
			waitLog(t, h.logs, `outcome=refused:post_quantum_required`)
		})
	}
}

// TestRelayedPeerWithoutHybrid is the negative test of the row: a program that offers X25519 alone. It works while the
// switch is off, and is named; the relay still sees ciphertext only. With the switch on it is refused at either end.
func TestRelayedPeerWithoutHybrid(t *testing.T) {
	for _, tc := range []struct {
		name            string
		dial, serve, gw bool // gw: the gateway lacks the hybrid instead of the program
	}{
		{"off", false, false, false}, {"off, gateway", false, false, true},
		{"dial side requires", true, false, false}, {"dial side requires, gateway", true, false, true},
		{"serving side requires", false, true, false}, {"serving side requires, gateway", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, eyes := eyesHarness(t, nil)
			client, server := nodeTLS(t, RelayName(h.id))
			if tc.gw {
				server.CurvePreferences = []tls.CurveID{tls.X25519}
			} else {
				client.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			sent, answered := marker(t), marker(t)
			gw := answerServer(t, server, len(sent), answered)
			serveTunnel(t, h, func(c *TunnelConfig) { c.Forward[7443], c.RequirePostQuantum = gw, tc.serve })
			d := h.dialer()
			d.RequirePostQuantum = tc.dial
			rc, err := d.DialGateway(context.Background(), h.id, 7443)
			if err != nil {
				t.Fatal(err)
			}
			c := tls.Client(rc, client)
			err = sendAndAnswer(c, sent, answered)
			_ = c.Close()
			word, _ := ConnKeyExchange(rc)
			eyes.checkBlind(t, sent, answered)
			if !tc.dial && !tc.serve {
				if err != nil || word != KeyExchangeClassical {
					t.Fatalf("with the switch off: %v, %q", err, word)
				}
				waitLog(t, h.logs, `outcome=ok bytes_in=`)
				waitLog(t, h.logs, `key_exchange="classical"`)
				for _, s := range eyes.sessions() {
					if slices.Contains(s.client.groups, tls.X25519MLKEM768) != tc.gw || s.server.word() != KeyExchangeClassical {
						t.Errorf("the relay saw an offer of %v and a pick of %v", s.client.groups, s.server.groups)
					}
				}
				return
			}
			if err == nil {
				t.Fatal("a classical session went through with the switch on")
			}
			refusal, want := ConnRefusal(rc), ErrPostQuantumRequired
			wantLog := "outcome=refused:post_quantum_required by=dialer"
			if tc.serve {
				want, wantLog = ErrPeerRequiresPostQuantum, "outcome=refused:post_quantum_required bytes_in="
			}
			if !errors.Is(refusal, want) {
				t.Errorf("dial side: %v, want %v", refusal, want)
			}
			waitLog(t, h.logs, wantLog)
			if strings.Contains(h.logs.all(), "127.0.0.1") {
				t.Errorf("an address was logged:\n%s", h.logs.all())
			}
		})
	}
}

// TestRelayCannotWeakenTheKeyExchange: a relay that strikes the hybrid out of the program's hello, so that the gateway
// picks X25519 alone. Both TLS ends sign over the hellos as each of them saw them, so no session comes about, with the
// switch off as well. With the switch on it is refused before that.
func TestRelayCannotWeakenTheKeyExchange(t *testing.T) {
	for _, tc := range []struct{ dial, serve bool }{{false, false}, {true, false}, {false, true}} {
		t.Run(fmt.Sprintf("dial=%v,serve=%v", tc.dial, tc.serve), func(t *testing.T) {
			h, eyes := eyesHarness(t, nil)
			changed := make(chan helloInfo, 1)
			eyes.change = func(hello []byte) {
				const unknownGroup = 0x4A4A // a GREASE value (RFC 8701): every server ignores it
				for i := 0; i+2 <= len(hello); i++ {
					if binary.BigEndian.Uint16(hello[i:]) == uint16(tls.X25519MLKEM768) {
						binary.BigEndian.PutUint16(hello[i:], unknownGroup)
					}
				}
				s, _ := scanOf(hello, false, whole)
				changed <- s.info
			}
			client, server := nodeTLS(t, RelayName(h.id))
			sent, answered := marker(t), marker(t)
			gw := answerServer(t, server, len(sent), answered)
			serveTunnel(t, h, func(c *TunnelConfig) { c.Forward[7443], c.RequirePostQuantum = gw, tc.serve })
			d := h.dialer()
			d.RequirePostQuantum = tc.dial
			rc, err := d.DialGateway(context.Background(), h.id, 7443)
			if err != nil {
				t.Fatal(err)
			}
			c := tls.Client(rc, client)
			err = sendAndAnswer(c, sent, answered)
			done := c.ConnectionState().HandshakeComplete
			_ = c.Close()
			if err == nil || done {
				t.Fatalf("SECURITY: the relay changed the key exchange and the session went on (%v)", err)
			}
			if got := <-changed; got.offersHybrid() || !slices.Contains(got.groups, tls.X25519) {
				t.Fatalf("the test changed nothing: %v", got.groups)
			}
			eyes.checkBlind(t, sent, answered)
			switch {
			case tc.dial && !errors.Is(ConnRefusal(rc), ErrPostQuantumRequired):
				t.Errorf("dial side: %v", ConnRefusal(rc))
			case tc.serve && !errors.Is(ConnRefusal(rc), ErrPeerRequiresPostQuantum):
				t.Errorf("serving side: %v", ConnRefusal(rc))
			case !tc.serve:
				// The gateway fell for it, so it was the program's own check that ended the session.
				if got := eyes.sessions(); len(got) != 1 || !slices.Equal(got[0].server.groups, []tls.CurveID{tls.X25519}) {
					t.Errorf("the gateway's answer: %+v", got)
				}
			}
		})
	}
}

// TestWhatARelayStillLearns keeps the list in docs/features/reach-post-quantum.md section 3 honest: encryption between
// the ends hides what is said, not who speaks to whom, when and how much.
func TestWhatARelayStillLearns(t *testing.T) {
	h, eyes := eyesHarness(t, allowMode)
	client, server := nodeTLS(t, RelayName(h.id))
	client.NextProtos, server.NextProtos = []string{"a-protocol-name"}, []string{"a-protocol-name"}
	sent, answered := marker(t), marker(t)
	gw := answerServer(t, server, len(sent), answered)
	dev, devPub := newAllowKey(t)
	pub := h.key.Public().(ed25519.PublicKey)
	serveTunnel(t, h, func(c *TunnelConfig) {
		c.Forward[7443] = gw
		c.DialAllow, _ = NewDialAllowList([]ed25519.PublicKey{devPub})
	})
	d := h.deviceDialer(dev)
	d.Target = pub
	rc, err := d.DialGateway(context.Background(), h.id, 7443)
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(rc, client)
	if err := sendAndAnswer(c, sent, answered); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	for what, text := range map[string]string{
		"the gateway's route id and the port dialed": "DIALK " + RouteIDOf(pub) + " 7443\n",
		"the serving machine's public key":           base64.StdEncoding.EncodeToString(pub),
		"the dialing device's public key":            base64.StdEncoding.EncodeToString(devPub),
		"the server name in the inner hello":         RelayName(h.id),
		"the protocol names in the inner hello":      "a-protocol-name",
	} {
		if !eyes.holds([]byte(text)) {
			t.Errorf("the page says a relay learns %s, but it does not", what)
		}
	}
	// SECURITY: and what it does not learn: the text, and the gateway's certificate, which TLS 1.3 encrypts.
	eyes.checkBlind(t, sent, answered)
	if eyes.holds(server.Certificates[0].Certificate[0]) {
		t.Error("the relay saw the gateway's certificate")
	}
}
