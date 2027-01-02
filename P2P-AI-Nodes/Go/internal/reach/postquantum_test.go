package reach

// postquantum_test.go: tests of the --require-post-quantum switch and of the key exchange words (plan row SHP-N3) on the
// direct paths (QUIC, TLS over TCP, QUIC through a TURN server) and in the port-forward service. The relayed path is in
// relayeyes_test.go and watchconn_test.go.
//
// A peer without the hybrid is played by the tests-only groups fields: X25519 alone, like a program built before
// post-quantum key exchange existed.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

var classicalOnly = []tls.CurveID{tls.X25519}

// directPath is one of the three ways a dialer reaches an agent without the relay.
type directPath struct {
	name    string
	path    string // what Dialer.Path says
	agent   string // how the agent's log line about a session starts
	start   func(t *testing.T, opts ...func(*TunnelConfig)) (*harness, context.Context)
	prepare func(*Dialer)
}

func directPaths() []directPath {
	return []directPath{
		{"QUIC", "quic", "reach quic kind=conn via=quic ",
			func(t *testing.T, opts ...func(*TunnelConfig)) (*harness, context.Context) {
				return punchHarness(t, true, opts...)
			},
			func(*Dialer) {}},
		{"TCP", "tcp", "reach tcp kind=conn ",
			func(t *testing.T, opts ...func(*TunnelConfig)) (*harness, context.Context) {
				return tcpHarness(t, "127.0.0.1:0", opts...)
			},
			func(d *Dialer) { d.noQUIC = true }},
		{"TURN", "quic", "reach quic kind=conn via=turn ",
			func(t *testing.T, opts ...func(*TunnelConfig)) (*harness, context.Context) {
				url, _ := testTURNServer(t)
				h, ctx := punchHarness(t, true, append(opts, func(c *TunnelConfig) { c.TURN, c.turnOnly = turnCfg(t, url, testTURNSecret), true })...)
				waitLog(t, h.logs, "reach turn kind=allocate transport=udp outcome=ok")
				return h, ctx
			},
			func(*Dialer) {}},
	}
}

// startPunch dials once through the relay, which starts the punch, and gives the dialer and its log.
func startPunch(t *testing.T, h *harness, ctx context.Context, p directPath, mod func(*Dialer)) (*Dialer, *logSink) {
	t.Helper()
	dl := &logSink{}
	d := h.dialer()
	d.Punch, d.AllowLoopback, d.Logf = true, true, dl.logf
	p.prepare(d)
	mod(d)
	c, err := d.DialGateway(ctx, h.id, h.echoPort)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	return d, dl
}

func TestDirectPathsNameTheKeyExchange(t *testing.T) {
	for _, p := range directPaths() {
		for _, tc := range []struct {
			name          string
			agent, dialer []tls.CurveID
			require       bool
			word          string
		}{
			{"hybrid", nil, nil, false, KeyExchangeHybrid},
			{"hybrid, required on both ends", nil, nil, true, KeyExchangeHybrid},
			{"dialer without it", nil, classicalOnly, false, KeyExchangeClassical},
			{"agent without it", classicalOnly, nil, false, KeyExchangeClassical},
		} {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				h, ctx := p.start(t, func(c *TunnelConfig) { c.groups, c.RequirePostQuantum = tc.agent, tc.require })
				d, dl := startPunch(t, h, ctx, p, func(d *Dialer) { d.groups, d.RequirePostQuantum = tc.dialer, tc.require })
				waitPath(t, d, h.id, p.path, dl, h.logs)
				c, err := d.DialGateway(ctx, h.id, h.echoPort)
				if err != nil {
					t.Fatal(err)
				}
				if word, ok := ConnKeyExchange(c); !ok || word != tc.word {
					t.Errorf("the connection says %q, want %q", word, tc.word)
				}
				// The path has a session of its own, so a program without TLS may use it even with the switch on.
				echoOnce(t, c, "over the direct path")
				q := ` key_exchange="` + tc.word + `"`
				waitLog(t, dl, "outcome=ok path="+p.path)
				waitLog(t, dl, q)
				waitLog(t, h.logs, "kind=stream port=7443 outcome=ok")
				lines := strings.Split(h.logs.all()+"\n"+dl.all(), "\n")
				for _, l := range lines {
					direct := strings.HasPrefix(l, p.agent+"outcome=ok") || strings.Contains(l, " kind=stream port=7443 outcome=ok") ||
						strings.Contains(l, "reach dial kind=punch gateway="+h.id+" outcome=ok")
					if direct && !strings.HasSuffix(l, q) {
						t.Errorf("a line without the word at its end: %s", l)
					}
				}
			})
		}
	}
}

// SECURITY: either end of a direct path can refuse a classical session, no connection of a program uses it, and both
// logs give the reason (CWE-757).
func TestDirectPathsRefuseClassical(t *testing.T) {
	for _, p := range directPaths() {
		t.Run(p.name+"/agent requires", func(t *testing.T) {
			h, ctx := p.start(t, func(c *TunnelConfig) { c.RequirePostQuantum = true })
			d, dl := startPunch(t, h, ctx, p, func(d *Dialer) { d.groups = classicalOnly })
			waitLog(t, h.logs, p.agent+`outcome=refused:post_quantum_required key_exchange="classical"`)
			if p.path == "tcp" { // told during the handshake: the path never comes up
				waitLog(t, dl, "kind=punch gateway="+h.id+" outcome=failed")
				waitLog(t, dl, "refused by the other side")
			} else { // told by the close of the QUIC connection
				waitLog(t, dl, "path=relay reason=post_quantum_required")
			}
			if got := d.Path(h.id); got != "relay" {
				t.Errorf("the path is %q", got)
			}
			if strings.Contains(h.logs.all(), " kind=stream port=7443 outcome=ok") {
				t.Errorf("a stream was served:\n%s", h.logs.all())
			}
		})
		t.Run(p.name+"/dialer requires", func(t *testing.T) {
			h, ctx := p.start(t, func(c *TunnelConfig) { c.groups = classicalOnly })
			want := p.agent + `outcome=refused:post_quantum_required by=dialer key_exchange="classical"`
			var d *Dialer
			var dl *logSink
			// The dialer closes a QUIC session as soon as its own handshake is done. When the last handshake packet is then
			// lost or overtaken (seen under load), the other side never gets a session and so has nothing to log: dial
			// again. The dialer's refusal below is required every time.
			for try := 1; ; try++ {
				d, dl = startPunch(t, h, ctx, p, func(d *Dialer) { d.RequirePostQuantum = true })
				waitLog(t, dl, "kind=punch gateway="+h.id+" outcome=failed")
				waitLog(t, dl, "this side requires a post-quantum key exchange")
				for end := time.Now().Add(3 * time.Second); try < 3 && !strings.Contains(h.logs.all(), want) && time.Now().Before(end); {
					time.Sleep(50 * time.Millisecond)
				}
				if try == 3 || strings.Contains(h.logs.all(), want) {
					break
				}
			}
			waitLog(t, h.logs, want)
			if got := d.Path(h.id); got != "relay" {
				t.Errorf("the path is %q", got)
			}
			if logs := h.logs.all() + dl.all(); strings.Contains(logs, "127.0.0.1") { // CWE-532
				t.Errorf("an address was logged:\n%s", logs)
			}
		})
	}
}

// pfStream opens one stream to the service by hand with the given groups, sends m and returns the answer.
func pfStream(t *testing.T, e *pfEnv, dev ed25519.PrivateKey, groups []tls.CurveID, m fwdMsg) (net.Conn, fwdMsg, error) {
	t.Helper()
	c := e.client(dev, 1)
	c.groups = groups
	cfg, err := c.clientTLS()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := e.direct(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	tc := tls.Client(raw, cfg)
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeFwdMsg(tc, m); err != nil {
		t.Fatal(err)
	}
	_ = tc.SetDeadline(time.Time{})
	_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := readFwdMsg(bufio.NewReaderSize(tc, 512))
	return tc, got, err
}

func TestPortForwardNamesTheKeyExchange(t *testing.T) {
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	for _, tc := range []struct {
		name   string
		device []tls.CurveID
		word   string
	}{{"hybrid", nil, KeyExchangeHybrid}, {"device without it", classicalOnly, KeyExchangeClassical}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := e.client(dev, port)
			dl := &logSink{}
			c.groups, c.Logf = tc.device, dl.logf
			local, id, done := runForward(t, ctx, c)
			if id == "" {
				t.Fatalf("open failed: %v", <-done)
			}
			if body, err := httpGet(t, local, "/x"); err != nil || body != "hello from the dev server /x" {
				t.Fatalf("fetch: %q %v", body, err)
			}
			if l := e.srv.List(); len(l) != 1 || l[0].KeyExchange != tc.word {
				t.Errorf("list: %+v, want %q", l, tc.word)
			}
			q := ` key_exchange="` + tc.word + `"`
			waitAudit(t, e.logs, "kind=open outcome=ok forward="+id+" key="+GatewayIDOf(devPub))
			for _, l := range strings.Split(e.logs.all()+"\n"+dl.all(), "\n") {
				if strings.Contains(l, "kind=open outcome=ok") && !strings.HasSuffix(l, q) {
					t.Errorf("a line without the word at its end: %s", l)
				}
			}
			checkAudit(t, e.logs)
			checkAudit(t, dl)
		})
	}
}

// The list must not promise more than the weakest stream of a forward: every stream is a TLS session of its own, and a
// device could open the control stream with the hybrid and carry its data without.
func TestPortForwardListShowsTheWeakestStream(t *testing.T) {
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, nil)
	_, m, err := pfStream(t, e, dev, nil, fwdMsg{T: "open", Port: port})
	if err != nil || m.T != "ok" {
		t.Fatalf("open: %+v %v", m, err)
	}
	if l := e.srv.List(); len(l) != 1 || l[0].KeyExchange != KeyExchangeHybrid {
		t.Fatalf("list after the open: %+v", l)
	}
	if _, m, err = pfStream(t, e, dev, classicalOnly, fwdMsg{T: "conn", Forward: m.Forward}); err != nil || m.T != "ok" {
		t.Fatalf("conn: %+v %v", m, err)
	}
	if l := e.srv.List(); len(l) != 1 || l[0].KeyExchange != KeyExchangeClassical {
		t.Errorf("list after a classical stream: %+v", l)
	}
	if _, m, err = pfStream(t, e, dev, nil, fwdMsg{T: "conn", Forward: e.srv.List()[0].ID}); err != nil || m.T != "ok" {
		t.Fatalf("conn: %+v %v", m, err)
	}
	if l := e.srv.List(); len(l) != 1 || l[0].KeyExchange != KeyExchangeClassical {
		t.Errorf("a later hybrid stream hid the classical one: %+v", l)
	}
}

// SECURITY: with the switch on at either side a forward is not opened over a classical session, the person at each side
// reads why, and the audit line names the device's key id (CWE-757, NIST AU-3).
func TestPortForwardRefusesClassical(t *testing.T) {
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	id := GatewayIDOf(devPub)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require := func(c *PortForwardConfig) { c.RequirePostQuantum = true }

	t.Run("serving side", func(t *testing.T) {
		e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, require)
		c := e.client(dev, port)
		c.groups = classicalOnly
		_, opened, done := runForward(t, ctx, c)
		if opened != "" {
			t.Fatal("a classical device opened a forward")
		}
		wantRefused(t, <-done, FwdPostQuantum)
		waitAudit(t, e.logs, "kind=stream outcome=refused reason=post_quantum_required key="+id)
		// A device with the hybrid is served, and each data stream is checked, not only the first one.
		local, opened, done := runForward(t, ctx, e.client(dev, port))
		if opened == "" {
			t.Fatalf("a hybrid device was refused: %v", <-done)
		}
		if _, err := httpGet(t, local, "/"); err != nil {
			t.Fatal(err)
		}
		if _, m, err := pfStream(t, e, dev, classicalOnly, fwdMsg{T: "conn", Forward: opened}); err != nil || m != (fwdMsg{T: "error", Code: FwdPostQuantum}) {
			t.Errorf("a classical data stream: %+v %v", m, err)
		}
		if l := e.srv.List(); len(l) != 1 || l[0].KeyExchange != KeyExchangeHybrid {
			t.Errorf("list: %+v", l)
		}
		checkAudit(t, e.logs)
	})
	t.Run("serving side, unlisted device", func(t *testing.T) {
		// SECURITY: a stranger hears that its key is unknown, and nothing about the settings behind that (CWE-203).
		e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, require)
		stranger, _ := newAllowKey(t)
		if _, m, err := pfStream(t, e, stranger, classicalOnly, fwdMsg{T: "open", Port: port}); err != nil || m != (fwdMsg{T: "error", Code: FwdUnknownKey}) {
			t.Errorf("a stranger: %+v %v", m, err)
		}
	})
	t.Run("device", func(t *testing.T) {
		e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, nil)
		e.srv.tls.CurvePreferences = classicalOnly // an agent without the hybrid (no stream has been opened yet)
		c := e.client(dev, port)
		dl := &logSink{}
		c.RequirePostQuantum, c.Logf = true, dl.logf
		_, opened, done := runForward(t, ctx, c)
		if err := <-done; opened != "" || !errors.Is(err, ErrPostQuantumRequired) {
			t.Fatalf("a classical agent was used: %q %v", opened, err)
		}
		waitAudit(t, e.logs, `kind=stream outcome=refused reason=post_quantum_required by=device key=`+id+` port=0 key_exchange="classical"`)
		if len(e.srv.List()) != 0 {
			t.Error("a forward is open")
		}
		checkAudit(t, e.logs)
	})
	t.Run("a device's word is not trusted further", func(t *testing.T) {
		// Only the exact message counts as the device's refusal; any other error text is a bad request, and none of it is
		// logged (CWE-117). An unlisted key cannot write such a line with a key id that looks like a member's either.
		e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, nil)
		if _, m, err := pfStream(t, e, dev, nil, fwdMsg{T: "error", Code: "made_up_word"}); err != nil || m != (fwdMsg{T: "error", Code: FwdBadRequest}) {
			t.Errorf("a made-up word: %+v %v", m, err)
		}
		stranger, _ := newAllowKey(t)
		if _, m, err := pfStream(t, e, stranger, nil, fwdMsg{T: "error", Code: FwdPostQuantum}); err != nil || m != (fwdMsg{T: "error", Code: FwdUnknownKey}) {
			t.Errorf("a stranger: %+v %v", m, err)
		}
		if strings.Contains(e.logs.all(), "made_up_word") || strings.Contains(e.logs.all(), "by=device") {
			t.Errorf("log:\n%s", e.logs.all())
		}
		checkAudit(t, e.logs)
	})
}
