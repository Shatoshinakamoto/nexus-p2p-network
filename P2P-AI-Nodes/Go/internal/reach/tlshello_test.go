package reach

// tlshello_test.go: tests of tlshello.go (plan row SHP-N3). Real handshakes of Go's TLS stack are the yardstick for what
// a hello says; hand-made and damaged ones check that a hostile peer or relay can neither mislead the reader nor make
// it hold much memory. FuzzHelloScan also compares with Go's own parser (CWE-444: two readers of one message).

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// sniffConn keeps a copy of everything written to it.
type sniffConn struct {
	net.Conn
	mu  sync.Mutex
	out bytes.Buffer
}

func (s *sniffConn) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.out.Write(p)
	s.mu.Unlock()
	return s.Conn.Write(p)
}

func (s *sniffConn) bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.out.Bytes())
}

// sniffed is one real handshake seen from the wire, with what Go's own server and client say about it.
type sniffed struct {
	client, server []byte // each direction's bytes
	hello          *tls.ClientHelloInfo
	cs             tls.ConnectionState
	cerr, serr     error
}

func sniff(t *testing.T, client, server *tls.Config) sniffed {
	t.Helper()
	a, b := tcpPair(t)
	ca, sb := &sniffConn{Conn: a}, &sniffConn{Conn: b}
	var out sniffed
	server = server.Clone()
	server.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) { out.hello = h; return nil, nil }
	out.cs, _, out.cerr, out.serr = handshakeOver(t, ca, sb, client, server)
	out.client, out.server = ca.bytes(), sb.bytes()
	return out
}

// scanOf feeds b to a new scan in pieces of the sizes next gives and returns it with the bytes it left over.
func scanOf(b []byte, server bool, next func() int) (*helloScan, []byte) {
	s := &helloScan{server: server}
	var rest []byte
	for len(b) > 0 {
		n := min(max(next(), 1), len(b))
		rest = append(rest, s.feed(b[:n])...)
		b = b[n:]
	}
	return s, rest
}

func whole() int    { return 1 << 30 }
func bytewise() int { return 1 }

// sameScan checks that the way the bytes are cut makes no difference and returns the scan.
func sameScan(t *testing.T, b []byte, server bool) *helloScan {
	t.Helper()
	a, arest := scanOf(b, server, whole)
	for name, next := range map[string]func() int{"byte by byte": bytewise, "random pieces": func() int { return rand.IntN(700) }} {
		c, crest := scanOf(b, server, next)
		if a.state != c.state || !reflect.DeepEqual(a.info, c.info) || !bytes.Equal(arest, crest) {
			t.Fatalf("%s: state %d info %+v left %d; in one piece: state %d info %+v left %d", name, c.state, c.info, len(crest),
				a.state, a.info, len(arest))
		}
	}
	return a
}

func TestHelloScanReadsRealHellos(t *testing.T) {
	set := func(f func(*tls.Config)) func(*tls.Config) { return f }
	none := set(func(*tls.Config) {})
	session := set(func(c *tls.Config) { SessionTLS(c) })
	only := func(g ...tls.CurveID) func(*tls.Config) { return func(c *tls.Config) { c.CurvePreferences = g } }
	for _, tc := range []struct {
		name           string
		client, server func(*tls.Config)
		offers         bool
		word           string
	}{
		{"defaults", none, none, true, KeyExchangeHybrid},
		{"device session", session, session, true, KeyExchangeHybrid},
		{"P-384 hybrid", only(tls.SecP384r1MLKEM1024), none, true, KeyExchangeHybrid},
		{"X25519 client", only(tls.X25519), session, false, KeyExchangeClassical},
		{"P-256 server, asks for a new hello", session, only(tls.CurveP256), true, KeyExchangeClassical},
		{"X25519 server", session, only(tls.X25519), true, KeyExchangeClassical},
		{"TLS 1.2 client", set(func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }), none, false, KeyExchangeClassical},
		{"TLS 1.2 server", none, set(func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }), true, KeyExchangeClassical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := tlsPair(t)
			tc.client(client)
			tc.server(server)
			client.ClientSessionCache = tls.NewLRUClientSessionCache(4)
			for _, round := range []string{"first", "resumed"} { // a resumed session exchanges keys again
				got := sniff(t, client, server)
				if got.cerr != nil || got.serr != nil {
					t.Fatalf("%s: %v / %v", round, got.cerr, got.serr)
				}
				ch, sh := sameScan(t, got.client, false), sameScan(t, got.server, true)
				if ch.state != scanHello || sh.state != scanHello {
					t.Fatalf("%s: states %d and %d", round, ch.state, sh.state)
				}
				if !slices.Equal(ch.info.groups, got.hello.SupportedCurves) ||
					ch.info.tls13 != slices.Contains(got.hello.SupportedVersions, uint16(tls.VersionTLS13)) || ch.info.earlyData {
					t.Errorf("%s: client hello read as %+v; Go says %v %x", round, ch.info, got.hello.SupportedCurves, got.hello.SupportedVersions)
				}
				if ch.info.offersHybrid() != tc.offers {
					t.Errorf("%s: offers a hybrid: %v", round, ch.info.offersHybrid())
				}
				if sh.info.tls13 != (got.cs.Version == tls.VersionTLS13) || (sh.info.tls13 && !slices.Equal(sh.info.groups, []tls.CurveID{got.cs.CurveID})) {
					t.Errorf("%s: server hello read as %+v; Go says version %x group %v", round, sh.info, got.cs.Version, got.cs.CurveID)
				}
				if sh.info.word() != tc.word || KeyExchange(got.cs) != tc.word {
					t.Errorf("%s: %q from the wire, %q from Go, want %q", round, sh.info.word(), KeyExchange(got.cs), tc.word)
				}
			}
		})
	}
}

// ---- hand-made messages ----

func be16(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }

// record wraps body in a TLS record.
func record(typ byte, body []byte) []byte {
	return slices.Concat([]byte{typ, 3, 1}, be16(len(body)), body)
}

// hsMsg wraps body in a handshake message.
func hsMsg(typ byte, body []byte) []byte {
	return slices.Concat([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body)
}

func extension(typ int, body []byte) []byte { return slices.Concat(be16(typ), be16(len(body)), body) }

func extBlock(exts ...[]byte) []byte {
	b := slices.Concat(exts...)
	return slices.Concat(be16(len(b)), b)
}

func groupsExt(g ...int) []byte {
	var l []byte
	for _, v := range g {
		l = append(l, be16(v)...)
	}
	return extension(extGroups, slices.Concat(be16(len(l)), l))
}

func versionsExt(v ...int) []byte {
	var l []byte
	for _, x := range v {
		l = append(l, be16(x)...)
	}
	return extension(extVersions, slices.Concat([]byte{byte(len(l))}, l))
}

// clientHelloBody is a client hello up to its extensions, then exts (a complete extension block, or anything else).
func clientHelloBody(exts []byte) []byte {
	return slices.Concat([]byte{3, 3}, make([]byte, 32), []byte{0}, be16(2), []byte{0x13, 1}, []byte{1, 0}, exts)
}

func serverHelloBody(random, exts []byte) []byte {
	return slices.Concat([]byte{3, 3}, random, []byte{0}, []byte{0x13, 1, 0}, exts)
}

func shareExt(group, n int) []byte {
	return extension(extKeyShare, slices.Concat(be16(group), be16(n), make([]byte, n)))
}

const (
	gHybrid = int(tls.X25519MLKEM768)
	gX25519 = int(tls.X25519)
)

var (
	zero32       = make([]byte, 32)
	picked13     = extension(extVersions, be16(tls.VersionTLS13))
	goodClient   = record(recordHandshake, hsMsg(helloClientHello, clientHelloBody(extBlock(versionsExt(0x0304), groupsExt(gHybrid, gX25519)))))
	classicalCli = record(recordHandshake, hsMsg(helloClientHello, clientHelloBody(extBlock(versionsExt(0x0304), groupsExt(gX25519)))))
	goodServer   = record(recordHandshake, hsMsg(helloServerHello, serverHelloBody(zero32, extBlock(picked13, shareExt(gHybrid, 1120)))))
	classicalSrv = record(recordHandshake, hsMsg(helloServerHello, serverHelloBody(zero32, extBlock(picked13, shareExt(gX25519, 32)))))
)

func TestHelloScanHandMadeHellos(t *testing.T) {
	early := record(recordHandshake, hsMsg(helloClientHello, clientHelloBody(extBlock(versionsExt(0x0304), groupsExt(gHybrid), extension(extEarlyData, nil)))))
	retry := func(g int) []byte {
		return record(recordHandshake, hsMsg(helloServerHello, serverHelloBody(helloRetryRandom, extBlock(picked13, extension(extKeyShare, be16(g))))))
	}
	for _, tc := range []struct {
		name   string
		b      []byte
		server bool
		want   helloInfo
		word   string // server: the word; client: whether it offers a hybrid
	}{
		{"client", goodClient, false, helloInfo{tls13: true, groups: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}, "offers"},
		{"client, classical", classicalCli, false, helloInfo{tls13: true, groups: []tls.CurveID{tls.X25519}}, ""},
		{"client, early data", early, false, helloInfo{tls13: true, groups: []tls.CurveID{tls.X25519MLKEM768}, earlyData: true}, "offers"},
		{"client, no extensions", record(recordHandshake, hsMsg(helloClientHello, clientHelloBody(nil))), false, helloInfo{}, ""},
		// SECURITY: a hybrid named next to TLS 1.2 only is not an offer (CWE-757).
		{"client, hybrid but TLS 1.2", record(recordHandshake, hsMsg(helloClientHello, clientHelloBody(extBlock(versionsExt(0x0303), groupsExt(gHybrid))))),
			false, helloInfo{groups: []tls.CurveID{tls.X25519MLKEM768}}, ""},
		{"client, hybrid but no versions", record(recordHandshake, hsMsg(helloClientHello, clientHelloBody(extBlock(groupsExt(gHybrid))))),
			false, helloInfo{groups: []tls.CurveID{tls.X25519MLKEM768}}, ""},
		{"server", goodServer, true, helloInfo{tls13: true, groups: []tls.CurveID{tls.X25519MLKEM768}}, KeyExchangeHybrid},
		{"server, classical", classicalSrv, true, helloInfo{tls13: true, groups: []tls.CurveID{tls.X25519}}, KeyExchangeClassical},
		{"server, new hello wanted, hybrid", retry(gHybrid), true, helloInfo{tls13: true, groups: []tls.CurveID{tls.X25519MLKEM768}}, KeyExchangeHybrid},
		{"server, new hello wanted, classical", retry(gX25519), true, helloInfo{tls13: true, groups: []tls.CurveID{tls.X25519}}, KeyExchangeClassical},
		// SECURITY: a hybrid share in a TLS 1.2 answer is not a hybrid session.
		{"server, hybrid share but TLS 1.2", record(recordHandshake, hsMsg(helloServerHello, serverHelloBody(zero32, extBlock(shareExt(gHybrid, 8))))),
			true, helloInfo{groups: []tls.CurveID{tls.X25519MLKEM768}}, KeyExchangeClassical},
		{"server, no share (resumed without a key exchange)", record(recordHandshake, hsMsg(helloServerHello, serverHelloBody(zero32, extBlock(picked13)))),
			true, helloInfo{tls13: true}, KeyExchangeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sameScan(t, tc.b, tc.server)
			if s.state != scanHello || !reflect.DeepEqual(s.info, tc.want) {
				t.Fatalf("state %d, info %+v, want %+v", s.state, s.info, tc.want)
			}
			if tc.server && s.info.word() != tc.word {
				t.Errorf("word %q, want %q", s.info.word(), tc.word)
			}
			if !tc.server && s.info.offersHybrid() != (tc.word == "offers") {
				t.Errorf("offers a hybrid: %v", s.info.offersHybrid())
			}
			// Cut into records of 7 bytes, which TLS allows, it says the same.
			msg := tc.b[5:]
			var cut []byte
			for len(msg) > 0 {
				n := min(7, len(msg))
				cut = append(cut, record(recordHandshake, msg[:n])...)
				msg = msg[n:]
			}
			if c := sameScan(t, cut, tc.server); c.state != scanHello || !reflect.DeepEqual(c.info, tc.want) {
				t.Errorf("in small records: state %d, info %+v", c.state, c.info)
			}
			// What follows the hello is handed back untouched.
			if _, rest := scanOf(append(bytes.Clone(tc.b), "after"...), tc.server, whole); string(rest) != "after" {
				t.Errorf("left over: %q", rest)
			}
			// Every shorter prefix still waits; none of them is taken for a hello or for something else.
			for n := range len(tc.b) {
				if s, _ := scanOf(tc.b[:n], tc.server, whole); s.state != scanMore {
					t.Fatalf("%d of %d bytes: state %d", n, len(tc.b), s.state)
				}
			}
		})
	}
	for _, server := range []bool{false, true} {
		s := sameScan(t, append(bytes.Clone(alertInsufficientSecurity), "x"...), server)
		if s.state != scanAlert || s.info.alert != insufficientSec || s.info.word() == KeyExchangeHybrid || s.info.offersHybrid() {
			t.Errorf("alert (server=%v): state %d, info %+v", server, s.state, s.info)
		}
	}
}

// SECURITY: everything a hostile program, peer or relay may send instead of a hello ends the scan as "not a hello" (or
// keeps it waiting), never as a post-quantum one, and the scan never holds more than one record and one message.
func TestHelloScanHostileInput(t *testing.T) {
	client := func(exts []byte) []byte {
		return record(recordHandshake, hsMsg(helloClientHello, clientHelloBody(exts)))
	}
	server := func(random, exts []byte) []byte {
		return record(recordHandshake, hsMsg(helloServerHello, serverHelloBody(random, exts)))
	}
	v13 := versionsExt(0x0304)
	many := make([][]byte, 0, 70)
	for i := range 70 {
		many = append(many, extension(1000+i, nil))
	}
	patched := func(b []byte, at int, v ...byte) []byte { b = bytes.Clone(b); copy(b[at:], v); return b }
	for _, tc := range []struct {
		name   string
		b      []byte
		server bool
		state  scanState
	}{
		{"plain HTTP", []byte("GET / HTTP/1.1\r\n"), false, scanBad},
		{"one byte of plain text", []byte("G"), false, scanBad},
		{"SSH", []byte("SSH-2.0-OpenSSH_9.9\r\n"), true, scanBad},
		{"zeros", make([]byte, 64), false, scanBad},
		{"application data first", record(23, make([]byte, 32)), false, scanBad},
		{"change cipher spec first", record(20, []byte{1}), true, scanBad},
		{"SSL 2 style", []byte{0x80, 0x2e, 1, 3, 1}, false, scanBad},
		{"record version 2.x", patched(goodClient, 1, 2), false, scanBad},
		{"empty record", record(recordHandshake, nil), false, scanBad},
		{"record over 2^14 bytes", []byte{recordHandshake, 3, 1, 0x40, 1}, false, scanBad},
		{"record of 65535 bytes", []byte{recordHandshake, 3, 1, 0xFF, 0xFF}, false, scanBad},
		{"a server hello from the client", goodServer, false, scanBad},
		{"a client hello from the server", goodClient, true, scanBad},
		{"message of 16 MiB", record(recordHandshake, []byte{helloClientHello, 0xFF, 0xFF, 0xFF, 3, 3}), false, scanBad},
		{"message one byte over the cap", record(recordHandshake, []byte{helloClientHello, 0, 0x40, 1, 3, 3}), false, scanBad},
		{"alert of one byte", record(recordAlert, []byte{2}), true, scanBad},
		{"alert of three bytes", record(recordAlert, []byte{2, 71, 0}), true, scanBad},
		{"alert inside a hello", slices.Concat(record(recordHandshake, goodServer[5:40]), alertInsufficientSecurity), true, scanBad},
		{"empty message", record(recordHandshake, hsMsg(helloClientHello, nil)), false, scanBad},
		{"hello cut after the random", record(recordHandshake, hsMsg(helloClientHello, make([]byte, 34))), false, scanBad},
		{"session id of 33 bytes", record(recordHandshake, hsMsg(helloClientHello, slices.Concat([]byte{3, 3}, zero32, []byte{33}, make([]byte, 100)))), false, scanBad},
		{"cipher list longer than the hello", record(recordHandshake, hsMsg(helloClientHello, slices.Concat([]byte{3, 3}, zero32, []byte{0}, be16(9000), []byte{1}))), false, scanBad},
		{"extension block longer than the hello", client(slices.Concat(be16(500), v13)), false, scanBad},
		{"bytes after the extension block", client(slices.Concat(extBlock(v13, groupsExt(gHybrid)), []byte{0})), false, scanBad},
		{"extension longer than the block", client(slices.Concat(be16(6), be16(extGroups), be16(900), []byte{0, 0})), false, scanBad},
		{"half an extension header", client(slices.Concat(be16(3), []byte{0, 10, 0})), false, scanBad},
		{"groups twice", client(extBlock(v13, groupsExt(gX25519), groupsExt(gHybrid))), false, scanBad},
		{"versions twice", client(extBlock(versionsExt(0x0303), v13, groupsExt(gHybrid))), false, scanBad},
		{"70 extensions", client(extBlock(many...)), false, scanBad},
		{"groups of odd length", client(extBlock(v13, extension(extGroups, []byte{0, 3, 0x11, 0xEC, 0}))), false, scanBad},
		{"groups with bytes after the list", client(extBlock(v13, extension(extGroups, []byte{0, 2, 0x11, 0xEC, 0}))), false, scanBad},
		{"groups longer than said", client(extBlock(v13, extension(extGroups, []byte{0, 9, 0x11, 0xEC}))), false, scanBad},
		{"empty groups extension", client(extBlock(v13, extension(extGroups, nil))), false, scanBad},
		{"versions of odd length", client(extBlock(extension(extVersions, []byte{3, 3, 4, 3}), groupsExt(gHybrid))), false, scanBad},
		{"server: versions as a list", server(zero32, extBlock(v13, shareExt(gHybrid, 4))), true, scanBad},
		{"server: share cut short", server(zero32, extBlock(picked13, extension(extKeyShare, slices.Concat(be16(gHybrid), be16(1120), make([]byte, 9))))), true, scanBad},
		{"server: share with bytes after it", server(zero32, extBlock(picked13, extension(extKeyShare, slices.Concat(be16(gHybrid), be16(1), make([]byte, 2))))), true, scanBad},
		{"server: share twice", server(zero32, extBlock(picked13, shareExt(gX25519, 32), shareExt(gHybrid, 32))), true, scanBad},
		{"server: new hello wanted, no group", server(helloRetryRandom, extBlock(picked13)), true, scanBad},
		{"server: new hello wanted, with a share", server(helloRetryRandom, extBlock(picked13, shareExt(gHybrid, 32))), true, scanBad},
		{"nothing", nil, false, scanMore},
		{"a header that never goes on", []byte{recordHandshake, 3}, false, scanMore},
	} {
		s := sameScan(t, tc.b, tc.server)
		if s.state != tc.state {
			t.Errorf("%s: state %d, want %d", tc.name, s.state, tc.state)
		}
		if s.state != scanHello && s.info.word() == KeyExchangeHybrid && tc.server {
			// The word is asked for only after scanHello, but nothing half-read should look like a hybrid either way.
			t.Logf("%s: half-read info %+v", tc.name, s.info)
		}
	}
	// A hello that never ends: records keep coming, the message stays incomplete, and the memory stays bounded.
	s := &helloScan{}
	s.feed(record(recordHandshake, []byte{helloClientHello, 0, 0x40, 0})) // says 16 KiB, the most allowed
	for range 1000 {
		s.feed(record(recordHandshake, make([]byte, 100)))
		if len(s.rec) > 5+maxRecordBody || len(s.msg) > maxHelloMsg+4 {
			t.Fatalf("holds %d + %d bytes", len(s.rec), len(s.msg))
		}
	}
	if s.state != scanBad || s.msg != nil || s.rec != nil {
		t.Errorf("after 100 KB: state %d, %d bytes kept", s.state, len(s.msg))
	}
}

// scriptConn is a connection that gives fixed bytes and throws away what is written.
type scriptConn struct{ r io.Reader }

func (c *scriptConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *scriptConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *scriptConn) Close() error                     { return nil }
func (c *scriptConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *scriptConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *scriptConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptConn) SetWriteDeadline(time.Time) error { return nil }

// goReads is what Go's TLS server makes of a client's first bytes; nil when it does not take them for a hello.
func goReads(b []byte) (info *tls.ClientHelloInfo) {
	stop := errors.New("seen enough")
	srv := tls.Server(&scriptConn{bytes.NewReader(b)}, &tls.Config{MinVersion: tls.VersionTLS10,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { info = h; return nil, stop }})
	_ = srv.Handshake()
	return info
}

func TestHelloScanAgreesWithGo(t *testing.T) {
	info := goReads(goodClient)
	if info == nil || !slices.Equal(info.SupportedCurves, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}) {
		t.Fatalf("Go does not read the hand-made hello: %+v", info)
	}
}

func FuzzHelloScan(f *testing.F) {
	for _, b := range [][]byte{goodClient, classicalCli, goodServer, classicalSrv, alertInsufficientSecurity,
		[]byte("GET / HTTP/1.1\r\n\r\n"), record(recordHandshake, []byte{helloClientHello, 0, 0x40, 0}),
		slices.Concat(alertInsufficientSecurity, goodServer), slices.Concat(goodClient, alertInsufficientSecurity),
		[]byte(strings.Repeat("\x16\x03\x01\x00\x01\x01", 8))} {
		f.Add(b, false)
		f.Add(b, true)
	}
	f.Fuzz(func(t *testing.T, b []byte, server bool) {
		a, arest := scanOf(b, server, whole)
		s := &helloScan{server: server}
		var rest []byte
		for i := range b {
			rest = append(rest, s.feed(b[i:i+1])...)
			if len(s.rec) > 5+maxRecordBody || len(s.msg) > maxHelloMsg+4 { // SECURITY: bounded memory (CWE-770)
				t.Fatalf("holds %d + %d bytes", len(s.rec), len(s.msg))
			}
		}
		if a.state != s.state || !reflect.DeepEqual(a.info, s.info) || !bytes.Equal(arest, rest) {
			t.Fatalf("the cut matters: %d %+v / %d %+v", a.state, a.info, s.state, s.info)
		}
		if !bytes.HasSuffix(b, rest) || (a.state == scanMore && len(rest) > 0) {
			t.Fatalf("left over: %d of %d bytes in state %d", len(rest), len(b), a.state)
		}
		if a.state != scanHello {
			return
		}
		if a.info.offersHybrid() && !a.info.tls13 || a.info.word() == KeyExchangeHybrid && !a.info.tls13 {
			t.Fatal("a hybrid without TLS 1.3")
		}
		if server {
			return
		}
		// SECURITY: when Go's server takes the same bytes for a hello, both saw the same groups, and TLS 1.3 is never
		// something only we saw: otherwise a peer could show the check one offer and the server another (CWE-444).
		if g := goReads(b); g != nil {
			if !slices.Equal(g.SupportedCurves, a.info.groups) {
				t.Fatalf("groups: Go %v, here %v", g.SupportedCurves, a.info.groups)
			}
			if a.info.tls13 && !slices.Contains(g.SupportedVersions, uint16(tls.VersionTLS13)) {
				t.Fatal("TLS 1.3 seen here and not by Go")
			}
		}
	})
}
