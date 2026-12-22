package reach

// keyexchange_test.go: tests of keyexchange.go (plan row SHP-N3): which key exchange a device-to-device session gets
// with every kind of peer, what it is called, and that one place in the module decides it.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// tcpPair returns the two ends of one loopback TCP connection, closed with the test. (net.Pipe would not do: it has no
// buffer, and two TLS ends that write at the same moment would wait for each other for ever.)
func tcpPair(t *testing.T) (a, b net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		got <- c
	}()
	if a, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if b = <-got; b == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}

// handshake runs one TLS handshake and returns both ends' states and errors.
func handshake(t *testing.T, client, server *tls.Config) (cs, ss tls.ConnectionState, cerr, serr error) {
	t.Helper()
	a, b := tcpPair(t)
	return handshakeOver(t, a, b, client, server)
}

// handshakeOver is handshake on the two ends of a given connection, which it closes.
func handshakeOver(t *testing.T, a, b net.Conn, client, server *tls.Config) (cs, ss tls.ConnectionState, cerr, serr error) {
	t.Helper()
	c, s := tls.Client(a, client), tls.Server(b, server)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if serr = s.HandshakeContext(ctx); serr != nil {
			_ = b.Close()
			return
		}
		_, _ = s.Read(make([]byte, 1)) // lets the client's last flight and close through
		_ = b.Close()
	}()
	if cerr = c.HandshakeContext(ctx); cerr == nil {
		cs = c.ConnectionState()
	}
	_ = a.Close()
	<-done
	if serr == nil {
		ss = s.ConnectionState()
	}
	return cs, ss, cerr, serr
}

// tlsPair returns a client and a server config that trust each other through the test certificate.
func tlsPair(t *testing.T) (client, server *tls.Config) {
	t.Helper()
	cert, pool := testCert(t)
	return &tls.Config{RootCAs: pool, ServerName: testRelayName}, &tls.Config{Certificates: []tls.Certificate{cert}}
}

// withGroups returns c with only these groups, like a program that lacks the others.
func withGroups(c *tls.Config, g ...tls.CurveID) *tls.Config {
	c.CurvePreferences = g
	return c
}

func TestSessionTLSPrefersHybrid(t *testing.T) {
	plain := func(c *tls.Config) *tls.Config { return c } // a peer that leaves everything to Go's defaults
	for _, tc := range []struct {
		name           string
		client, server func(*tls.Config) *tls.Config
		group          tls.CurveID
		word           string
	}{
		{"both ends", SessionTLS, SessionTLS, tls.X25519MLKEM768, KeyExchangeHybrid},
		{"Go default client", plain, SessionTLS, tls.X25519MLKEM768, KeyExchangeHybrid},
		{"Go default server", SessionTLS, plain, tls.X25519MLKEM768, KeyExchangeHybrid},
		{"client lists X25519 first", func(c *tls.Config) *tls.Config { return withGroups(c, tls.X25519, tls.X25519MLKEM768) },
			SessionTLS, tls.X25519MLKEM768, KeyExchangeHybrid},
		{"client without the hybrid", func(c *tls.Config) *tls.Config { return withGroups(c, tls.X25519) }, SessionTLS,
			tls.X25519, KeyExchangeClassical},
		{"client with P-256 only", func(c *tls.Config) *tls.Config { return withGroups(c, tls.CurveP256) }, SessionTLS,
			tls.CurveP256, KeyExchangeClassical},
		{"client with P-384 only", func(c *tls.Config) *tls.Config { return withGroups(c, tls.CurveP384) }, SessionTLS,
			tls.CurveP384, KeyExchangeClassical},
		{"server without the hybrid", SessionTLS, func(c *tls.Config) *tls.Config { return withGroups(c, tls.X25519) },
			tls.X25519, KeyExchangeClassical},
		{"server with P-256 only (one more round trip)", SessionTLS,
			func(c *tls.Config) *tls.Config { return withGroups(c, tls.CurveP256) }, tls.CurveP256, KeyExchangeClassical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := tlsPair(t)
			cs, ss, cerr, serr := handshake(t, tc.client(client), tc.server(server))
			if cerr != nil || serr != nil {
				t.Fatalf("handshake: client %v, server %v", cerr, serr)
			}
			for end, st := range map[string]tls.ConnectionState{"client": cs, "server": ss} {
				if st.Version != tls.VersionTLS13 || st.CurveID != tc.group || KeyExchange(st) != tc.word {
					t.Errorf("%s: version %x, group %v, word %q; want %v, %q", end, st.Version, st.CurveID, KeyExchange(st), tc.group, tc.word)
				}
			}
			if err := CheckKeyExchange(true, KeyExchange(cs)); (err == nil) != (tc.word == KeyExchangeHybrid) {
				t.Errorf("with the switch on: %v", err)
			}
			if err := CheckKeyExchange(false, KeyExchange(cs)); err != nil {
				t.Errorf("with the switch off: %v", err)
			}
		})
	}
}

// SECURITY: a peer that can only do TLS 1.2 gets no device-to-device session at all, whichever end it is (CWE-757).
func TestSessionTLSRefusesOldTLS(t *testing.T) {
	old := func(c *tls.Config) *tls.Config {
		c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		return c
	}
	client, server := tlsPair(t)
	if _, _, cerr, serr := handshake(t, old(client), SessionTLS(server)); cerr == nil || serr == nil {
		t.Errorf("a TLS 1.2 client got a session (client %v, server %v)", cerr, serr)
	}
	client, server = tlsPair(t)
	if _, _, cerr, serr := handshake(t, SessionTLS(client), old(server)); cerr == nil || serr == nil {
		t.Errorf("a TLS 1.2 server got a session (client %v, server %v)", cerr, serr)
	}
	// SECURITY: a caller that asked for less gets TLS 1.3 all the same.
	if c := SessionTLS(&tls.Config{MinVersion: tls.VersionTLS10}); c.MinVersion != tls.VersionTLS13 {
		t.Errorf("minimum version %x", c.MinVersion)
	}
}

// SECURITY: the settings touch the version and the groups and nothing else: certificate checks stay the caller's (CWE-295).
func TestSessionTLSLeavesCertificateChecksAlone(t *testing.T) {
	client, server := tlsPair(t)
	client.RootCAs = nil // nothing is trusted now
	if _, _, cerr, _ := handshake(t, SessionTLS(client), SessionTLS(server)); cerr == nil || !strings.Contains(cerr.Error(), "certificate") {
		t.Errorf("an untrusted certificate was accepted: %v", cerr)
	}
	client, server = tlsPair(t)
	client.ServerName = "other.test"
	if _, _, cerr, _ := handshake(t, SessionTLS(client), SessionTLS(server)); cerr == nil || !strings.Contains(cerr.Error(), "certificate") {
		t.Errorf("a wrong name was accepted: %v", cerr)
	}
	called := false
	client, server = tlsPair(t)
	client.VerifyConnection = func(tls.ConnectionState) error { called = true; return nil }
	if _, _, cerr, _ := handshake(t, SessionTLS(client), SessionTLS(server)); cerr != nil || !called {
		t.Errorf("the caller's own check did not run (%v, %v)", called, cerr)
	}
	if SessionTLS(&tls.Config{}).InsecureSkipVerify {
		t.Error("certificate checks were switched off")
	}
	// Two configs never share one list: a caller that changes its own changes nobody else's.
	a, b := SessionTLS(&tls.Config{}), SessionTLS(&tls.Config{})
	a.CurvePreferences[0] = tls.CurveP521
	if b.CurvePreferences[0] != tls.X25519MLKEM768 || sessionGroups[0] != tls.X25519MLKEM768 {
		t.Error("the list of groups is shared")
	}
}

// SECURITY: Go's environment switch that turns the hybrid off for a whole program does not reach these sessions.
func TestSessionTLSIgnoresGODEBUG(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	client, server := tlsPair(t)
	cs, _, cerr, serr := handshake(t, client, server)
	if cerr != nil || serr != nil || KeyExchange(cs) != KeyExchangeClassical {
		t.Skipf("this Go does not honour tlsmlkem=0 (%q, %v, %v); nothing to compare with", KeyExchange(cs), cerr, serr)
	}
	client, server = tlsPair(t)
	if cs, _, cerr, serr = handshake(t, SessionTLS(client), SessionTLS(server)); cerr != nil || serr != nil || KeyExchange(cs) != KeyExchangeHybrid {
		t.Errorf("with tlsmlkem=0 a session got %q (%v, %v)", KeyExchange(cs), cerr, serr)
	}
}

func TestKeyExchangeWord(t *testing.T) {
	for _, tc := range []struct {
		version uint16
		group   tls.CurveID
		want    string
	}{
		{tls.VersionTLS13, tls.X25519MLKEM768, KeyExchangeHybrid},
		{tls.VersionTLS13, tls.SecP256r1MLKEM768, KeyExchangeHybrid},
		{tls.VersionTLS13, tls.SecP384r1MLKEM1024, KeyExchangeHybrid},
		{tls.VersionTLS13, tls.X25519, KeyExchangeClassical},
		{tls.VersionTLS13, tls.CurveP256, KeyExchangeClassical},
		{tls.VersionTLS13, 0x0100, KeyExchangeClassical}, // ffdhe2048
		{tls.VersionTLS12, tls.X25519, KeyExchangeClassical},
		{tls.VersionTLS12, 0, KeyExchangeClassical}, // RSA, or a group crypto/tls does not name yet
		// SECURITY: nothing that is not known for sure is called post-quantum (CWE-636).
		{tls.VersionTLS12, tls.X25519MLKEM768, KeyExchangeUnknown}, // cannot be
		{tls.VersionTLS13, 0, KeyExchangeUnknown},                  // no key exchange (resumption without one)
		{tls.VersionTLS13, 0x0201, KeyExchangeUnknown},             // ML-KEM-768 alone: not a hybrid
		{tls.VersionTLS13, 0x6399, KeyExchangeUnknown},             // X25519Kyber768Draft00: a withdrawn draft
		{tls.VersionTLS13, 0xFFFF, KeyExchangeUnknown},
		{0, 0, KeyExchangeUnknown},
	} {
		got := keyExchangeWord(tc.version, tc.group)
		if got != tc.want {
			t.Errorf("version %x group %x: %q, want %q", tc.version, tc.group, got, tc.want)
		}
		if err := CheckKeyExchange(true, got); (err == nil) != (tc.want == KeyExchangeHybrid) || (err != nil && !errors.Is(err, ErrPostQuantumRequired)) {
			t.Errorf("version %x group %x with the switch on: %v", tc.version, tc.group, err)
		}
	}
	if KeyExchange(tls.ConnectionState{}) != KeyExchangeUnknown {
		t.Error("a connection without a handshake has a key exchange")
	}
}

// TestHandshakeRefusal: the reason of a failed handshake, from real handshakes and the errors a program wraps around them.
func TestHandshakeRefusal(t *testing.T) {
	// The other side's alert, as the watched connection of the serving side writes it.
	client, server := tlsPair(t)
	a, b := tcpPair(t)
	go func() {
		_, _ = b.Read(make([]byte, 4096))
		_, _ = b.Write(alertInsufficientSecurity)
	}()
	if err := tls.Client(a, SessionTLS(client)).Handshake(); HandshakeRefusal(err) != ErrPeerRequiresPostQuantum ||
		HandshakeRefusal(&url.Error{Op: "Post", URL: "x", Err: err}) != ErrPeerRequiresPostQuantum {
		t.Errorf("alert insufficient_security: %v", err)
	}
	// A server without TLS 1.3, and an untrusted certificate.
	client, server = tlsPair(t)
	server.MaxVersion = tls.VersionTLS12
	if _, _, cerr, _ := handshake(t, SessionTLS(client), server); HandshakeRefusal(cerr) != ErrPeerHasNoTLS13 {
		t.Errorf("TLS 1.2 only: %v", cerr)
	}
	client, server = tlsPair(t)
	client.RootCAs = x509.NewCertPool()
	if _, _, cerr, serr := handshake(t, SessionTLS(client), SessionTLS(server)); cerr == nil || HandshakeRefusal(cerr) != nil || HandshakeRefusal(serr) != nil {
		t.Errorf("untrusted certificate: %v, %v", cerr, serr)
	}
	for err, want := range map[error]error{
		nil:                    nil,
		ErrPostQuantumRequired: ErrPostQuantumRequired,
		fmt.Errorf("dial: %w", ErrPeerRequiresPostQuantum):           ErrPeerRequiresPostQuantum,
		errors.New("remote error: tls: insufficient security level"): nil, // a text alone is no alert
		&net.OpError{Op: "remote error"}:                             nil,
		&net.OpError{Op: "read", Err: tls.AlertError(71)}:            nil,
	} {
		if got := HandshakeRefusal(err); got != want {
			t.Errorf("%v: %v, want %v", err, got, want)
		}
	}
}

func TestParseRequirePostQuantum(t *testing.T) {
	for text, want := range map[string]bool{"on": true, "off": false} {
		if got, err := ParseRequirePostQuantum(text); err != nil || got != want {
			t.Errorf("%q: %v, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "ON", "On", "true", "1", "yes", " on", "on ", "on\n", "0", "no"} {
		if got, err := ParseRequirePostQuantum(text); err == nil || got {
			t.Errorf("%q was read as %v", text, got)
		}
	}
}

func TestConnHelpersOnOtherConnections(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if word, ok := ConnKeyExchange(a); ok || word != "" {
		t.Errorf("a pipe has the key exchange %q", word)
	}
	if err := ConnRefusal(a); err != nil {
		t.Errorf("a pipe was refused: %v", err)
	}
	TellRefused(b, a) // must do nothing: net.Pipe would block on any write
	if tlsConnKeyExchange(a) != KeyExchangeUnknown {
		t.Error("a pipe has a TLS key exchange")
	}
}

// TestOnePlaceSetsTheGroups: the groups are set in keyexchange.go alone, and every TLS 1.3-only config of this package
// is made by SessionTLS, so a new device-to-device path cannot come up with settings of its own unnoticed.
func TestOnePlaceSetsTheGroups(t *testing.T) {
	root := filepath.Join("..", "..") // the module
	groups, tls13 := regexp.MustCompile(`CurvePreferences`), regexp.MustCompile(`MinVersion(:|\s*=)\s*tls\.VersionTLS13`)
	files := 0
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		files++
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if filepath.Base(p) == "keyexchange.go" {
			return nil
		}
		if groups.Match(b) {
			t.Errorf("%s sets key exchange groups; use reach.SessionTLS", p)
		}
		if filepath.Base(filepath.Dir(p)) == "reach" && tls13.Match(b) {
			t.Errorf("%s makes a TLS 1.3 config of its own; use SessionTLS", p)
		}
		return nil
	})
	if err != nil || files < 50 {
		t.Fatalf("read %d files: %v", files, err)
	}
	if !slices.Equal(sessionGroups, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}) {
		t.Errorf("groups: %v (change docs/features/reach-post-quantum.md too)", sessionGroups)
	}
}
