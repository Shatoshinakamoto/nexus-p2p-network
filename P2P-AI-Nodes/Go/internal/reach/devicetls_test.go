package reach

// devicetls_test.go: tests of devicetls.go (plan row SHP-N7): a session between two devices that prove their own keys,
// and every other end that is not one.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

const deviceTestALPN = "test-device/1"

// deviceKeys returns n new device keys.
func deviceKeys(t *testing.T, n int) []ed25519.PrivateKey {
	t.Helper()
	keys := make([]ed25519.PrivateKey, n)
	for i := range keys {
		var err error
		if _, keys[i], err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// deviceEnds returns the settings of the two sides, each with its own key; the client expects the server's key.
func deviceEnds(t *testing.T, client, server ed25519.PrivateKey) (c, s *tls.Config) {
	t.Helper()
	s, err := DeviceServerTLS(server, deviceTestALPN)
	if err != nil {
		t.Fatal(err)
	}
	if c, err = DeviceClientTLS(client, deviceTestALPN, pubOf(server)); err != nil {
		t.Fatal(err)
	}
	return c, s
}

func TestDeviceSessionProvesBothKeys(t *testing.T) {
	k := deviceKeys(t, 2)
	c, s := deviceEnds(t, k[0], k[1])
	cs, ss, cerr, serr := handshake(t, c, s)
	if cerr != nil || serr != nil {
		t.Fatal(cerr, serr)
	}
	if got, ok := PeerKey(cs); !ok || !bytes.Equal(got, pubOf(k[1])) {
		t.Error("the client does not see the server's key")
	}
	if got, ok := PeerKey(ss); !ok || !bytes.Equal(got, pubOf(k[0])) {
		t.Error("the server does not see the client's key")
	}
	for _, x := range []tls.ConnectionState{cs, ss} {
		if KeyExchange(x) != KeyExchangeHybrid || x.Version != tls.VersionTLS13 || x.NegotiatedProtocol != deviceTestALPN || x.DidResume {
			t.Errorf("key exchange %s, version %x, protocol %q, resumed %v", KeyExchange(x), x.Version, x.NegotiatedProtocol, x.DidResume)
		}
	}
	if _, ok := PeerKey(tls.ConnectionState{}); ok {
		t.Error("a session without a certificate has a key")
	}
}

// TestDeviceSessionRefusals: every end that is not the right device, seen from the side that has to refuse it.
func TestDeviceSessionRefusals(t *testing.T) {
	k := deviceKeys(t, 3)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ecKey.Public(), ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecCert := []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: ecKey}}
	// A certificate of the expected device, shown by someone who has another private key.
	stolen, _, err := selfCert(k[1])
	if err != nil {
		t.Fatal(err)
	}
	stolen.PrivateKey = k[2]

	for _, tc := range []struct {
		name   string
		change func(c, s *tls.Config)
		server bool   // the server is the one that must refuse; otherwise the client
		want   string // part of its error
	}{
		{"another device answers", func(c, s *tls.Config) { s.Certificates = mustCert(t, k[2]) }, false, DeviceKeyMismatch},
		{"another kind of key answers", func(c, s *tls.Config) { s.Certificates = ecCert }, false, DeviceKeyMismatch},
		{"the right certificate without its private key", func(c, s *tls.Config) { s.Certificates = []tls.Certificate{stolen} }, false, "signature"},
		{"the server speaks another protocol", func(c, s *tls.Config) { s.NextProtos = []string{"h2"}; s.VerifyConnection = nil }, false, "protocol"},
		{"the server names no protocol", func(c, s *tls.Config) { s.NextProtos = nil; s.VerifyConnection = nil }, false, DeviceKeyMismatch},
		{"a server without the hybrid", func(c, s *tls.Config) { withGroups(s, tls.X25519).VerifyConnection = nil }, false, ErrPostQuantumRequired.Error()},
		{"a server without TLS 1.3", func(c, s *tls.Config) { s.MinVersion, s.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }, false, "version"},

		{"the caller shows no certificate", func(c, s *tls.Config) { c.Certificates = nil }, true, "certificate"},
		{"the caller has another kind of key", func(c, s *tls.Config) { c.Certificates = ecCert }, true, "not a session between two devices"},
		{"the caller shows a certificate it has no key for", func(c, s *tls.Config) { c.Certificates = []tls.Certificate{stolen} }, true, "signature"},
		{"the caller speaks another protocol", func(c, s *tls.Config) { c.NextProtos = []string{"h2"}; c.VerifyConnection = nil }, true, "protocol"},
		{"the caller names no protocol", func(c, s *tls.Config) { c.NextProtos = nil; c.VerifyConnection = nil }, true, "not a session between two devices"},
		{"a caller without the hybrid", func(c, s *tls.Config) { withGroups(c, tls.X25519).VerifyConnection = nil }, true, ErrPostQuantumRequired.Error()},
		{"a caller without TLS 1.3", func(c, s *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }, true, "version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := deviceEnds(t, k[0], k[1])
			tc.change(c, s)
			_, _, cerr, serr := handshake(t, c, s)
			got := cerr
			if tc.server {
				got = serr
			}
			if got == nil || !strings.Contains(got.Error(), tc.want) {
				t.Errorf("client %v, server %v; want %q", cerr, serr, tc.want)
			}
		})
	}
}

func mustCert(t *testing.T, k ed25519.PrivateKey) []tls.Certificate {
	t.Helper()
	cert, _, err := selfCert(k)
	if err != nil {
		t.Fatal(err)
	}
	return []tls.Certificate{cert}
}

// TestDeviceSessionNeedsItsArguments: nothing half set is taken for a setting (fail closed).
func TestDeviceSessionNeedsItsArguments(t *testing.T) {
	k := deviceKeys(t, 1)[0]
	for name, err := range map[string]error{
		"server without a key":      second(DeviceServerTLS(nil, "x")),
		"server with half a key":    second(DeviceServerTLS(k[:32], "x")),
		"server without a protocol": second(DeviceServerTLS(k, "")),
		"client without a key":      second(DeviceClientTLS(nil, "x", pubOf(k))),
		"client without a protocol": second(DeviceClientTLS(k, "", pubOf(k))),
		"client without a peer":     second(DeviceClientTLS(k, "x", nil)),
		"client with half a peer":   second(DeviceClientTLS(k, "x", pubOf(k)[:16])),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := errors.Join(second(DeviceServerTLS(k, "x")), second(DeviceClientTLS(k, "x", pubOf(k)))); err != nil {
		t.Error("complete settings were refused: ", err)
	}
}

func second(_ *tls.Config, err error) error { return err }
