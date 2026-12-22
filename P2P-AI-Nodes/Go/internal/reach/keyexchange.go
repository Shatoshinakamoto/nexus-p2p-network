package reach

// keyexchange.go: the one place that sets and names the TLS key exchange of device-to-device sessions (plan row
// SHP-N3, docs/features/reach-post-quantum.md; concept from Sheprd, Apache-2.0, ideas only, no code copied, credited
// in CREDITS.md).
//
// A device-to-device session is TLS 1.3 between the two ends of a reach path: the direct path of punch.go (QUIC, TLS
// over TCP, QUIC through a TURN server), the port-forward service of portforward.go, and the node's own TLS inside a
// relayed stream (internal/node). The TLS to a relay, a rendezvous or a TURN server is not one of them: there the
// relay is the other end, and it protects only the signaling from third parties.
//
// Why a hybrid: traffic that somebody records today could be decrypted later if an elliptic curve alone protects its
// keys and a large quantum computer is ever built. X25519MLKEM768 combines X25519 with ML-KEM-768 (FIPS 203): the
// session keys stay secret as long as one of the two holds. It protects recorded traffic only. The devices still
// prove who they are with Ed25519 keys, which is a classical signature.
//
// Inputs / trust boundaries: the connection state that crypto/tls and quic-go give for a handshake both ends have
// completed. No network bytes are read here (tlshello.go and watchconn.go do that for streams whose TLS belongs to
// another program).
// Outputs: TLS settings, one of three fixed words, and refusals with a fixed text; never key material, a certificate
// or an address (CWE-532, CWE-200).
//
// Security controls:
//   - CWE-757, CWE-326, NIST SC-8, SC-12, SC-13: TLS 1.3 only, the hybrid whenever both ends have it, and a classical
//     session is named as one; with RequirePostQuantum it is refused on both ends (fail closed: an unknown group is
//     refused too).
//   - CWE-295: certificate, pin and name checks are not touched here; SessionTLS sets the version and the groups only.
//   - CWE-327: no cryptography of our own. The key exchange is Go's crypto/tls, which has X25519MLKEM768 since Go 1.24.
//
// Dependencies: Go standard library only (crypto/tls).

import (
	"crypto/tls"
	"errors"
	"net"
	"slices"
)

// The words people see for a session's key exchange: in lists, in status output, in --json and in log lines.
const (
	KeyExchangeHybrid    = "post-quantum hybrid" // an elliptic curve and ML-KEM together
	KeyExchangeClassical = "classical"           // an elliptic curve (or finite field) alone
	KeyExchangeUnknown   = "unknown"             // no TLS handshake was seen, or its group is not one we know
)

// sessionGroups are the key exchange groups of a device-to-device session: the hybrid, then the classical curves for a
// peer that lacks it.
//
// Go ignores the order of this list and uses its own, which starts with the post-quantum groups; a Go server also picks
// a post-quantum group whenever both sides name one, even if that costs one more round trip (checked in the Go 1.27.5
// source and by TestSessionTLSPrefersHybrid). An explicit list also means that GODEBUG=tlsmlkem=0 cannot switch the
// hybrid off behind the operator's back.
var sessionGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}

// SessionTLS turns c into the settings of a device-to-device session and returns c: TLS 1.3 only, with sessionGroups as
// the key exchange. Everything else in c stays as the caller set it.
//
// Security: it never loosens a certificate, name or pin check (CWE-295); TLS 1.2 is gone, because it has no hybrid
// groups (CWE-757).
func SessionTLS(c *tls.Config) *tls.Config {
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = slices.Clone(sessionGroups)
	return c
}

// sessionTLSWith is SessionTLS with other groups when groups is not nil. Only tests set it (the groups fields of Dialer,
// TunnelConfig and PortForwardClient), to play a peer that was built without the hybrid.
func sessionTLSWith(c *tls.Config, groups []tls.CurveID) *tls.Config {
	SessionTLS(c)
	if groups != nil {
		c.CurvePreferences = groups
	}
	return c
}

// KeyExchange names the key exchange of the session cs describes. Call it after the handshake, or from a
// tls.Config.VerifyConnection hook, where the group is known already.
func KeyExchange(cs tls.ConnectionState) string { return keyExchangeWord(cs.Version, cs.CurveID) }

// keyExchangeWord maps a TLS version and group to its word.
//
// Security: anything not on a list is "unknown", never "post-quantum hybrid" (fail closed, CWE-636).
func keyExchangeWord(version uint16, group tls.CurveID) string {
	switch group {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		if version == tls.VersionTLS13 { // RFC 8446 key shares; the hybrids do not exist in TLS 1.2
			return KeyExchangeHybrid
		}
		return KeyExchangeUnknown
	}
	// TLS 1.2 and older know RSA, finite fields and elliptic curves only. crypto/tls names no group for them in a
	// VerifyConnection hook, and none at all when it was RSA.
	if version != 0 && version < tls.VersionTLS13 {
		return KeyExchangeClassical
	}
	// The IANA registry "TLS Supported Groups" holds elliptic curve and finite field groups below 0x0200, and ML-KEM
	// and the hybrids above it.
	if group > 0 && group < 0x0200 {
		return KeyExchangeClassical
	}
	return KeyExchangeUnknown
}

// ErrPostQuantumRequired is this side's refusal of a session without a post-quantum key exchange.
var ErrPostQuantumRequired = errors.New("reach: refused: this side requires a post-quantum key exchange and this session has none (require-post-quantum is on)")

// ErrPeerHasNoTLS13 means the other side speaks TLS 1.2 or older only, which has no post-quantum key exchange, and this
// session is TLS 1.3 only.
var ErrPeerHasNoTLS13 = errors.New("reach: the other side speaks no TLS 1.3, which a session between two machines needs")

// ErrPeerRequiresPostQuantum means the other side refused the session as not secure enough. On a relayed or TCP path that
// is told with a TLS alert that a TLS server may also send for a reason of its own, so the text does not claim more.
var ErrPeerRequiresPostQuantum = errors.New("reach: refused by the other side as not secure enough: it most likely requires a post-quantum key exchange (require-post-quantum), and one of the two programs of this session has none")

// refusedPostQuantum is the outcome= word of every log line about such a refusal.
const refusedPostQuantum = "refused:post_quantum_required"

// CheckKeyExchange returns ErrPostQuantumRequired when require is set and word is not the hybrid.
func CheckKeyExchange(require bool, word string) error {
	if require && word != KeyExchangeHybrid {
		return ErrPostQuantumRequired
	}
	return nil
}

// ParseRequirePostQuantum reads the value of --require-post-quantum and of the settings that mirror it: "on" or "off".
//
// Security: any other text is an error, so a typo cannot leave the check off unnoticed (CWE-20, NIST CM-6).
func ParseRequirePostQuantum(text string) (bool, error) {
	switch text {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, errors.New("must be on or off")
}

// ConnKeyExchange names the key exchange of a connection a Dialer returned: of the direct path's own session, or, for a
// relayed connection, of the TLS session the caller runs inside it (known once its handshake went through). ok is false
// for a connection of any other kind.
func ConnKeyExchange(c net.Conn) (word string, ok bool) {
	k, ok := c.(interface{ KeyExchange() string })
	if !ok {
		return "", false
	}
	return k.KeyExchange(), true
}

// ConnRefusal is the reason a connection a Dialer returned was refused for its key exchange (ErrPostQuantumRequired or
// ErrPeerRequiresPostQuantum), or nil.
func ConnRefusal(c net.Conn) error {
	if r, ok := c.(interface{ keyExchangeRefusal() error }); ok {
		return r.keyExchangeRefusal()
	}
	return nil
}

// HandshakeRefusal tells what err, the error of a TLS handshake or of a request that needed one, says about the key
// exchange: ErrPostQuantumRequired when this side refused it, ErrPeerRequiresPostQuantum when the other side did,
// ErrPeerHasNoTLS13 when the two have no TLS version in common, and nil for every other error. A program that runs its
// own TLS over a Dialer's connection (internal/node) names the reason with it.
func HandshakeRefusal(err error) error {
	for _, known := range []error{ErrPostQuantumRequired, ErrPeerRequiresPostQuantum} {
		if errors.Is(err, known) {
			return known
		}
	}
	// crypto/tls reports an alert it received as "remote error" around a type of its own, so the text is all there is to
	// compare; tls.AlertError gives the same text for the same number in every Go version.
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" && op.Err != nil {
		switch op.Err.Error() {
		case tls.AlertError(insufficientSec).Error():
			return ErrPeerRequiresPostQuantum
		case tls.AlertError(noCommonVersion).Error():
			return ErrPeerHasNoTLS13
		}
	}
	return nil
}
