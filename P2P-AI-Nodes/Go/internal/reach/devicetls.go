package reach

// devicetls.go -- TLS between two devices that know each other by their Ed25519 keys (SHP-N7).
//
// Purpose: a service that runs behind a port forward (portforward.go) can prove for itself which device it talks to,
// instead of trusting whatever connects to its loopback port. DeviceServerTLS and DeviceClientTLS are the two sides of
// such a session: both devices present a certificate that only carries their key, and each side decides by the key.
//
// Inputs / trust boundaries: the peer's certificate is untrusted; the only thing taken from it is a public key whose
// private half the TLS 1.3 handshake proves. Outputs: TLS configurations for net.Conn users in this module.
//
// Security controls: CWE-287 / CWE-306 (mutual authentication by key), CWE-295 (the client pins the exact key of the
// server; there is no CA to trust), CWE-441 (its own ALPN name, so a stream to another service of the same key is not
// taken for this one), CWE-757 / CWE-326 (TLS 1.3 only, and always the post-quantum hybrid: both ends are new programs, so
// there is nobody to make an exception for), NIST SC-8, SC-13, IA-3; FIPS 203.
//
// Dependencies: Go standard library.

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
)

// DeviceKeyMismatch is the error text of a client whose server has another key than the one it was told.
const DeviceKeyMismatch = "reach: the other device's key does not match"

// PeerKey is the Ed25519 public key a device proved in the session cs describes.
func PeerKey(cs tls.ConnectionState) (ed25519.PublicKey, bool) { return peerEd25519(cs) }

// DeviceServerTLS returns the configuration of the answering side. After the handshake the caller decides about the other
// device by its key (PeerKey) and says no in its own protocol, so that a person on the other side can read why.
//
// Security: until the caller has done that, the session proves who the other device is, not that it may do anything.
func DeviceServerTLS(key ed25519.PrivateKey, alpn string) (*tls.Config, error) {
	if len(key) != ed25519.PrivateKeySize || alpn == "" {
		return nil, errors.New("reach: a device session needs a key and a protocol name")
	}
	cert, _, err := selfCert(key)
	if err != nil {
		return nil, err
	}
	return SessionTLS(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}, SessionTicketsDisabled: true,
		// SECURITY: a client certificate is required. There is no CA: the certificate only carries the device's key, whose
		// private half the handshake proves (CertificateVerify, CWE-287, CWE-306).
		ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if _, ok := peerEd25519(cs); !ok || cs.NegotiatedProtocol != alpn {
				return errors.New("reach: not a session between two devices")
			}
			return CheckKeyExchange(true, KeyExchange(cs))
		}}), nil
}

// DeviceClientTLS returns the configuration of the calling side. Only the device with the key peer is accepted.
func DeviceClientTLS(key ed25519.PrivateKey, alpn string, peer ed25519.PublicKey) (*tls.Config, error) {
	if len(key) != ed25519.PrivateKeySize || alpn == "" || len(peer) != ed25519.PublicKeySize {
		return nil, errors.New("reach: a device session needs a key, a protocol name and the other device's key")
	}
	cfg, err := pinnedDeviceTLS(key, alpn, peer, DeviceKeyMismatch)
	if err != nil {
		return nil, err
	}
	pinned := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := pinned(cs); err != nil {
			return err
		}
		return CheckKeyExchange(true, KeyExchange(cs))
	}
	return cfg, nil
}
