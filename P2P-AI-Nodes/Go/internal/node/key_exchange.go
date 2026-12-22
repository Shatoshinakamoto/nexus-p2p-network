package node

// key_exchange.go: the node's side of the post-quantum key exchange (plan row SHP-N3,
// docs/features/reach-post-quantum.md). internal/reach sets and names the key exchange; this file applies it to the
// node's own TLS connection to its gateway, which runs end to end inside a relayed stream, and remembers the word for
// GET /status and the log.
//
// Inputs / trust boundaries: the connection state crypto/tls gives for a handshake whose certificate checks (CA or
// pin) have passed already; reach.require_post_quantum of node.json (operator input).
// Outputs: one of three fixed words, one log line when the word changes, and a refusal with a fixed text. Never key
// material, a certificate or an address other than the gateway host the operator configured (CWE-532, CWE-117).
//
// Security controls: CWE-757, NIST SC-8, SC-13: TLS 1.3 only with the hybrid key exchange first on every relayed or
// punched path; with the switch on, a gateway connection without the hybrid is refused before the first request, so
// the session token and the prompts never travel on it (fail closed). CWE-295: the hook runs after the certificate
// checks and only ever adds a refusal.
//
// Dependencies: this module's internal/reach and the standard library only.

import (
	"crypto/tls"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// keyExchangeRefused is what KeyExchange says after a connection was refused for its key exchange.
const keyExchangeRefused = "refused"

// watchKeyExchange makes cfg, the TLS settings of c, record the key exchange of every connection and, with require,
// refuse one without the post-quantum hybrid. Call it before the first request; cfg keeps its other checks.
//
// Security: VerifyConnection runs on every handshake, also with pin-only trust, and always after the certificate
// checks, so it cannot replace them (CWE-295). On a relayed path the dialer has refused such a session before this
// hook sees it; the hook is the second line, and the only one on a direct path (CWE-757).
func (c *Client) watchKeyExchange(cfg *tls.Config, require bool) {
	before := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if before != nil {
			if err := before(cs); err != nil {
				return err
			}
		}
		word := reach.KeyExchange(cs)
		if err := reach.CheckKeyExchange(require, word); err != nil {
			return err // noteKeyExchangeRefusal says so in /status and the log
		}
		if old, _ := c.kex.Swap(word).(string); old != word {
			log.Printf("node: gateway connection host=%s key_exchange=%q", c.host(), word)
		}
		return nil
	}
}

// KeyExchange names the key exchange of the newest TLS connection to the gateway: "post-quantum hybrid", "classical" or
// "unknown". It is "refused" when that connection was refused for its key exchange, by this node or by the gateway
// side, so /status shows why the node is offline; and empty before the first connection and for a plain-http gateway.
func (c *Client) KeyExchange() string {
	if c == nil {
		return ""
	}
	word, _ := c.kex.Load().(string)
	return word
}

// host is the gateway's host:port from the operator's config, safe for a log line (CWE-117).
func (c *Client) host() string {
	if u, err := url.Parse(c.base); err == nil && u.Host != "" {
		return safeASCII(u.Host)
	}
	return "gateway"
}

// keyExchangeReason is the reason and the hint for the log when err is a refusal because of the key exchange.
func keyExchangeReason(err error) (reason, hint string, ok bool) {
	switch reach.HandshakeRefusal(err) {
	case reach.ErrPostQuantumRequired:
		return "post_quantum_required", "reach.require_post_quantum is on and the gateway has no post-quantum key exchange; update the gateway, or turn the setting off", true
	case reach.ErrPeerRequiresPostQuantum:
		return "refused_by_gateway_side", "the gateway side most likely requires a post-quantum key exchange (--require-post-quantum on), and this node or the gateway has none; update both", true
	case reach.ErrPeerHasNoTLS13:
		return "no_tls13", "the gateway speaks no TLS 1.3, which a connection through a relay or a punched path needs; turn TLS 1.3 on at the gateway", true
	}
	return "", "", false
}

// noteKeyExchangeRefusal remembers for KeyExchange that err is such a refusal, and writes one line about it, at most
// once per tlsRejectEvery for the same gateway and reason. Without it a node that retries for ever would not say why it
// stays offline.
func (c *Client) noteKeyExchangeRefusal(err error) {
	reason, hint, ok := keyExchangeReason(err)
	if !ok {
		return
	}
	c.kex.Store(keyExchangeRefused)
	if !tlsRejectDue(c.host()+"|"+reason, time.Now()) {
		return
	}
	log.Printf("tls: refused gateway session host=%s reason=%s hint=%q", c.host(), reason, hint)
}

// probeKeyExchange returns the discovery probe client c with the key exchange rules the node applies when it joins, so
// that auto mode never picks a gateway the node would then refuse for ever: relayed (the advert is reached through a
// relay or a punched path) sets the TLS of a device-to-device session, require refuses a gateway without the hybrid.
// c itself is not changed.
func probeKeyExchange(c *http.Client, relayed, require bool) *http.Client {
	tr, ok := c.Transport.(*http.Transport)
	if !ok || (!relayed && !require) {
		return c
	}
	t2 := tr.Clone()
	if t2.TLSClientConfig == nil {
		t2.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12} // SECURITY: verification stays on (CWE-295)
	}
	if relayed {
		reach.SessionTLS(t2.TLSClientConfig)
	}
	t2.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		return reach.CheckKeyExchange(require, reach.KeyExchange(cs))
	}
	c2 := *c
	c2.Transport = t2
	return &c2
}
