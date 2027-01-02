package peerhost

// transport.go -- the encrypted session between an owner (or another provider) and a provider, on any path.
//
// Purpose: both sides prove an Ed25519 key in TLS 1.3 with a post-quantum key exchange (internal/reach DeviceServerTLS).
// HTTP/1.1 runs inside. The path can be a direct address or a relay: a relay only passes on ciphertext, and nobody needs
// an open port to be a provider.
//
// Inputs / trust boundaries: every connection is untrusted until its handshake ended; after that the peer is known by its
// key, which says who it is and not what it may do (provider.go decides that).
//
// Security controls: CWE-287 / CWE-295 (keys on both sides, no CA), CWE-441 (own protocol name), CWE-400 / CWE-770 (bounded
// handshakes, with a deadline), NIST SC-8, IA-3.
//
// Dependencies: internal/reach (Go standard library, quic-go and pion/turn, pinned in go.mod).

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

const (
	peerALPN      = "nexus-peerhost/1"
	handshakeWait = 15 * time.Second
	// RelayPort is the port number a provider's agent answers for at a relay. It is a name, not an open port.
	RelayPort = 7743
	viaRelay  = "relay"
)

// deviceConn is a finished device session. It is not a *tls.Conn on purpose: net/http would look at the protocol name.
type deviceConn struct {
	net.Conn
	peer ed25519.PublicKey
}

// deviceListener hands out only connections whose handshake succeeded. Handshakes run side by side, so a silent client
// cannot hold up the others.
type deviceListener struct {
	net.Listener
	ready chan net.Conn
	done  chan struct{}
}

func listenDevices(ln net.Listener, key ed25519.PrivateKey, maxHandshakes int) (net.Listener, error) {
	cfg, err := reach.DeviceServerTLS(key, peerALPN)
	if err != nil {
		return nil, err
	}
	l := &deviceListener{ln, make(chan net.Conn), make(chan struct{})}
	slots := make(chan struct{}, maxHandshakes)
	go func() {
		defer close(l.done)
		for {
			c, err := ln.Accept()
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			select {
			case slots <- struct{}{}:
			default: // SECURITY: no more unfinished handshakes than slots (CWE-770)
				_ = c.Close()
				continue
			}
			go func() {
				defer func() { <-slots }()
				tc := tls.Server(c, cfg)
				ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
				defer cancel()
				if tc.HandshakeContext(ctx) != nil {
					_ = c.Close()
					return
				}
				peer, ok := reach.PeerKey(tc.ConnectionState())
				if !ok {
					_ = c.Close()
					return
				}
				select {
				case l.ready <- &deviceConn{tc, peer}:
				case <-l.done:
					_ = c.Close()
				}
			}()
		}
	}()
	return l, nil
}

func (l *deviceListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

type peerKeyCtx struct{}

// connPeer puts the key of the session into the context of each of its requests (http.Server.ConnContext).
func connPeer(ctx context.Context, c net.Conn) context.Context {
	if d, ok := c.(*deviceConn); ok {
		return context.WithValue(ctx, peerKeyCtx{}, hex.EncodeToString(d.peer))
	}
	return ctx
}

// peerOf is the 64-hex key of the peer behind r, or "" when there is none (then every check refuses).
func peerOf(r *http.Request) string {
	s, _ := r.Context().Value(peerKeyCtx{}).(string)
	return s
}

// Peer is a provider: its key and where it is. Addr is host:port, or "relay".
type Peer struct {
	Key  ed25519.PublicKey
	Addr string
}

// ParsePeer reads "<64 hex key>@host:port" or "<64 hex key>@relay".
func ParsePeer(s string) (Peer, error) {
	bad := errors.New(`a provider is written as KEY@host:port or KEY@relay`)
	k, addr, ok := strings.Cut(s, "@")
	b, err := hex.DecodeString(k)
	if !ok || err != nil || len(b) != ed25519.PublicKeySize || strings.ToLower(k) != k {
		return Peer{}, bad
	}
	if addr != viaRelay {
		host, port, err := net.SplitHostPort(addr)
		n, perr := strconv.Atoi(port)
		if err != nil || perr != nil || host == "" || n < 1 || n > 65535 || strings.ContainsAny(host, "/@ \t\r\n") {
			return Peer{}, bad
		}
	}
	return Peer{b, addr}, nil
}

// String is the form ParsePeer reads.
func (p Peer) String() string { return p.KeyHex() + "@" + p.Addr }

// KeyHex is the provider's key as 64 hex characters.
func (p Peer) KeyHex() string { return hex.EncodeToString(p.Key) }

// Connector makes sessions to providers with one device key. Reach may be nil when no provider is behind a relay.
type Connector struct {
	Key   ed25519.PrivateKey
	Reach *reach.Dialer
}

func (d Connector) dial(ctx context.Context, p Peer) (net.Conn, error) {
	cfg, err := reach.DeviceClientTLS(d.Key, peerALPN, p.Key)
	if err != nil {
		return nil, err
	}
	var raw net.Conn
	if p.Addr == viaRelay {
		if d.Reach == nil {
			return nil, errors.New("this provider is behind a relay, and no relay is set")
		}
		raw, err = d.Reach.DialGateway(ctx, reach.GatewayIDOf(p.Key), RelayPort)
	} else {
		raw, err = (&net.Dialer{Timeout: handshakeWait}).DialContext(ctx, "tcp", p.Addr)
	}
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, handshakeWait)
	defer cancel()
	if err := c.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}
