// =============================================================================
// File: P2P-AI-Gateways/Go/internal/peerhello/handshake.go
// Purpose: Ed25519 PeerIdentity + HELLO/CHALLENGE/RESPONSE mutual handshake
//          verifier (P2P-AI-Distributed/CPP/docs/TODO.md:6).
// Security:
//   - CWE-347 (signature verification): verifies Ed25519 over domain-separated
//     netstring transcript ("P2P-AI-HELLO-V1\x00"), avoiding gosec G115 casts.
//   - CWE-294 (replay): single-use CSPRNG 32-byte nonces consumed on verify.
//   - CWE-330: uses crypto/rand exclusively.
//   - CWE-20 / CWE-400: enforces version bounds, key length, timestamp skew
//     window (MaxClockSkew = 60s), and bounded seen-nonce map.
// =============================================================================

package peerhello

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

const (
	domainPrefix = "P2P-AI-HELLO-V1\x00"
	// MaxClockSkew limits acceptable timestamp drift between peers.
	MaxClockSkew = 60 * time.Second
	// MaxReplayEntries bounds the single-use nonce cache (CWE-400).
	MaxReplayEntries = 4096
)

var (
	// ErrInvalidIdentity is returned for malformed peer IDs or public keys.
	ErrInvalidIdentity = errors.New("peerhello: invalid peer identity")
	// ErrInvalidChallenge is returned for expired, unknown, or replayed nonces.
	ErrInvalidChallenge = errors.New("peerhello: invalid or replayed challenge")
	// ErrBadSignature is returned when Ed25519 verification fails.
	ErrBadSignature = errors.New("peerhello: invalid handshake signature")
)

// PeerIdentity binds a peer's public key to its derived peer identifier.
type PeerIdentity struct {
	PeerID    string
	PublicKey ed25519.PublicKey
}

// DerivePeerID returns "peer-" + first 24 hex chars of SHA-256(publicKey).
func DerivePeerID(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", ErrInvalidIdentity
	}
	sum := sha256.Sum256(pub)
	return "peer-" + hex.EncodeToString(sum[:12]), nil
}

// Challenge is sent by the verifier to prove live key possession.
type Challenge struct {
	NonceHex    string
	IssuedAtSec int64
	ExpiresAt   time.Time
}

// Response is returned by the peer answering a Challenge.
type Response struct {
	Identity     PeerIdentity
	ProtocolVer  int
	NonceHex     string
	IssuedAtSec  int64
	SignatureHex string
}

// Transcript builds the unambiguous domain-separated netstring message signed by the peer.
func Transcript(peerID string, protocolVer int, nonceHex string, issuedAtSec int64) []byte {
	var buf []byte
	buf = append(buf, domainPrefix...)
	for _, field := range []string{peerID, strconv.Itoa(protocolVer), nonceHex, strconv.FormatInt(issuedAtSec, 10)} {
		buf = strconv.AppendInt(buf, int64(len(field)), 10)
		buf = append(buf, ':')
		buf = append(buf, field...)
		buf = append(buf, ',')
	}
	return buf
}

// SignResponse signs a challenge response with the peer's Ed25519 private key.
func SignResponse(priv ed25519.PrivateKey, protocolVer int, ch Challenge) (Response, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Response{}, ErrInvalidIdentity
	}
	pub := priv.Public().(ed25519.PublicKey)
	id, err := DerivePeerID(pub)
	if err != nil {
		return Response{}, err
	}
	msg := Transcript(id, protocolVer, ch.NonceHex, ch.IssuedAtSec)
	sig := ed25519.Sign(priv, msg)
	return Response{
		Identity:     PeerIdentity{PeerID: id, PublicKey: append(ed25519.PublicKey(nil), pub...)},
		ProtocolVer:  protocolVer,
		NonceHex:     ch.NonceHex,
		IssuedAtSec:  ch.IssuedAtSec,
		SignatureHex: hex.EncodeToString(sig),
	}, nil
}

// Verifier issues single-use CSPRNG challenges and verifies peer responses.
type Verifier struct {
	mu      sync.Mutex
	pending map[string]Challenge
	minVer  int
	maxVer  int
}

// NewVerifier returns a handshake verifier accepting protocol versions [minVer, maxVer].
func NewVerifier(minVer, maxVer int) *Verifier {
	return &Verifier{
		pending: make(map[string]Challenge),
		minVer:  minVer,
		maxVer:  maxVer,
	}
}

// Issue creates and records a single-use 32-byte CSPRNG challenge.
func (v *Verifier) Issue(now time.Time) (Challenge, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Challenge{}, fmt.Errorf("peerhello: challenge nonce: %w", err)
	}
	ch := Challenge{
		NonceHex:    hex.EncodeToString(raw[:]),
		IssuedAtSec: now.Unix(),
		ExpiresAt:   now.Add(MaxClockSkew),
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, old := range v.pending {
		if now.After(old.ExpiresAt) {
			delete(v.pending, k)
		}
	}
	if len(v.pending) >= MaxReplayEntries {
		return Challenge{}, fmt.Errorf("%w: pending challenge cap reached", ErrInvalidChallenge)
	}
	v.pending[ch.NonceHex] = ch
	return ch, nil
}

// Verify checks challenge existence, expiry, single-use consumption, peer ID binding, and Ed25519 signature.
func (v *Verifier) Verify(resp Response, now time.Time) error {
	if resp.ProtocolVer < v.minVer || resp.ProtocolVer > v.maxVer {
		return fmt.Errorf("%w: protocol version out of range", ErrInvalidChallenge)
	}
	expectedID, err := DerivePeerID(resp.Identity.PublicKey)
	if err != nil || expectedID != resp.Identity.PeerID {
		return ErrInvalidIdentity
	}
	sig, err := hex.DecodeString(resp.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}

	v.mu.Lock()
	ch, ok := v.pending[resp.NonceHex]
	if ok {
		delete(v.pending, resp.NonceHex)
	}
	v.mu.Unlock()
	if !ok || now.After(ch.ExpiresAt) || ch.IssuedAtSec != resp.IssuedAtSec {
		return ErrInvalidChallenge
	}
	skew := now.Unix() - resp.IssuedAtSec
	if skew < 0 {
		skew = -skew
	}
	if time.Duration(skew)*time.Second > MaxClockSkew {
		return ErrInvalidChallenge
	}

	msg := Transcript(resp.Identity.PeerID, resp.ProtocolVer, resp.NonceHex, resp.IssuedAtSec)
	if !ed25519.Verify(resp.Identity.PublicKey, msg, sig) {
		return ErrBadSignature
	}
	return nil
}
