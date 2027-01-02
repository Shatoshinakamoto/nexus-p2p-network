// =============================================================================
// File: P2P-AI-Gateways/Go/internal/protohello/protohello.go
// Purpose: Go-side protocol version-range negotiation, PeerIdentity
//          HELLO/CHALLENGE nonce/replay/expiry validator, token-streaming event
//          schema validator, and worker resource-policy schema validator
//          (CPP/docs/TODO.md:5/6/14).
//
// Capability contract:
//   - needs: Go standard library only (bytes, crypto/ed25519, crypto/rand,
//            crypto/sha256, encoding/binary, encoding/hex, encoding/json,
//            errors, fmt, io, sort, strings, sync, time, unicode/utf8)
//   - fails: ErrInvalidRange, ErrIncompatibleVersion, ErrInvalidIdentity,
//            ErrInvalidHello, ErrInvalidChallenge, ErrReplayedNonce,
//            ErrChallengeExpired, ErrBadSignature, ErrCacheFull,
//            ErrInvalidStreamEvent, ErrOutOfOrderSeq, ErrInvalidResourcePolicy
//   - provide: VersionRange, NegotiatedProtocol, NegotiateVersionRange,
//              PeerIdentity, DerivePeerID, HelloMessage, Challenge,
//              ChallengeResponse, CanonicalChallengeBytes, SignChallengeResponse,
//              HandshakeValidator, NewHandshakeValidator,
//              StreamEventKind, TokenStreamEvent, DecodeTokenStreamEvent,
//              ValidateTokenStreamEvent, ResourcePolicy, DecodeResourcePolicy,
//              ValidateResourcePolicy
//
// Security:
//   - CWE-757: anti-downgrade negotiation picks the highest mutual version
//     at or above local MinFloor and intersects only allow-listed features.
//   - CWE-294 / CWE-330 / CWE-347: CSPRNG 32-byte nonces from crypto/rand,
//     bounded pending+consumed replay caches, expiry and clock-skew bounds,
//     and domain-separated length-prefixed Ed25519 verification.
//   - CWE-20 / CWE-400: strict closed event kind allow-list, DisallowUnknownFields
//     JSON decoding with frame byte caps, valid UTF-8, monotonic sequence checks,
//     and bounded VRAM/RAM/CPU/concurrency/wall-time resource limits.
// =============================================================================

package protohello

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// MaxFeatures bounds capability feature slices per HELLO or range.
	MaxFeatures = 32
	// MaxFeatureBytes bounds each feature identifier.
	MaxFeatureBytes = 64
	// MaxIDBytes bounds session and peer identifiers.
	MaxIDBytes = 128
	// NonceBytes is the CSPRNG challenge nonce length (256 bits).
	NonceBytes = 32
	// NonceHexLen is the hex-encoded length of a challenge nonce.
	NonceHexLen = NonceBytes * 2
	// DefaultChallengeTTL bounds live challenge lifetime.
	DefaultChallengeTTL = 60 * time.Second
	// MaxAllowedChallengeTTL is the hard ceiling on challenge TTL.
	MaxAllowedChallengeTTL = 5 * time.Minute
	// DefaultMaxClockSkew bounds acceptable HELLO/response timestamp drift.
	DefaultMaxClockSkew = 60 * time.Second
	// MaxReplayEntries bounds pending and consumed nonce maps (CWE-400).
	MaxReplayEntries = 4096

	// MaxFrameBytes caps serialized JSON event/policy payloads.
	MaxFrameBytes = 128 << 10
	// MaxTokenDeltaBytes caps one streamed token delta (64 KiB).
	MaxTokenDeltaBytes = 64 << 10
	// MaxErrorCodeBytes caps error codes in error events.
	MaxErrorCodeBytes = 64

	// MaxVRAMMB caps declared worker VRAM (1 TiB).
	MaxVRAMMB int64 = 1 << 20
	// MaxRAMMB caps declared worker RAM (2 TiB).
	MaxRAMMB int64 = 2 << 20
	// MaxConcurrency caps simultaneous worker sessions.
	MaxConcurrency = 128
	// MaxWallSeconds caps one worker stage runtime (24 h).
	MaxWallSeconds = 86400

	challengeDomainTag = "P2PGPU-PROTOHELLO-CHALLENGE-V1\x00"
)

var (
	// ErrInvalidRange indicates malformed or oversized version-range parameters.
	ErrInvalidRange = errors.New("protohello: invalid protocol version range")
	// ErrIncompatibleVersion indicates disjoint ranges or floor violation.
	ErrIncompatibleVersion = errors.New("protohello: incompatible protocol version")
	// ErrInvalidIdentity indicates malformed peer ID or public key binding.
	ErrInvalidIdentity = errors.New("protohello: invalid peer identity")
	// ErrInvalidHello indicates malformed HELLO fields or stale timestamp.
	ErrInvalidHello = errors.New("protohello: invalid hello message")
	// ErrInvalidChallenge indicates unknown, malformed, or mismatched nonce.
	ErrInvalidChallenge = errors.New("protohello: invalid challenge")
	// ErrReplayedNonce indicates a previously consumed nonce was re-presented.
	ErrReplayedNonce = errors.New("protohello: replayed challenge nonce")
	// ErrChallengeExpired indicates challenge expiry or clock-skew violation.
	ErrChallengeExpired = errors.New("protohello: challenge expired or skew exceeded")
	// ErrBadSignature indicates missing, malformed, or invalid Ed25519 signature.
	ErrBadSignature = errors.New("protohello: invalid handshake signature")
	// ErrCacheFull indicates the bounded nonce cache reached capacity.
	ErrCacheFull = errors.New("protohello: nonce cache capacity reached")
	// ErrInvalidStreamEvent indicates invalid event JSON, kind, UTF-8, or fields.
	ErrInvalidStreamEvent = errors.New("protohello: invalid token stream event")
	// ErrOutOfOrderSeq indicates non-monotonic stream event sequence number.
	ErrOutOfOrderSeq = errors.New("protohello: stream sequence must strictly advance")
	// ErrInvalidResourcePolicy indicates invalid JSON or out-of-range limits.
	ErrInvalidResourcePolicy = errors.New("protohello: invalid resource policy")
)

// VersionRange advertises an inclusive supported protocol version interval.
type VersionRange struct {
	Min      int
	Max      int
	Features []string
}

// NegotiatedProtocol holds the agreed highest mutual version and features.
type NegotiatedProtocol struct {
	Version  int
	Features []string
}

// NegotiateVersionRange chooses the highest mutual protocol version at or above
// minFloor and returns the sorted intersection of allow-listed features.
func NegotiateVersionRange(local, peer VersionRange, minFloor int, allowedFeatures map[string]struct{}) (NegotiatedProtocol, error) {
	if local.Min <= 0 || local.Max < local.Min || peer.Min <= 0 || peer.Max < peer.Min || minFloor < 0 {
		return NegotiatedProtocol{}, ErrInvalidRange
	}
	if len(local.Features) > MaxFeatures || len(peer.Features) > MaxFeatures {
		return NegotiatedProtocol{}, ErrInvalidRange
	}
	low := local.Min
	if peer.Min > low {
		low = peer.Min
	}
	// SECURITY: enforce local anti-downgrade floor (CWE-757).
	if minFloor > low {
		low = minFloor
	}
	high := local.Max
	if peer.Max < high {
		high = peer.Max
	}
	if high < low {
		return NegotiatedProtocol{}, ErrIncompatibleVersion
	}

	localSet, err := normalizeFeatures(local.Features, allowedFeatures)
	if err != nil {
		return NegotiatedProtocol{}, err
	}
	peerSet, err := normalizeFeatures(peer.Features, allowedFeatures)
	if err != nil {
		return NegotiatedProtocol{}, err
	}
	mutual := make([]string, 0, len(localSet))
	for f := range localSet {
		if _, ok := peerSet[f]; ok {
			mutual = append(mutual, f)
		}
	}
	sort.Strings(mutual)
	return NegotiatedProtocol{Version: high, Features: mutual}, nil
}

// PeerIdentity binds an Ed25519 public key to its derived PeerID.
type PeerIdentity struct {
	PeerID    string
	PublicKey ed25519.PublicKey
}

// DerivePeerID computes "peer-" plus the first 24 hex characters of SHA-256(pub).
func DerivePeerID(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", ErrInvalidIdentity
	}
	sum := sha256.Sum256(pub)
	return "peer-" + hex.EncodeToString(sum[:12]), nil
}

// HelloMessage is the initial peer capability announcement.
type HelloMessage struct {
	Identity   PeerIdentity
	Range      VersionRange
	SentAtUnix int64
}

// Challenge carries a single-use CSPRNG nonce issued by the verifier.
type Challenge struct {
	NonceHex    string
	IssuedAtSec int64
	ExpiresAt   time.Time
	PeerID      string
	Version     int
}

// ChallengeResponse proves live possession of the peer's Ed25519 private key.
type ChallengeResponse struct {
	Identity     PeerIdentity
	ProtocolVer  int
	NonceHex     string
	IssuedAtSec  int64
	SignatureHex string
}

// CanonicalChallengeBytes builds a domain-separated, length-prefixed transcript.
func CanonicalChallengeBytes(peerID string, protocolVer int, nonceHex string, issuedAtSec int64) ([]byte, error) {
	if !validID(peerID) || protocolVer <= 0 || !validNonceHex(nonceHex) || issuedAtSec <= 0 {
		return nil, ErrInvalidChallenge
	}
	var buf bytes.Buffer
	buf.WriteString(challengeDomainTag)
	writeLenStr(&buf, peerID)
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], uint64(protocolVer))
	buf.Write(num[:])
	writeLenStr(&buf, nonceHex)
	binary.BigEndian.PutUint64(num[:], uint64(issuedAtSec))
	buf.Write(num[:])
	return buf.Bytes(), nil
}

// SignChallengeResponse signs a Challenge with priv and returns a ChallengeResponse.
func SignChallengeResponse(priv ed25519.PrivateKey, ch Challenge) (ChallengeResponse, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return ChallengeResponse{}, ErrInvalidIdentity
	}
	pub := priv.Public().(ed25519.PublicKey)
	id, err := DerivePeerID(pub)
	if err != nil {
		return ChallengeResponse{}, err
	}
	msg, err := CanonicalChallengeBytes(id, ch.Version, ch.NonceHex, ch.IssuedAtSec)
	if err != nil {
		return ChallengeResponse{}, err
	}
	sig := ed25519.Sign(priv, msg)
	return ChallengeResponse{
		Identity:     PeerIdentity{PeerID: id, PublicKey: append(ed25519.PublicKey(nil), pub...)},
		ProtocolVer:  ch.Version,
		NonceHex:     ch.NonceHex,
		IssuedAtSec:  ch.IssuedAtSec,
		SignatureHex: hex.EncodeToString(sig),
	}, nil
}

// HandshakeValidator validates HELLO messages, issues single-use CSPRNG
// challenges, and rejects expired or replayed nonces within bounded caches.
type HandshakeValidator struct {
	mu              sync.Mutex
	localRange      VersionRange
	minFloor        int
	allowedFeatures map[string]struct{}
	ttl             time.Duration
	maxSkew         time.Duration
	pending         map[string]Challenge
	consumed        map[string]time.Time
}

// NewHandshakeValidator creates a bounded HELLO/CHALLENGE validator.
func NewHandshakeValidator(local VersionRange, minFloor int, allowedFeatures map[string]struct{}, ttl, maxSkew time.Duration) (*HandshakeValidator, error) {
	if local.Min <= 0 || local.Max < local.Min || minFloor < 0 || len(local.Features) > MaxFeatures {
		return nil, ErrInvalidRange
	}
	if ttl == 0 {
		ttl = DefaultChallengeTTL
	}
	if ttl <= 0 || ttl > MaxAllowedChallengeTTL {
		return nil, ErrInvalidRange
	}
	if maxSkew == 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if maxSkew <= 0 || maxSkew > MaxAllowedChallengeTTL {
		return nil, ErrInvalidRange
	}
	allowedCopy := make(map[string]struct{}, len(allowedFeatures))
	for k := range allowedFeatures {
		norm := strings.ToLower(strings.TrimSpace(k))
		if norm != "" {
			allowedCopy[norm] = struct{}{}
		}
	}
	return &HandshakeValidator{
		localRange:      local,
		minFloor:        minFloor,
		allowedFeatures: allowedCopy,
		ttl:             ttl,
		maxSkew:         maxSkew,
		pending:         make(map[string]Challenge),
		consumed:        make(map[string]time.Time),
	}, nil
}

// AcceptHello validates a peer's HELLO identity, clock skew, and version range,
// then issues a bound single-use CSPRNG Challenge.
func (h *HandshakeValidator) AcceptHello(hello HelloMessage, now time.Time) (Challenge, NegotiatedProtocol, error) {
	if h == nil {
		return Challenge{}, NegotiatedProtocol{}, ErrInvalidHello
	}
	expectedID, err := DerivePeerID(hello.Identity.PublicKey)
	if err != nil || expectedID != hello.Identity.PeerID {
		return Challenge{}, NegotiatedProtocol{}, ErrInvalidIdentity
	}
	if hello.SentAtUnix <= 0 {
		return Challenge{}, NegotiatedProtocol{}, ErrInvalidHello
	}
	sent := time.Unix(hello.SentAtUnix, 0).UTC()
	nowUTC := now.UTC()
	if sent.After(nowUTC.Add(h.maxSkew)) || nowUTC.Sub(sent) > h.maxSkew {
		return Challenge{}, NegotiatedProtocol{}, ErrChallengeExpired
	}

	neg, err := NegotiateVersionRange(h.localRange, hello.Range, h.minFloor, h.allowedFeatures)
	if err != nil {
		return Challenge{}, NegotiatedProtocol{}, err
	}

	var raw [NonceBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Challenge{}, NegotiatedProtocol{}, fmt.Errorf("protohello: entropy error: %w", err)
	}
	ch := Challenge{
		NonceHex:    hex.EncodeToString(raw[:]),
		IssuedAtSec: nowUTC.Unix(),
		ExpiresAt:   nowUTC.Add(h.ttl),
		PeerID:      expectedID,
		Version:     neg.Version,
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneLocked(nowUTC)
	if len(h.pending) >= MaxReplayEntries {
		return Challenge{}, NegotiatedProtocol{}, ErrCacheFull
	}
	h.pending[ch.NonceHex] = ch
	return ch, neg, nil
}

// VerifyResponse validates identity binding, single-use nonce consumption,
// replay rejection, expiry/skew bounds, and Ed25519 signature.
func (h *HandshakeValidator) VerifyResponse(resp ChallengeResponse, now time.Time) error {
	if h == nil {
		return ErrInvalidChallenge
	}
	expectedID, err := DerivePeerID(resp.Identity.PublicKey)
	if err != nil || expectedID != resp.Identity.PeerID {
		return ErrInvalidIdentity
	}
	if !validNonceHex(resp.NonceHex) {
		return ErrInvalidChallenge
	}
	sig, err := hex.DecodeString(resp.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}

	nowUTC := now.UTC()
	h.mu.Lock()
	h.pruneLocked(nowUTC)
	if _, used := h.consumed[resp.NonceHex]; used {
		h.mu.Unlock()
		return ErrReplayedNonce
	}
	ch, ok := h.pending[resp.NonceHex]
	if !ok {
		h.mu.Unlock()
		return ErrInvalidChallenge
	}
	// Consume immediately so concurrent or subsequent attempts cannot replay.
	delete(h.pending, resp.NonceHex)
	if len(h.consumed) >= MaxReplayEntries {
		h.mu.Unlock()
		return ErrCacheFull
	}
	h.consumed[resp.NonceHex] = ch.ExpiresAt.Add(h.maxSkew)
	h.mu.Unlock()

	if nowUTC.After(ch.ExpiresAt) {
		return ErrChallengeExpired
	}
	if ch.PeerID != resp.Identity.PeerID || ch.Version != resp.ProtocolVer || ch.IssuedAtSec != resp.IssuedAtSec {
		return ErrInvalidChallenge
	}
	issued := time.Unix(resp.IssuedAtSec, 0).UTC()
	if issued.After(nowUTC.Add(h.maxSkew)) || nowUTC.Sub(issued) > h.maxSkew {
		return ErrChallengeExpired
	}
	msg, err := CanonicalChallengeBytes(resp.Identity.PeerID, resp.ProtocolVer, resp.NonceHex, resp.IssuedAtSec)
	if err != nil {
		return err
	}
	if !ed25519.Verify(resp.Identity.PublicKey, msg, sig) {
		return ErrBadSignature
	}
	return nil
}

func (h *HandshakeValidator) pruneLocked(nowUTC time.Time) {
	for k, ch := range h.pending {
		if nowUTC.After(ch.ExpiresAt) {
			delete(h.pending, k)
		}
	}
	for k, retainUntil := range h.consumed {
		if nowUTC.After(retainUntil) {
			delete(h.consumed, k)
		}
	}
}

// StreamEventKind is the closed allow-list of token-streaming event kinds.
type StreamEventKind string

const (
	EventToken     StreamEventKind = "token"
	EventDone      StreamEventKind = "done"
	EventError     StreamEventKind = "error"
	EventCancelled StreamEventKind = "cancelled"
	EventHeartbeat StreamEventKind = "heartbeat"
)

// TokenStreamEvent represents a validated distributed token-stream frame.
type TokenStreamEvent struct {
	SessionID    string          `json:"session_id"`
	Seq          uint64          `json:"seq"`
	Kind         StreamEventKind `json:"kind"`
	Text         string          `json:"text,omitempty"`
	ErrorCode    string          `json:"error_code,omitempty"`
	FinishReason string          `json:"finish_reason,omitempty"`
}

// DecodeTokenStreamEvent strictly decodes JSON (rejecting unknown fields,
// trailing tokens, and oversized frames) and validates the event schema.
func DecodeTokenStreamEvent(raw []byte, hasPrev bool, prevSeq uint64) (TokenStreamEvent, error) {
	if len(raw) == 0 || len(raw) > MaxFrameBytes {
		return TokenStreamEvent{}, ErrInvalidStreamEvent
	}
	var ev TokenStreamEvent
	if err := decodeStrictJSON(raw, &ev); err != nil {
		return TokenStreamEvent{}, ErrInvalidStreamEvent
	}
	if err := ValidateTokenStreamEvent(ev, hasPrev, prevSeq); err != nil {
		return TokenStreamEvent{}, err
	}
	return ev, nil
}

// ValidateTokenStreamEvent enforces closed kinds, valid UTF-8, bounded deltas,
// exclusive fields per kind, and strictly monotonic sequence progression.
func ValidateTokenStreamEvent(ev TokenStreamEvent, hasPrev bool, prevSeq uint64) error {
	if !validID(ev.SessionID) {
		return ErrInvalidStreamEvent
	}
	if hasPrev && ev.Seq <= prevSeq {
		return ErrOutOfOrderSeq
	}
	switch ev.Kind {
	case EventToken:
		if ev.ErrorCode != "" || ev.FinishReason != "" {
			return ErrInvalidStreamEvent
		}
		if len(ev.Text) == 0 || len(ev.Text) > MaxTokenDeltaBytes || !utf8.ValidString(ev.Text) {
			return ErrInvalidStreamEvent
		}
	case EventDone:
		if ev.Text != "" || ev.ErrorCode != "" {
			return ErrInvalidStreamEvent
		}
		if ev.FinishReason != "stop" && ev.FinishReason != "length" {
			return ErrInvalidStreamEvent
		}
	case EventError:
		if ev.Text != "" || ev.FinishReason != "" {
			return ErrInvalidStreamEvent
		}
		if ev.ErrorCode == "" || len(ev.ErrorCode) > MaxErrorCodeBytes || !validCode(ev.ErrorCode) {
			return ErrInvalidStreamEvent
		}
	case EventCancelled, EventHeartbeat:
		if ev.Text != "" || ev.ErrorCode != "" || ev.FinishReason != "" {
			return ErrInvalidStreamEvent
		}
	default:
		return ErrInvalidStreamEvent
	}
	return nil
}

// ResourcePolicy bounds compute resources assigned to a distributed worker.
type ResourcePolicy struct {
	MaxVRAMMB      int64 `json:"max_vram_mb"`
	MaxRAMMB       int64 `json:"max_ram_mb"`
	MaxCPUPercent  int   `json:"max_cpu_percent"`
	MaxConcurrency int   `json:"max_concurrency"`
	MaxWallSeconds int   `json:"max_wall_seconds"`
	AllowNetwork   bool  `json:"allow_network"`
}

// DecodeResourcePolicy strictly decodes JSON and validates resource bounds.
func DecodeResourcePolicy(raw []byte) (ResourcePolicy, error) {
	if len(raw) == 0 || len(raw) > MaxFrameBytes {
		return ResourcePolicy{}, ErrInvalidResourcePolicy
	}
	var p ResourcePolicy
	if err := decodeStrictJSON(raw, &p); err != nil {
		return ResourcePolicy{}, ErrInvalidResourcePolicy
	}
	if err := ValidateResourcePolicy(p); err != nil {
		return ResourcePolicy{}, err
	}
	return p, nil
}

// ValidateResourcePolicy enforces non-zero bounded resource ceilings (CWE-400).
func ValidateResourcePolicy(p ResourcePolicy) error {
	if p.MaxVRAMMB <= 0 || p.MaxVRAMMB > MaxVRAMMB {
		return ErrInvalidResourcePolicy
	}
	if p.MaxRAMMB <= 0 || p.MaxRAMMB > MaxRAMMB {
		return ErrInvalidResourcePolicy
	}
	if p.MaxCPUPercent <= 0 || p.MaxCPUPercent > 100 {
		return ErrInvalidResourcePolicy
	}
	if p.MaxConcurrency <= 0 || p.MaxConcurrency > MaxConcurrency {
		return ErrInvalidResourcePolicy
	}
	if p.MaxWallSeconds <= 0 || p.MaxWallSeconds > MaxWallSeconds {
		return ErrInvalidResourcePolicy
	}
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing json data")
	}
	return nil
}

func normalizeFeatures(raw []string, allowed map[string]struct{}) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(raw))
	for _, f := range raw {
		name := strings.ToLower(strings.TrimSpace(f))
		if name == "" {
			continue
		}
		if len(name) > MaxFeatureBytes || !validCode(name) {
			return nil, ErrInvalidRange
		}
		if len(allowed) > 0 {
			if _, ok := allowed[name]; !ok {
				continue
			}
		}
		out[name] = struct{}{}
	}
	return out, nil
}

func writeLenStr(buf *bytes.Buffer, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	buf.Write(lenBuf[:])
	buf.WriteString(s)
}

func validNonceHex(s string) bool {
	if len(s) != NonceHexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validCode(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}
