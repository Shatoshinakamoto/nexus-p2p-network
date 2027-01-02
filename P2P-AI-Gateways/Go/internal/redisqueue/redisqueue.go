// =============================================================================
// File: P2P-AI-Gateways/Go/internal/redisqueue/redisqueue.go
// Purpose: PRC-E-03 pure-code contract for Redis-only, home-less queues and
//          event streams covering both chat and non-chat job kinds (embed,
//          workspace_tool, sandbox_run, web_tool, model_op) with HMAC-SHA256
//          sealing, TTL/skew enforcement, and gap-free monotonic event cursors.
//          Live Redis container verification and gateway non-chat wiring
//          remain (PC).
//
// Capability contract:
//   - needs: Go standard library only (crypto/hmac, crypto/sha256, encoding/hex,
//            errors, fmt, strconv, strings, time)
//   - fails: ErrInvalidPolicy, ErrInvalidMode, ErrInvalidKind,
//            ErrInvalidEnvelope, ErrEnvelopeExpired, ErrBadMAC, ErrQueueFull,
//            ErrSeqGap, ErrSeqOverflow, ErrKeySize
//   - provide: Mode, ModeLocal, ModeRelay, ModeRedisOnlyHomeless, JobKind,
//              KindChat, KindEmbed, KindWorkspaceTool, KindSandboxRun,
//              KindWebTool, KindModelOp, QueuePolicy, DefaultQueuePolicy,
//              ValidatePolicy, CheckQueueAdmission, Envelope,
//              CanonicalEnvelopeBytes, SealEnvelope, OpenEnvelope,
//              SeqTracker, SeqAction, SeqAccept, SeqDuplicate
//
// Security:
//   - CWE-345 / NIST SC-8: domain-separated HMAC-SHA256 with constant-time
//     hmac.Equal over netstring-framed canonical bytes binding purpose, kind,
//     job, command, peer, dispatcher, seq, timestamps, and payload.
//   - CWE-294: TTL/clock-skew checks and monotonic duplicate-ignoring sequence
//     tracker prevent replay, duplication, and dropped/reordered events.
//   - CWE-400 / CWE-770: strict queue-depth, payload-size, TTL, and sequence
//     ceilings with closed mode and job-kind allow-lists.
//   - gosec G115 safe: netstring framing uses strconv.Itoa and strconv.FormatInt
//     / strconv.FormatUint with zero int-to-unsigned casts.
// =============================================================================

package redisqueue

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Mode selects how node command queues and event streams are backed.
type Mode string

const (
	// ModeLocal keeps queues and events inside one home replica's memory.
	ModeLocal Mode = "local"
	// ModeRelay relays chat through a node's home replica over Redis.
	ModeRelay Mode = "relay"
	// ModeRedisOnlyHomeless stores queues and events for all allowed job kinds
	// purely in Redis with no home replica requirement (PRC-E-03).
	ModeRedisOnlyHomeless Mode = "redis_only_homeless"
)

// JobKind is the closed allow-list of queueable job types.
type JobKind string

const (
	KindChat          JobKind = "chat"
	KindEmbed         JobKind = "embed"
	KindWorkspaceTool JobKind = "workspace_tool"
	KindSandboxRun    JobKind = "sandbox_run"
	KindWebTool       JobKind = "web_tool"
	KindModelOp       JobKind = "model_op"

	// EnvelopeVersion is the current canonical wire version.
	EnvelopeVersion = 1
	// MinKeyBytes is the minimum HMAC key size (256-bit security).
	MinKeyBytes = 32
	// MaxIDBytes bounds job, command, peer, and dispatcher identifiers.
	MaxIDBytes = 128
	// DefaultMaxQueueDepth caps queued envelopes per peer (CWE-770).
	DefaultMaxQueueDepth = 1024
	// DefaultMaxPayloadBytes caps one envelope payload (64 KiB).
	DefaultMaxPayloadBytes = 64 * 1024
	// HardMaxPayloadBytes is the upper bound configurable via QueuePolicy (1 MiB).
	HardMaxPayloadBytes = 1 << 20
	// DefaultMaxTTL bounds envelope lifetime.
	DefaultMaxTTL = 5 * time.Minute
	// HardMaxTTL is the maximum configurable envelope lifetime.
	HardMaxTTL = 30 * time.Minute
	// DefaultMaxClockSkew bounds acceptable IssuedAt skew.
	DefaultMaxClockSkew = 30 * time.Second
	// HardMaxClockSkew is the maximum configurable clock skew allowance.
	HardMaxClockSkew = 5 * time.Minute
	// DefaultMaxEventSeq caps accepted sequence numbers per stream.
	DefaultMaxEventSeq uint64 = 1 << 20

	envelopeDomainTag = "P2PGPU-REDISQUEUE-ENV-V1"
)

var (
	// ErrInvalidPolicy indicates out-of-range queue policy settings.
	ErrInvalidPolicy = errors.New("redisqueue: invalid queue policy")
	// ErrInvalidMode indicates an unknown queue mode.
	ErrInvalidMode = errors.New("redisqueue: invalid queue mode")
	// ErrInvalidKind indicates a job kind outside the closed allow-list or unsupported by mode.
	ErrInvalidKind = errors.New("redisqueue: unsupported job kind for mode")
	// ErrInvalidEnvelope indicates malformed envelope identifiers, payload, or version.
	ErrInvalidEnvelope = errors.New("redisqueue: invalid envelope")
	// ErrEnvelopeExpired indicates expired, future-dated, or excessive-TTL envelope.
	ErrEnvelopeExpired = errors.New("redisqueue: envelope expired or skew exceeded")
	// ErrBadMAC indicates missing or invalid HMAC-SHA256 authentication tag.
	ErrBadMAC = errors.New("redisqueue: invalid envelope authentication tag")
	// ErrQueueFull indicates the target queue reached MaxDepth.
	ErrQueueFull = errors.New("redisqueue: queue depth cap reached")
	// ErrSeqGap indicates an out-of-order or skipped event sequence number.
	ErrSeqGap = errors.New("redisqueue: event sequence gap detected")
	// ErrSeqOverflow indicates the event sequence exceeded MaxSeq.
	ErrSeqOverflow = errors.New("redisqueue: event sequence exceeded cap")
	// ErrKeySize indicates an HMAC key shorter than MinKeyBytes.
	ErrKeySize = errors.New("redisqueue: hmac key too short")
)

var validKinds = map[JobKind]struct{}{
	KindChat:          {},
	KindEmbed:         {},
	KindWorkspaceTool: {},
	KindSandboxRun:    {},
	KindWebTool:       {},
	KindModelOp:       {},
}

// QueuePolicy bounds Redis-only queue admission and envelope lifetimes.
type QueuePolicy struct {
	Mode            Mode
	MaxDepth        int
	MaxPayloadBytes int
	MaxTTL          time.Duration
	MaxClockSkew    time.Duration
	MaxEventSeq     uint64
}

// DefaultQueuePolicy returns safe defaults matching the home-less chat design
// extended to all closed job kinds under ModeRedisOnlyHomeless.
func DefaultQueuePolicy(mode Mode) QueuePolicy {
	return QueuePolicy{
		Mode:            mode,
		MaxDepth:        DefaultMaxQueueDepth,
		MaxPayloadBytes: DefaultMaxPayloadBytes,
		MaxTTL:          DefaultMaxTTL,
		MaxClockSkew:    DefaultMaxClockSkew,
		MaxEventSeq:     DefaultMaxEventSeq,
	}
}

// ValidatePolicy verifies mode and all resource/lifetime ceilings.
func ValidatePolicy(p QueuePolicy) error {
	switch p.Mode {
	case ModeLocal, ModeRelay, ModeRedisOnlyHomeless:
	default:
		return fmt.Errorf("%w: %q", ErrInvalidMode, p.Mode)
	}
	if p.MaxDepth < 1 || p.MaxDepth > 65536 {
		return fmt.Errorf("%w: MaxDepth out of range", ErrInvalidPolicy)
	}
	if p.MaxPayloadBytes < 1 || p.MaxPayloadBytes > HardMaxPayloadBytes {
		return fmt.Errorf("%w: MaxPayloadBytes out of range", ErrInvalidPolicy)
	}
	if p.MaxTTL <= 0 || p.MaxTTL > HardMaxTTL {
		return fmt.Errorf("%w: MaxTTL out of range", ErrInvalidPolicy)
	}
	if p.MaxClockSkew < 0 || p.MaxClockSkew > HardMaxClockSkew {
		return fmt.Errorf("%w: MaxClockSkew out of range", ErrInvalidPolicy)
	}
	if p.MaxEventSeq == 0 || p.MaxEventSeq > DefaultMaxEventSeq {
		return fmt.Errorf("%w: MaxEventSeq out of range", ErrInvalidPolicy)
	}
	return nil
}

// KindAllowed reports whether kind may use a home-less Redis queue in mode.
// Only ModeRedisOnlyHomeless admits non-chat kinds (PRC-E-03).
func KindAllowed(mode Mode, kind JobKind) bool {
	if _, ok := validKinds[kind]; !ok {
		return false
	}
	switch mode {
	case ModeRedisOnlyHomeless:
		return true
	case ModeRelay, ModeLocal:
		return kind == KindChat
	default:
		return false
	}
}

// CheckQueueAdmission verifies that mode supports kind and currentDepth < MaxDepth.
func CheckQueueAdmission(p QueuePolicy, kind JobKind, currentDepth int) error {
	if err := ValidatePolicy(p); err != nil {
		return err
	}
	if !KindAllowed(p.Mode, kind) {
		return fmt.Errorf("%w: mode=%s kind=%s", ErrInvalidKind, p.Mode, kind)
	}
	if currentDepth < 0 {
		return fmt.Errorf("%w: negative queue depth", ErrInvalidPolicy)
	}
	if currentDepth >= p.MaxDepth {
		return fmt.Errorf("%w: depth=%d cap=%d", ErrQueueFull, currentDepth, p.MaxDepth)
	}
	return nil
}

// Envelope represents one signed queue command or event record in Redis.
type Envelope struct {
	Version       int
	Purpose       string // "cmd" or "ev"
	JobID         string
	CommandID     string
	PeerID        string
	DispatcherID  string
	Kind          JobKind
	Seq           uint64
	IssuedAtUnix  int64
	ExpiresAtUnix int64
	Payload       string
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func validateEnvelopeShape(env Envelope, p QueuePolicy) error {
	if err := ValidatePolicy(p); err != nil {
		return err
	}
	if env.Version != EnvelopeVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrInvalidEnvelope, env.Version)
	}
	if env.Purpose != "cmd" && env.Purpose != "ev" {
		return fmt.Errorf("%w: purpose must be cmd or ev", ErrInvalidEnvelope)
	}
	if !validID(env.JobID) || !validID(env.CommandID) || !validID(env.PeerID) || !validID(env.DispatcherID) {
		return fmt.Errorf("%w: invalid identifier", ErrInvalidEnvelope)
	}
	if !KindAllowed(p.Mode, env.Kind) {
		return fmt.Errorf("%w: mode=%s kind=%s", ErrInvalidKind, p.Mode, env.Kind)
	}
	if env.Seq > p.MaxEventSeq {
		return fmt.Errorf("%w: seq=%d cap=%d", ErrSeqOverflow, env.Seq, p.MaxEventSeq)
	}
	if len(env.Payload) > p.MaxPayloadBytes {
		return fmt.Errorf("%w: payload exceeds %d bytes", ErrInvalidEnvelope, p.MaxPayloadBytes)
	}
	if env.IssuedAtUnix <= 0 || env.ExpiresAtUnix <= env.IssuedAtUnix {
		return ErrEnvelopeExpired
	}
	return nil
}

func writeNetstring(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(len(s)))
	b.WriteByte(':')
	b.WriteString(s)
	b.WriteByte(',')
}

// CanonicalEnvelopeBytes encodes all authenticated fields using netstring
// framing so no field boundary ambiguity or integer-width cast can occur.
func CanonicalEnvelopeBytes(env Envelope, p QueuePolicy) ([]byte, error) {
	if err := validateEnvelopeShape(env, p); err != nil {
		return nil, err
	}
	var b strings.Builder
	writeNetstring(&b, envelopeDomainTag)
	writeNetstring(&b, strconv.Itoa(env.Version))
	writeNetstring(&b, env.Purpose)
	writeNetstring(&b, env.JobID)
	writeNetstring(&b, env.CommandID)
	writeNetstring(&b, env.PeerID)
	writeNetstring(&b, env.DispatcherID)
	writeNetstring(&b, string(env.Kind))
	writeNetstring(&b, strconv.FormatUint(env.Seq, 10))
	writeNetstring(&b, strconv.FormatInt(env.IssuedAtUnix, 10))
	writeNetstring(&b, strconv.FormatInt(env.ExpiresAtUnix, 10))
	writeNetstring(&b, env.Payload)
	return []byte(b.String()), nil
}

func computeMAC(key, data []byte) ([]byte, error) {
	if len(key) < MinKeyBytes {
		return nil, ErrKeySize
	}
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

// SealEnvelope validates env against policy and returns its lowercase hex HMAC-SHA256 tag.
func SealEnvelope(key []byte, env Envelope, p QueuePolicy) (string, error) {
	canonical, err := CanonicalEnvelopeBytes(env, p)
	if err != nil {
		return "", err
	}
	mac, err := computeMAC(key, canonical)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(mac), nil
}

// OpenEnvelope validates structure, expected peer/dispatcher binding, TTL/skew,
// and verifies the HMAC-SHA256 tag in constant time (CWE-345 / CWE-639).
func OpenEnvelope(key []byte, env Envelope, macHex, expectPeer, expectDispatcher string, p QueuePolicy, now time.Time) error {
	if len(macHex) != sha256.Size*2 {
		return ErrBadMAC
	}
	gotMAC, err := hex.DecodeString(macHex)
	if err != nil {
		return ErrBadMAC
	}
	if expectPeer != "" && env.PeerID != expectPeer {
		return fmt.Errorf("%w: peer mismatch", ErrBadMAC)
	}
	if expectDispatcher != "" && env.DispatcherID != expectDispatcher {
		return fmt.Errorf("%w: dispatcher mismatch", ErrBadMAC)
	}
	canonical, err := CanonicalEnvelopeBytes(env, p)
	if err != nil {
		return err
	}
	wantMAC, err := computeMAC(key, canonical)
	if err != nil {
		return err
	}
	if !hmac.Equal(gotMAC, wantMAC) {
		return ErrBadMAC
	}

	nowUTC := now.UTC()
	issued := time.Unix(env.IssuedAtUnix, 0).UTC()
	expires := time.Unix(env.ExpiresAtUnix, 0).UTC()
	if expires.Sub(issued) <= 0 || expires.Sub(issued) > p.MaxTTL {
		return ErrEnvelopeExpired
	}
	if issued.After(nowUTC.Add(p.MaxClockSkew)) || !expires.After(nowUTC) {
		return ErrEnvelopeExpired
	}
	return nil
}

// SeqAction reports whether an event sequence was accepted or safely deduplicated.
type SeqAction int

const (
	// SeqAccept means seq advanced the cursor by exactly 1.
	SeqAccept SeqAction = iota
	// SeqDuplicate means seq was already processed during failover replay.
	SeqDuplicate
)

// SeqTracker enforces gap-free, duplicate-ignoring event ordering for home-less
// jobs surviving replica crashes.
type SeqTracker struct {
	maxSeq  uint64
	started bool
	last    uint64
}

// NewSeqTracker creates a bounded monotonic event tracker.
func NewSeqTracker(maxSeq uint64) (*SeqTracker, error) {
	if maxSeq == 0 || maxSeq > DefaultMaxEventSeq {
		return nil, fmt.Errorf("%w: maxSeq out of range", ErrInvalidPolicy)
	}
	return &SeqTracker{maxSeq: maxSeq}, nil
}

// Observe accepts seq == 0 (first event) or seq == last+1, ignores seq <= last
// as a safe failover duplicate, and rejects any gap > last+1.
func (t *SeqTracker) Observe(seq uint64) (SeqAction, error) {
	if t == nil {
		return SeqAccept, ErrInvalidPolicy
	}
	if seq > t.maxSeq {
		return SeqAccept, ErrSeqOverflow
	}
	if !t.started {
		if seq != 0 {
			return SeqAccept, fmt.Errorf("%w: first seq must be 0, got %d", ErrSeqGap, seq)
		}
		t.started = true
		t.last = 0
		return SeqAccept, nil
	}
	if seq <= t.last {
		return SeqDuplicate, nil
	}
	if seq != t.last+1 {
		return SeqAccept, fmt.Errorf("%w: expected %d, got %d", ErrSeqGap, t.last+1, seq)
	}
	t.last = seq
	return SeqAccept, nil
}
