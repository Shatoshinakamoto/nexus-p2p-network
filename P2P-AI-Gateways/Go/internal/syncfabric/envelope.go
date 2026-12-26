package syncfabric

// envelope.go — signed delta envelopes. Every state or delta that crosses a machine boundary travels in an Envelope
// signed by its writer's Ed25519 key. The receiver checks the writer is a member, the signature, the size and that
// the sequence number is newer than the last one it accepted from that writer (no replays).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

// MaxPayload bounds one envelope's payload (CWE-400).
const MaxPayload = 1 << 20

// domain separates these signatures from every other use of the same key (CWE-347).
const domain = "P2P-AI-SYNC-V1\n"

// Envelope is a signed, sequenced payload.
type Envelope struct {
	Writer  string `json:"writer"`
	Seq     uint64 `json:"seq"`
	Topic   string `json:"topic"` // e.g. "board/<project>" or "inventory/<shard>"
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
}

// Errors returned by Verifier.Accept.
var (
	ErrUnknownWriter = errors.New("syncfabric: writer is not a member")
	ErrBadSignature  = errors.New("syncfabric: bad signature")
	ErrReplay        = errors.New("syncfabric: sequence number not newer than the last accepted")
	ErrTooLarge      = errors.New("syncfabric: payload too large")
	ErrBadEnvelope   = errors.New("syncfabric: malformed envelope")
)

// signedBytes is the length-prefixed, domain-separated message that is signed.
func signedBytes(e *Envelope) []byte {
	ph := sha256.Sum256(e.Payload)
	buf := make([]byte, 0, len(domain)+8*4+len(e.Writer)+len(e.Topic)+32)
	buf = append(buf, domain...)
	var n [8]byte
	for _, part := range [][]byte{[]byte(e.Writer), []byte(e.Topic)} {
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		buf = append(buf, n[:]...)
		buf = append(buf, part...)
	}
	binary.BigEndian.PutUint64(n[:], e.Seq)
	buf = append(buf, n[:]...)
	return append(buf, ph[:]...)
}

// Seal signs e with priv (sets e.Sig).
func Seal(e *Envelope, priv ed25519.PrivateKey) error {
	if len(e.Payload) > MaxPayload {
		return ErrTooLarge
	}
	if e.Writer == "" || len(e.Writer) > MaxNodeIDLen || len(e.Topic) > 128 || e.Seq == 0 {
		return ErrBadEnvelope
	}
	e.Sig = ed25519.Sign(priv, signedBytes(e))
	return nil
}

// Verifier accepts envelopes from a fixed membership and tracks the last sequence number per writer.
type Verifier struct {
	mu      sync.Mutex
	members map[string]ed25519.PublicKey
	last    map[string]uint64
}

// NewVerifier returns a verifier for members (writer id -> public key). No program uses it yet: the federation boards seal
// their envelopes with Seal and check them with their own membership rules (gateway federation_boards.go).
func NewVerifier(members map[string]ed25519.PublicKey) *Verifier {
	m := make(map[string]ed25519.PublicKey, len(members))
	for k, v := range members {
		m[k] = v
	}
	return &Verifier{members: m, last: map[string]uint64{}}
}

// Accept checks e and, when valid, records its sequence number. The caller merges the payload only on nil.
func (v *Verifier) Accept(e *Envelope) error {
	if e == nil || e.Writer == "" || len(e.Writer) > MaxNodeIDLen || len(e.Topic) > 128 || e.Seq == 0 {
		return ErrBadEnvelope
	}
	if len(e.Payload) > MaxPayload {
		return ErrTooLarge
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	pub, ok := v.members[e.Writer]
	if !ok {
		return ErrUnknownWriter
	}
	if len(e.Sig) != ed25519.SignatureSize || !ed25519.Verify(pub, signedBytes(e), e.Sig) {
		return ErrBadSignature
	}
	if e.Seq <= v.last[e.Writer] {
		return ErrReplay
	}
	v.last[e.Writer] = e.Seq
	return nil
}
