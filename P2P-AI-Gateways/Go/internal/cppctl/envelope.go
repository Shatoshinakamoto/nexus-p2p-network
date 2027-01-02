// Package cppctl defines the bounded, replay-checked gateway control-channel
// envelope contract between the Go gateway and C++ stage workers
// (P2P-AI-Distributed/CPP/docs/TODO.md:29). Pure stdlib (no external gRPC/Protobuf dep).
package cppctl

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

const (
	// Magic identifies a cppctl control frame envelope.
	Magic = "CPPC"
	// Version is the wire contract version.
	Version uint16 = 1
	// MaxFrameBytes bounds control payloads (CWE-400).
	MaxFrameBytes = 64 << 10
	headerBytes   = 4 + 2 + 4
)

// MsgKind enumerates the allow-listed control-channel message types.
type MsgKind string

const (
	KindRegister   MsgKind = "register"
	KindHeartbeat  MsgKind = "heartbeat"
	KindPlanAssign MsgKind = "plan_assign"
	KindCancel     MsgKind = "cancel"
	KindDrain      MsgKind = "drain"
	KindError      MsgKind = "error"
)

var (
	validPeerID = regexp.MustCompile(`^peer-[0-9a-f]{24}$`)
	// ErrInvalid indicates malformed framing, fields, or disallowed kinds.
	ErrInvalid = errors.New("cppctl: invalid control envelope")
	// ErrReplay indicates a non-increasing sequence number for a peer.
	ErrReplay = errors.New("cppctl: replayed or out-of-order sequence")
)

// Envelope is one gateway-to-worker or worker-to-gateway control message.
type Envelope struct {
	Kind      MsgKind `json:"kind"`
	PeerID    string  `json:"peer_id"`
	Seq       uint64  `json:"seq"`
	PlanID    string  `json:"plan_id,omitempty"`
	Detail    string  `json:"detail,omitempty"`
	CreatedMS int64   `json:"created_ms"`
}

// Validate enforces field bounds, allow-listed kinds, and peer-ID shape.
func (e Envelope) Validate() error {
	switch e.Kind {
	case KindRegister, KindHeartbeat, KindPlanAssign, KindCancel, KindDrain, KindError:
	default:
		return ErrInvalid
	}
	if !validPeerID.MatchString(e.PeerID) || e.Seq == 0 || e.CreatedMS <= 0 {
		return ErrInvalid
	}
	if len(e.PlanID) > 128 || len(e.Detail) > 512 {
		return ErrInvalid
	}
	if strings.ContainsAny(e.PlanID, "\r\n\x00") || strings.ContainsAny(e.Detail, "\r\n\x00") {
		return ErrInvalid
	}
	if (e.Kind == KindPlanAssign || e.Kind == KindCancel) && e.PlanID == "" {
		return ErrInvalid
	}
	return nil
}

// Encode serializes a validated Envelope into a length-prefixed wire frame.
func Encode(e Envelope) ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxFrameBytes {
		return nil, ErrInvalid
	}
	out := make([]byte, headerBytes+len(body))
	copy(out[0:4], Magic)
	binary.BigEndian.PutUint16(out[4:6], Version)
	binary.BigEndian.PutUint32(out[6:10], uint32(len(body))) // #nosec G115 -- len(body) <= MaxFrameBytes (65536)
	copy(out[10:], body)
	return out, nil
}

// Decode parses and validates a single framed Envelope with strict JSON decoding.
func Decode(frame []byte) (Envelope, error) {
	if len(frame) < headerBytes || len(frame) > headerBytes+MaxFrameBytes {
		return Envelope{}, ErrInvalid
	}
	if string(frame[0:4]) != Magic {
		return Envelope{}, ErrInvalid
	}
	if binary.BigEndian.Uint16(frame[4:6]) != Version {
		return Envelope{}, ErrInvalid
	}
	rawLen := binary.BigEndian.Uint32(frame[6:10])
	if rawLen == 0 || rawLen > MaxFrameBytes {
		return Envelope{}, ErrInvalid
	}
	bodyLen := int(rawLen)
	if headerBytes+bodyLen != len(frame) {
		return Envelope{}, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(frame[10:]))
	dec.DisallowUnknownFields()
	var e Envelope
	if err := dec.Decode(&e); err != nil {
		return Envelope{}, ErrInvalid
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Envelope{}, ErrInvalid
	}
	if err := e.Validate(); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// SeqTracker enforces strictly increasing per-peer sequence numbers (bounded map).
type SeqTracker struct {
	maxPeers int
	last     map[string]uint64
}

// NewSeqTracker creates a bounded anti-replay tracker for control frames.
func NewSeqTracker(maxPeers int) *SeqTracker {
	if maxPeers <= 0 {
		maxPeers = 1024
	}
	return &SeqTracker{maxPeers: maxPeers, last: make(map[string]uint64)}
}

// Accept checks and records e.Seq for e.PeerID, rejecting duplicates and regressions.
func (t *SeqTracker) Accept(e Envelope) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if prev, ok := t.last[e.PeerID]; ok {
		if e.Seq <= prev {
			return ErrReplay
		}
		t.last[e.PeerID] = e.Seq
		return nil
	}
	if len(t.last) >= t.maxPeers {
		return ErrInvalid
	}
	t.last[e.PeerID] = e.Seq
	return nil
}
