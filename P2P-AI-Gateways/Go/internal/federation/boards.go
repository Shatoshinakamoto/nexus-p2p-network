package federation

// boards.go -- ADR-051 R-3 leaf slice extracted from gateway/federation_boards.go.
//
// Purpose: wire structs, constants, monotonic sequence helper, and closed-shape JSON parser for
// shared task boards exchanged over the federation link.
// Inputs / trust boundaries: incoming board exchange JSON is untrusted and decoded with
// DisallowUnknownFields, strict trailing-token rejection, unique name checks, and item/digest caps.
// Security controls: CWE-20 (closed shape, allow-listed names), CWE-400/CWE-770 (bounded item and
// body sizes), monotonic envelope sequence progression.
// Dependencies: internal/syncfabric and Go standard library.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/syncfabric"
)

const (
	// BoardsFeature is the hello feature advertised when shared boards are enabled.
	BoardsFeature = "boards_v1"
	// BoardsEvery is the minimum interval between member-initiated board exchanges.
	BoardsEvery = 15 * time.Second
	// HubBoardsMinGap is the minimum interval accepted between calls from one member.
	HubBoardsMinGap = 5 * time.Second
	// MaxBoardsPerCall bounds boards carried in one exchange request or answer.
	MaxBoardsPerCall = 8
	// BoardsMaxBody bounds the HTTP body size of a board exchange call.
	BoardsMaxBody = 3 << 20
	// BoardTopicPrefix prefixes every board envelope topic.
	BoardTopicPrefix = "board/"
)

// BoardEnvWire is a signed board envelope on the wire (standard base64 payload, hex signature).
type BoardEnvWire struct {
	Writer  string `json:"writer"`
	Seq     uint64 `json:"seq"`
	Topic   string `json:"topic"`
	Payload string `json:"payload_b64"`
	Sig     string `json:"sig_hex"`
}

// BoardItemWire is one board entry in a board exchange request or answer.
type BoardItemWire struct {
	Name     string        `json:"name"`
	Digest   string        `json:"digest"`
	Envelope *BoardEnvWire `json:"envelope,omitempty"`
}

// NextBoardSeq returns max(last+1, nowMillis) so sequence numbers stay strictly monotonic across restarts.
func NextBoardSeq(last, nowMillis uint64) uint64 {
	if nowMillis > last+1 {
		return nowMillis
	}
	return last + 1
}

// ParseBoardItems reads the closed {boards: [...]} shape with unique, nameRe-matching board names.
func ParseBoardItems(raw []byte, nameRe *regexp.Regexp, maxBoards int) ([]BoardItemWire, bool) {
	var body struct {
		Boards []BoardItemWire `json:"boards"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // SECURITY: closed shape in both directions (CWE-20)
	if dec.Decode(&body) != nil || dec.More() || len(body.Boards) > maxBoards {
		return nil, false
	}
	seen := map[string]bool{}
	for _, it := range body.Boards {
		if !nameRe.MatchString(it.Name) || seen[it.Name] || len(it.Digest) > 64 {
			return nil, false
		}
		seen[it.Name] = true
	}
	return body.Boards, true
}

// SealBoard encodes b and signs it as writer with priv under BoardTopicPrefix+name.
func SealBoard(b *syncfabric.Board, name, writer string, seq uint64, priv ed25519.PrivateKey) (*BoardEnvWire, error) {
	raw, err := b.Encode()
	if err != nil {
		return nil, err
	}
	e := &syncfabric.Envelope{Writer: writer, Seq: seq, Topic: BoardTopicPrefix + name, Payload: raw}
	if err := syncfabric.Seal(e, priv); err != nil {
		return nil, err
	}
	return &BoardEnvWire{
		Writer:  e.Writer,
		Seq:     e.Seq,
		Topic:   e.Topic,
		Payload: base64.StdEncoding.EncodeToString(raw),
		Sig:     hex.EncodeToString(e.Sig),
	}, nil
}

// OpenBoard verifies w (writer, topic, non-zero seq, bounded payload, signature by one of keys)
// and returns the decoded board and sequence number.
//
// SECURITY: writer and topic must match exactly so a member cannot speak for another member or
// move a board to another name (CWE-345); payload is bounded before decoding (CWE-400).
func OpenBoard(w *BoardEnvWire, name, writer string, keys []ed25519.PublicKey) (*syncfabric.Board, uint64, bool) {
	if w == nil || w.Writer != writer || w.Topic != BoardTopicPrefix+name || w.Seq == 0 ||
		len(w.Payload) > base64.StdEncoding.EncodedLen(syncfabric.MaxBoardBytes) {
		return nil, 0, false
	}
	raw, err1 := base64.StdEncoding.Strict().DecodeString(w.Payload)
	sig, err2 := hex.DecodeString(w.Sig)
	if err1 != nil || err2 != nil {
		return nil, 0, false
	}
	e := &syncfabric.Envelope{Writer: w.Writer, Seq: w.Seq, Topic: w.Topic, Payload: raw, Sig: sig}
	signed := false
	for _, k := range keys {
		if syncfabric.Open(e, k) == nil {
			signed = true
			break
		}
	}
	if !signed {
		return nil, 0, false
	}
	b, err := syncfabric.DecodeBoard(raw)
	if err != nil {
		return nil, 0, false
	}
	return b, w.Seq, true
}
