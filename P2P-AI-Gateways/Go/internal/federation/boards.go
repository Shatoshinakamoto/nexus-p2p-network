package federation

// boards.go -- ADR-051 R-3 leaf slice extracted from gateway/federation_boards.go.
//
// Purpose: wire structs, constants, monotonic sequence helper, and closed-shape JSON parser for
// shared task boards exchanged over the federation link.
// Inputs / trust boundaries: incoming board exchange JSON is untrusted and decoded with
// DisallowUnknownFields, strict trailing-token rejection, unique name checks, and item/digest caps.
// Security controls: CWE-20 (closed shape, allow-listed names), CWE-400/CWE-770 (bounded item and
// body sizes), monotonic envelope sequence progression.
// Dependencies: standard library only.

import (
	"bytes"
	"encoding/json"
	"regexp"
	"time"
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
