package agent

// store_helpers.go -- pure agent run limits, sentinel errors, authorization check, event framing,
// and partial-tail detection (moved from package gateway agent_runs.go by ADR-051 R-3, PRC-F-28d,
// 2026-12-25; no behaviour change).
//
// Dependencies: standard library only.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Default limits of agent runs. Package gateway keeps mutable variables initialized from these so
// tests can lower them.
const (
	DefaultSteps          = 8
	DefaultMaxSteps       = 32
	DefaultTimeout        = 10 * time.Minute
	DefaultMinTimeout     = 10 * time.Second
	DefaultMaxTimeout     = time.Hour
	DefaultMaxActiveKey   = 2
	DefaultMaxActive      = 32
	DefaultMaxStoredKey   = 200
	DefaultRetention      = 7 * 24 * time.Hour
	DefaultSweepEvery     = time.Hour
	DefaultMaxEvents      = 1024
	DefaultMaxEventBytes  = 4096
	DefaultMaxStreamsKey  = 4
	DefaultMaxStreams     = 64
	DefaultMaxResultBytes = 64 << 10
	AdminListMax          = 1000
)

// Sentinel errors returned by agentStore operations.
var (
	ErrLimit      = errors.New("too many active agent runs")
	ErrKeyLimit   = errors.New("too many active agent runs for this key")
	ErrClosed     = errors.New("the gateway is stopping")
	ErrNotFound   = errors.New("no such agent run")
	ErrStreams    = errors.New("too many open event streams")
	ErrCancelled  = errors.New("cancelled by the client")
	ErrDeadline   = errors.New("the run's deadline passed")
	ErrStopping   = errors.New("the gateway is stopping")
	ErrKeyRevoked = errors.New("the run's key was deleted")
)

// IsTerminalState reports whether state is a finished agent run state.
func IsTerminalState(state string) bool {
	return state == RunCompleted || state == RunFailed || state == RunCancelled
}

// IsTerminalEvent reports whether typ is one of the terminal event types (always written even past
// the event cap).
func IsTerminalEvent(typ string) bool {
	return typ == "run.completed" || typ == "run.failed" || typ == "run.cancelled"
}

// OwnerOK reports whether keyID (with role) may see a run owned by runKeyID: the owner itself or
// an admin key (CWE-639, OWASP API1).
func OwnerOK(keyID, role, runKeyID string) bool {
	return keyID == runKeyID || role == "admin"
}

// IntOf extracts an int from an untyped map entry, returning 0 if absent or another type.
func IntOf(v any) int {
	n, _ := v.(int)
	return n
}

// WholeEventLines returns the byte length up to and including the last newline (so a truncated
// crash tail can be trimmed) and the number of complete newline-terminated lines in that prefix.
func WholeEventLines(data []byte) (wholeBytes, count int) {
	whole := bytes.LastIndexByte(data, '\n') + 1
	return whole, bytes.Count(data[:whole], []byte{'\n'})
}

// EncodeEvent builds and validates one JSONL event line (without trailing newline). Returns
// (line, true) when valid and within maxBytes, or (nil, false) when the type is unknown,
// marshaling fails, or the line exceeds maxBytes (CWE-400).
func EncodeEvent(runID string, seq int, tsMilli int64, typ, jobID, modelID string, payload map[string]any, maxBytes int) ([]byte, bool) {
	if !EventTypes[typ] {
		return nil, false
	}
	if payload == nil {
		payload = map[string]any{}
	}
	ev := Event{
		EventID:   fmt.Sprintf("%s-%d", runID, seq),
		RunID:     runID,
		Sequence:  seq,
		Timestamp: tsMilli,
		Type:      typ,
		JobID:     jobID,
		ModelID:   modelID,
		Payload:   payload,
	}
	line, err := json.Marshal(ev)
	if err != nil || len(line) > maxBytes {
		return nil, false
	}
	return line, true
}
