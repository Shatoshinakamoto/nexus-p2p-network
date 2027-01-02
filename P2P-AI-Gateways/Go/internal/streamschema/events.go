// Package streamschema defines and validates bounded token-streaming events and
// worker resource-policy records (`P2P-AI-Distributed/CPP/docs/TODO.md:14`).
//
// Security controls:
//   - Strict closed event allow-list (CWE-20): only token, done, error,
//     cancelled, and heartbeat kinds are accepted.
//   - Bounded payload & sequence integrity (CWE-400): caps token chunk bytes,
//     requires valid UTF-8, and rejects out-of-order/duplicate sequences.
//   - Fail-closed resource ceilings (CWE-400, NIST SC-5): rejects zero,
//     negative, or excessive VRAM/RAM/CPU/concurrency/deadline policies.
//
// Dependencies: Go standard library only.
package streamschema

import (
	"errors"
	"unicode/utf8"
)

const (
	// MaxTokenChunkBytes caps one streamed token delta (64 KiB).
	MaxTokenChunkBytes = 64 << 10
	// MaxErrorCodeChars caps fixed error codes carried in EventError.
	MaxErrorCodeChars = 64
	// MaxResourceVRAMMB caps one stage's declared VRAM budget (1 TiB).
	MaxResourceVRAMMB int64 = 1 << 20
	// MaxResourceRAMMB caps one stage's declared RAM budget (2 TiB).
	MaxResourceRAMMB int64 = 2 << 20
	// MaxWallSeconds caps one stage's allowed runtime (24 h).
	MaxWallSeconds = 86400
	// MaxConcurrency caps simultaneous worker sessions.
	MaxConcurrency = 128
)

// EventKind is the closed set of token-stream event kinds.
type EventKind string

const (
	EventToken     EventKind = "token"
	EventDone      EventKind = "done"
	EventError     EventKind = "error"
	EventCancelled EventKind = "cancelled"
	EventHeartbeat EventKind = "heartbeat"
)

// TokenEvent is one validated wire event on a distributed token stream.
type TokenEvent struct {
	SessionID    string    `json:"session_id"`
	Seq          uint64    `json:"seq"`
	Kind         EventKind `json:"kind"`
	Text         string    `json:"text,omitempty"`
	ErrorCode    string    `json:"error_code,omitempty"`
	FinishReason string    `json:"finish_reason,omitempty"`
}

// ResourcePolicy bounds compute resources granted to a distributed worker stage.
type ResourcePolicy struct {
	MaxVRAMMB      int64 `json:"max_vram_mb"`
	MaxRAMMB       int64 `json:"max_ram_mb"`
	MaxCPUPercent  int   `json:"max_cpu_percent"`
	MaxConcurrency int   `json:"max_concurrency"`
	MaxWallSeconds int   `json:"max_wall_seconds"`
	AllowNetwork   bool  `json:"allow_network"`
}

var (
	// ErrInvalidEvent indicates malformed kind, UTF-8, length, or extra field.
	ErrInvalidEvent = errors.New("invalid token stream event")
	// ErrOutOfOrder indicates a non-monotonic sequence number.
	ErrOutOfOrder = errors.New("stream event sequence must strictly advance")
	// ErrInvalidPolicy indicates out-of-range resource bounds.
	ErrInvalidPolicy = errors.New("invalid resource policy")
)

// ValidateEvent checks structural and bound rules on ev, and if hasPrev is true
// enforces strict monotonic ordering (`ev.Seq > prevSeq`).
func ValidateEvent(ev TokenEvent, hasPrev bool, prevSeq uint64) error {
	if ev.SessionID == "" {
		return ErrInvalidEvent
	}
	if hasPrev && ev.Seq <= prevSeq {
		return ErrOutOfOrder
	}
	switch ev.Kind {
	case EventToken:
		if ev.ErrorCode != "" || ev.FinishReason != "" {
			return ErrInvalidEvent
		}
		if len(ev.Text) == 0 || len(ev.Text) > MaxTokenChunkBytes || !utf8.ValidString(ev.Text) {
			return ErrInvalidEvent
		}
	case EventDone:
		if ev.Text != "" || ev.ErrorCode != "" {
			return ErrInvalidEvent
		}
		if ev.FinishReason != "stop" && ev.FinishReason != "length" {
			return ErrInvalidEvent
		}
	case EventError:
		if ev.Text != "" || ev.FinishReason != "" {
			return ErrInvalidEvent
		}
		if ev.ErrorCode == "" || len(ev.ErrorCode) > MaxErrorCodeChars || !isSafeCode(ev.ErrorCode) {
			return ErrInvalidEvent
		}
	case EventCancelled, EventHeartbeat:
		if ev.Text != "" || ev.ErrorCode != "" || ev.FinishReason != "" {
			return ErrInvalidEvent
		}
	default:
		return ErrInvalidEvent
	}
	return nil
}

// ValidatePolicy enforces bounded, non-zero resource ceilings (`CWE-400`).
func ValidatePolicy(p ResourcePolicy) error {
	// SECURITY: fail closed on zero, negative, or excessive resource budgets.
	if p.MaxVRAMMB <= 0 || p.MaxVRAMMB > MaxResourceVRAMMB {
		return ErrInvalidPolicy
	}
	if p.MaxRAMMB <= 0 || p.MaxRAMMB > MaxResourceRAMMB {
		return ErrInvalidPolicy
	}
	if p.MaxCPUPercent <= 0 || p.MaxCPUPercent > 100 {
		return ErrInvalidPolicy
	}
	if p.MaxConcurrency <= 0 || p.MaxConcurrency > MaxConcurrency {
		return ErrInvalidPolicy
	}
	if p.MaxWallSeconds <= 0 || p.MaxWallSeconds > MaxWallSeconds {
		return ErrInvalidPolicy
	}
	return nil
}

func isSafeCode(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}
