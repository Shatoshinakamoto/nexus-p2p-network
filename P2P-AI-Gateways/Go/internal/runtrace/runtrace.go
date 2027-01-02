// =============================================================================
// File: P2P-AI-Gateways/Go/internal/runtrace/runtrace.go
// Purpose: Single canonical run_id trace envelope linking
//          Chat -> Plan -> Build -> Swarm transitions with monotonic timestamps,
//          cycle rejection, and a bounded span buffer (D25/D26).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, encoding/binary,
//            encoding/hex, errors, fmt, sort, strings)
//   - fails: ErrInvalidConfig, ErrInvalidID, ErrInvalidStage,
//            ErrInvalidTransition, ErrInvalidStatus, ErrInvalidText,
//            ErrInvalidAttr, ErrRunIDMismatch, ErrDuplicateSpan,
//            ErrParentNotFound, ErrCycleDetected, ErrNonMonotonicTime,
//            ErrBufferFull, ErrInvalidDigest
//   - provide: Stage, StageChat, StagePlan, StageBuild, StageSwarm, ValidStage,
//              StatusOK, StatusError, StatusCancelled, StatusPending,
//              Config, DefaultConfig, ValidateConfig, Span, Envelope, Trace,
//              New, ComputeDigest, ValidateEnvelope
//
// Security:
//   - CWE-20 / CWE-117: enforces strict ASCII allow-list for run_id, span_id,
//     parent_span_id, and attribute keys; rejects control characters in labels,
//     details, and attribute values; enforces closed stage and status enums.
//   - CWE-400: caps span buffer size (MaxSpans), attribute count (MaxAttrs),
//     and every string length.
//   - Integrity: canonical length-prefixed domain-separated SHA-256 envelope
//     digest invariant to map iteration order; defensive deep copies prevent
//     caller mutation of recorded trace state.
// =============================================================================

package runtrace

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Stage identifies one lifecycle phase of a D25/D26 development run.
type Stage string

const (
	// StageChat is the initial conversational framing phase.
	StageChat Stage = "chat"
	// StagePlan is the structured planning phase.
	StagePlan Stage = "plan"
	// StageBuild is the implementation and verification build phase.
	StageBuild Stage = "build"
	// StageSwarm is the multi-agent swarm execution phase.
	StageSwarm Stage = "swarm"

	// StatusOK marks a completed span without error.
	StatusOK = "ok"
	// StatusError marks a failed span.
	StatusError = "error"
	// StatusCancelled marks a cancelled span.
	StatusCancelled = "cancelled"
	// StatusPending marks an in-progress or queued span.
	StatusPending = "pending"

	// DefaultMaxSpans is the default per-trace span buffer limit.
	DefaultMaxSpans = 256
	// MaxSpans is the hard ceiling on spans held in one envelope (CWE-400).
	MaxSpans = 1024
	// MaxIDLen caps run_id, span_id, and parent_span_id lengths (CWE-20).
	MaxIDLen = 128
	// MaxLabelLen caps span label length (CWE-20 / CWE-400).
	MaxLabelLen = 128
	// MaxDetailLen caps optional span detail length (CWE-20 / CWE-400).
	MaxDetailLen = 512
	// MaxAttrs caps attributes attached to a single span (CWE-400).
	MaxAttrs = 16
	// MaxAttrKeyLen caps attribute key length (CWE-20).
	MaxAttrKeyLen = 64
	// MaxAttrValLen caps attribute value length (CWE-20 / CWE-400).
	MaxAttrValLen = 256

	digestDomain = "P2P-AI-RUNTRACE-V1"
)

var (
	// ErrInvalidConfig is returned when Config bounds are out of range.
	ErrInvalidConfig = errors.New("runtrace: invalid config")
	// ErrInvalidID is returned when an identifier is empty, oversized, or has invalid bytes.
	ErrInvalidID = errors.New("runtrace: invalid identifier")
	// ErrInvalidStage is returned when a stage is outside the closed Chat/Plan/Build/Swarm set.
	ErrInvalidStage = errors.New("runtrace: invalid stage")
	// ErrInvalidTransition is returned when a stage edge moves backward or skips disallowed phases.
	ErrInvalidTransition = errors.New("runtrace: invalid stage transition")
	// ErrInvalidStatus is returned when span status is outside the closed status set.
	ErrInvalidStatus = errors.New("runtrace: invalid status")
	// ErrInvalidText is returned when label or detail contains control chars or exceeds length caps.
	ErrInvalidText = errors.New("runtrace: invalid text field")
	// ErrInvalidAttr is returned when span attributes violate key/value/count rules.
	ErrInvalidAttr = errors.New("runtrace: invalid attribute")
	// ErrRunIDMismatch is returned when a span carries a different run_id than its envelope.
	ErrRunIDMismatch = errors.New("runtrace: run_id mismatch")
	// ErrDuplicateSpan is returned when two spans share the same span_id.
	ErrDuplicateSpan = errors.New("runtrace: duplicate span_id")
	// ErrParentNotFound is returned when parent_span_id does not resolve inside the trace.
	ErrParentNotFound = errors.New("runtrace: parent span not found")
	// ErrCycleDetected is returned when a span links to itself or forms an ancestor cycle.
	ErrCycleDetected = errors.New("runtrace: cycle detected")
	// ErrNonMonotonicTime is returned when timestamps regress or are negative.
	ErrNonMonotonicTime = errors.New("runtrace: non-monotonic timestamp")
	// ErrBufferFull is returned when recording would exceed Config.MaxSpans.
	ErrBufferFull = errors.New("runtrace: span buffer full")
	// ErrInvalidDigest is returned when an envelope digest is malformed or mismatches its spans.
	ErrInvalidDigest = errors.New("runtrace: invalid envelope digest")
)

// Config bounds a trace envelope and governs forward stage transitions.
type Config struct {
	MaxSpans       int
	AllowStageSkip bool
}

// DefaultConfig returns conservative defaults enforcing adjacent forward transitions.
func DefaultConfig() Config {
	return Config{
		MaxSpans:       DefaultMaxSpans,
		AllowStageSkip: false,
	}
}

// ValidateConfig checks Config bounds against hard package ceilings.
func ValidateConfig(cfg Config) error {
	if cfg.MaxSpans < 1 || cfg.MaxSpans > MaxSpans {
		return fmt.Errorf("%w: MaxSpans must be in [1,%d]", ErrInvalidConfig, MaxSpans)
	}
	return nil
}

// ValidStage reports whether s is one of the four canonical lifecycle stages.
func ValidStage(s Stage) bool {
	_, ok := stageRank(s)
	return ok
}

func stageRank(s Stage) (int, bool) {
	switch s {
	case StageChat:
		return 0, true
	case StagePlan:
		return 1, true
	case StageBuild:
		return 2, true
	case StageSwarm:
		return 3, true
	default:
		return -1, false
	}
}

func validStatus(status string) bool {
	switch status {
	case StatusOK, StatusError, StatusCancelled, StatusPending:
		return true
	default:
		return false
	}
}

func validTransition(from, to Stage, allowSkip bool) bool {
	fromRank, okFrom := stageRank(from)
	toRank, okTo := stageRank(to)
	if !okFrom || !okTo {
		return false
	}
	if toRank < fromRank {
		return false
	}
	if !allowSkip && toRank-fromRank > 1 {
		return false
	}
	return true
}

func validID(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if isAlphaNum || b == '.' || b == '_' || b == '-' || b == ':' {
			continue
		}
		return false
	}
	return true
}

func validText(s string, maxLen int, required bool) bool {
	if required && len(strings.TrimSpace(s)) == 0 {
		return false
	}
	if len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func cloneAttrs(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneSpan(s Span) Span {
	s.Attrs = cloneAttrs(s.Attrs)
	return s
}

// Span represents one stage event or transition attached to a canonical run_id.
type Span struct {
	RunID        string
	SpanID       string
	ParentSpanID string
	Stage        Stage
	Label        string
	TimestampNS  int64
	EndNS        int64
	Status       string
	Detail       string
	Attrs        map[string]string
}

// Envelope is an immutable-copy snapshot of one canonical run_id trace.
type Envelope struct {
	RunID  string
	Spans  []Span
	Digest string
}

// Trace accumulates validated, monotonic, cycle-free spans for one run_id.
type Trace struct {
	cfg        Config
	runID      string
	spans      []Span
	byID       map[string]int
	lastTS     int64
	lastStage  Stage
	hasStarted bool
}

// New initializes a bounded trace buffer anchored to runID.
func New(runID string, cfg Config) (*Trace, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if !validID(runID, MaxIDLen) {
		return nil, fmt.Errorf("%w: run_id", ErrInvalidID)
	}
	return &Trace{
		cfg:   cfg,
		runID: runID,
		spans: make([]Span, 0, min(cfg.MaxSpans, 16)),
		byID:  make(map[string]int, min(cfg.MaxSpans, 16)),
	}, nil
}

// RunID returns the canonical run identifier for this trace.
func (t *Trace) RunID() string {
	return t.runID
}

// Len returns the number of recorded spans.
func (t *Trace) Len() int {
	return len(t.spans)
}

// LastTimestampNS returns the highest recorded span timestamp in nanoseconds.
func (t *Trace) LastTimestampNS() int64 {
	return t.lastTS
}

func validateSpanFields(expectedRunID string, s Span) error {
	if !validID(s.RunID, MaxIDLen) {
		return fmt.Errorf("%w: run_id", ErrInvalidID)
	}
	if s.RunID != expectedRunID {
		return ErrRunIDMismatch
	}
	if !validID(s.SpanID, MaxIDLen) {
		return fmt.Errorf("%w: span_id", ErrInvalidID)
	}
	if s.ParentSpanID != "" {
		if !validID(s.ParentSpanID, MaxIDLen) {
			return fmt.Errorf("%w: parent_span_id", ErrInvalidID)
		}
		if s.ParentSpanID == s.SpanID {
			return fmt.Errorf("%w: self-parent", ErrCycleDetected)
		}
	}
	if !ValidStage(s.Stage) {
		return ErrInvalidStage
	}
	if !validText(s.Label, MaxLabelLen, true) {
		return fmt.Errorf("%w: label", ErrInvalidText)
	}
	if !validText(s.Detail, MaxDetailLen, false) {
		return fmt.Errorf("%w: detail", ErrInvalidText)
	}
	if !validStatus(s.Status) {
		return ErrInvalidStatus
	}
	if s.TimestampNS < 0 {
		return fmt.Errorf("%w: negative start timestamp", ErrNonMonotonicTime)
	}
	if s.EndNS != 0 && s.EndNS < s.TimestampNS {
		return fmt.Errorf("%w: end before start", ErrNonMonotonicTime)
	}
	if len(s.Attrs) > MaxAttrs {
		return fmt.Errorf("%w: too many attributes", ErrInvalidAttr)
	}
	for k, v := range s.Attrs {
		if !validID(k, MaxAttrKeyLen) {
			return fmt.Errorf("%w: bad attribute key", ErrInvalidAttr)
		}
		if !validText(v, MaxAttrValLen, false) {
			return fmt.Errorf("%w: bad attribute value", ErrInvalidAttr)
		}
	}
	return nil
}

// Record validates and appends one span into the trace buffer.
func (t *Trace) Record(s Span) error {
	if len(t.spans) >= t.cfg.MaxSpans {
		return ErrBufferFull
	}
	if err := validateSpanFields(t.runID, s); err != nil {
		return err
	}
	if _, exists := t.byID[s.SpanID]; exists {
		return ErrDuplicateSpan
	}
	if t.hasStarted && s.TimestampNS < t.lastTS {
		return fmt.Errorf("%w: regressed below previous span", ErrNonMonotonicTime)
	}

	if s.ParentSpanID != "" {
		parentIdx, ok := t.byID[s.ParentSpanID]
		if !ok {
			return ErrParentNotFound
		}
		parent := t.spans[parentIdx]
		if s.TimestampNS < parent.TimestampNS {
			return fmt.Errorf("%w: child before parent", ErrNonMonotonicTime)
		}
		if !validTransition(parent.Stage, s.Stage, t.cfg.AllowStageSkip) {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, parent.Stage, s.Stage)
		}
	} else if t.hasStarted {
		if !validTransition(t.lastStage, s.Stage, t.cfg.AllowStageSkip) {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, t.lastStage, s.Stage)
		}
	}

	copied := cloneSpan(s)
	idx := len(t.spans)
	t.spans = append(t.spans, copied)
	t.byID[copied.SpanID] = idx
	if !t.hasStarted || copied.TimestampNS > t.lastTS {
		t.lastTS = copied.TimestampNS
	}
	t.lastStage = copied.Stage
	t.hasStarted = true
	return nil
}

// Snapshot returns a defensive deep copy of the trace plus its canonical SHA-256 digest.
func (t *Trace) Snapshot() Envelope {
	spans := make([]Span, len(t.spans))
	for i, s := range t.spans {
		spans[i] = cloneSpan(s)
	}
	return Envelope{
		RunID:  t.runID,
		Spans:  spans,
		Digest: ComputeDigest(t.runID, spans),
	}
}

// ValidateEnvelope verifies an exported or deserialized trace envelope end-to-end,
// including mutual parent cycles (A -> B -> A), missing parents, monotonicity,
// forward stage transitions, buffer caps, and optional digest verification.
func ValidateEnvelope(env Envelope, cfg Config) error {
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	if !validID(env.RunID, MaxIDLen) {
		return fmt.Errorf("%w: run_id", ErrInvalidID)
	}
	if len(env.Spans) > cfg.MaxSpans {
		return ErrBufferFull
	}

	byID := make(map[string]int, len(env.Spans))
	var prevTS int64
	for i, s := range env.Spans {
		if err := validateSpanFields(env.RunID, s); err != nil {
			return err
		}
		if _, exists := byID[s.SpanID]; exists {
			return ErrDuplicateSpan
		}
		if i > 0 && s.TimestampNS < prevTS {
			return fmt.Errorf("%w: span %d regressed", ErrNonMonotonicTime, i)
		}
		byID[s.SpanID] = i
		prevTS = s.TimestampNS
	}

	// Cycle detection across the entire parent graph (catches mutual forward cycles).
	// state: 0=unvisited, 1=visiting, 2=done.
	state := make([]uint8, len(env.Spans))
	for start := range env.Spans {
		if state[start] != 0 {
			continue
		}
		var path []int
		cur := start
		for {
			if state[cur] == 1 {
				return ErrCycleDetected
			}
			if state[cur] == 2 {
				break
			}
			state[cur] = 1
			path = append(path, cur)
			parentID := env.Spans[cur].ParentSpanID
			if parentID == "" {
				break
			}
			pIdx, ok := byID[parentID]
			if !ok {
				return ErrParentNotFound
			}
			cur = pIdx
		}
		for _, idx := range path {
			state[idx] = 2
		}
	}

	// Stage transition and parent-child monotonicity checks.
	for i, s := range env.Spans {
		if s.ParentSpanID != "" {
			parent := env.Spans[byID[s.ParentSpanID]]
			if s.TimestampNS < parent.TimestampNS {
				return fmt.Errorf("%w: child before parent", ErrNonMonotonicTime)
			}
			if !validTransition(parent.Stage, s.Stage, cfg.AllowStageSkip) {
				return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, parent.Stage, s.Stage)
			}
		} else if i > 0 {
			if !validTransition(env.Spans[i-1].Stage, s.Stage, cfg.AllowStageSkip) {
				return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, env.Spans[i-1].Stage, s.Stage)
			}
		}
	}

	if env.Digest != "" {
		if len(env.Digest) != sha256.Size*2 || !isLowerHex(env.Digest) {
			return ErrInvalidDigest
		}
		want := ComputeDigest(env.RunID, env.Spans)
		if subtle.ConstantTimeCompare([]byte(env.Digest), []byte(want)) != 1 {
			return ErrInvalidDigest
		}
	}
	return nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func writeInt64(h interface{ Write([]byte) (int, error) }, v int64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	_, _ = h.Write(buf[:])
}

// ComputeDigest produces a canonical length-prefixed, domain-separated SHA-256
// hex digest for runID and spans (independent of Go map iteration order).
func ComputeDigest(runID string, spans []Span) string {
	h := sha256.New()
	writeLenPrefixed(h, digestDomain)
	writeLenPrefixed(h, runID)
	writeInt64(h, int64(len(spans)))

	for _, s := range spans {
		writeLenPrefixed(h, s.RunID)
		writeLenPrefixed(h, s.SpanID)
		writeLenPrefixed(h, s.ParentSpanID)
		writeLenPrefixed(h, string(s.Stage))
		writeLenPrefixed(h, s.Label)
		writeInt64(h, s.TimestampNS)
		writeInt64(h, s.EndNS)
		writeLenPrefixed(h, s.Status)
		writeLenPrefixed(h, s.Detail)

		keys := make([]string, 0, len(s.Attrs))
		for k := range s.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		writeInt64(h, int64(len(keys)))
		for _, k := range keys {
			writeLenPrefixed(h, k)
			writeLenPrefixed(h, s.Attrs[k])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
