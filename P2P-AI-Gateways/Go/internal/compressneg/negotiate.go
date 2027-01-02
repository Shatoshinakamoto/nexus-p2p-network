// Package compressneg implements adaptive per-peer compression negotiation
// across none, gzip, zstd, and lz4 (`R-042`, `NEXT_TODO.md:399`).
//
// Security controls:
//   - Closed algorithm allow-list (CWE-20): untrusted peer capability lists
//     are filtered strictly to {none, gzip, zstd, lz4} and bounded to
//     MaxAdvertisedCodecs entries (CWE-400).
//   - Opt-in gating (NIST CM-7): zstd and lz4 are selected only when enabled
//     in the gateway Policy AND advertised by the peer.
//   - CPU-waste prevention (CWE-400): skips small payloads, already-compressed
//     MIME types, and backs off via Hysteresis when recent ratios >= 0.95.
//
// Dependencies: Go standard library only.
package compressneg

import (
	"math"
	"strings"
)

// Codec identifies a supported wire compression algorithm.
type Codec string

const (
	CodecNone Codec = "none"
	CodecGzip Codec = "gzip"
	CodecZstd Codec = "zstd"
	CodecLZ4  Codec = "lz4"
)

const (
	// MaxAdvertisedCodecs bounds untrusted peer codec lists (CWE-400).
	MaxAdvertisedCodecs = 8
	// DefaultMinBytes skips compression overhead for tiny payloads.
	DefaultMinBytes = 1024
	// DefaultPoorRatioThreshold backs off when compressed/raw >= 0.95.
	DefaultPoorRatioThreshold = 0.95
	// DefaultBackoffTurns skips compression before sending a recovery probe.
	DefaultBackoffTurns = 4
)

// Policy declares which codecs the gateway permits and the minimum payload size.
type Policy struct {
	AllowGzip bool
	AllowZstd bool
	AllowLZ4  bool
	MinBytes  int
	// Prefer orders candidate selection from highest to lowest priority.
	// When empty, defaults to [zstd, lz4, gzip].
	Prefer []Codec
}

// DefaultPolicy enables gzip baseline only; zstd and lz4 remain opt-in.
func DefaultPolicy() Policy {
	return Policy{
		AllowGzip: true,
		AllowZstd: false,
		AllowLZ4:  false,
		MinBytes:  DefaultMinBytes,
		Prefer:    []Codec{CodecZstd, CodecLZ4, CodecGzip},
	}
}

func (p Policy) allowed(c Codec) bool {
	switch c {
	case CodecGzip:
		return p.AllowGzip
	case CodecZstd:
		return p.AllowZstd
	case CodecLZ4:
		return p.AllowLZ4
	default:
		return false
	}
}

// ParseAdvertised filters an untrusted peer capability slice to valid, unique
// codecs, bounded to MaxAdvertisedCodecs entries (CWE-20, CWE-400).
func ParseAdvertised(raw []string) []Codec {
	if len(raw) == 0 {
		return nil
	}
	limit := len(raw)
	if limit > MaxAdvertisedCodecs {
		limit = MaxAdvertisedCodecs
	}
	seen := make(map[Codec]bool, limit)
	out := make([]Codec, 0, limit)
	for _, entry := range raw[:limit] {
		var c Codec
		switch strings.ToLower(strings.TrimSpace(entry)) {
		case "gzip":
			c = CodecGzip
		case "zstd":
			c = CodecZstd
		case "lz4":
			c = CodecLZ4
		case "none":
			c = CodecNone
		default:
			continue
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// IsIncompressibleMIME returns true for formats already compressed or binary media.
func IsIncompressibleMIME(mime string) bool {
	m := strings.ToLower(strings.TrimSpace(mime))
	if semi := strings.IndexByte(m, ';'); semi >= 0 {
		m = strings.TrimSpace(m[:semi])
	}
	if strings.HasPrefix(m, "video/") || strings.HasPrefix(m, "audio/") {
		return true
	}
	switch m {
	case "image/png", "image/jpeg", "image/webp", "image/gif",
		"application/zip", "application/gzip", "application/zstd",
		"application/x-lz4", "application/x-bzip2", "application/x-xz":
		return true
	default:
		return false
	}
}

// Hysteresis tracks recent compression effectiveness for one peer to avoid
// burning CPU on incompressible streams.
type Hysteresis struct {
	Threshold    float64
	BackoffTurns int
	skipLeft     int
}

// NewHysteresis constructs a safe Hysteresis tracker with default thresholds.
func NewHysteresis() Hysteresis {
	return Hysteresis{
		Threshold:    DefaultPoorRatioThreshold,
		BackoffTurns: DefaultBackoffTurns,
	}
}

// ShouldSkip consumes one backoff slot when active, returning true to send raw.
// When skipLeft hits 0, the caller probes compression once more.
func (h *Hysteresis) ShouldSkip() bool {
	if h == nil || h.skipLeft <= 0 {
		return false
	}
	h.skipLeft--
	return true
}

// Observe records raw and compressed byte sizes for the last payload.
// Non-positive or non-finite observations fail safe by triggering backoff.
func (h *Hysteresis) Observe(rawBytes, compressedBytes int) {
	if h == nil {
		return
	}
	thresh := h.Threshold
	if math.IsNaN(thresh) || math.IsInf(thresh, 0) || thresh <= 0 || thresh > 1.0 {
		thresh = DefaultPoorRatioThreshold
	}
	backoff := h.BackoffTurns
	if backoff <= 0 {
		backoff = DefaultBackoffTurns
	}
	if rawBytes <= 0 || compressedBytes <= 0 {
		h.skipLeft = backoff
		return
	}
	ratio := float64(compressedBytes) / float64(rawBytes)
	if ratio >= thresh {
		h.skipLeft = backoff
	} else {
		h.skipLeft = 0
	}
}

// Negotiate chooses the best permitted codec shared by the gateway Policy and
// peer capabilities, returning CodecNone when size, MIME, or hysteresis skip.
func Negotiate(p Policy, peerAdvertised []string, payloadBytes int, mime string, h *Hysteresis) Codec {
	minBytes := p.MinBytes
	if minBytes <= 0 {
		minBytes = DefaultMinBytes
	}
	if payloadBytes < minBytes || IsIncompressibleMIME(mime) {
		return CodecNone
	}
	adv := ParseAdvertised(peerAdvertised)
	if len(adv) == 0 {
		return CodecNone
	}
	advSet := make(map[Codec]bool, len(adv))
	for _, c := range adv {
		advSet[c] = true
	}
	order := p.Prefer
	if len(order) == 0 {
		order = []Codec{CodecZstd, CodecLZ4, CodecGzip}
	}
	selected := CodecNone
	for _, candidate := range order {
		// SECURITY: require both gateway opt-in AND explicit peer support (CWE-20).
		if p.allowed(candidate) && advSet[candidate] {
			selected = candidate
			break
		}
	}
	if selected == CodecNone {
		return CodecNone
	}
	if h != nil && h.ShouldSkip() {
		return CodecNone
	}
	return selected
}
