// =============================================================================
// File: P2P-AI-Gateways/Go/internal/compneg/compneg.go
// Purpose: Adaptive compression negotiation (zstd, lz4, gzip, identity) with
//          peer capability intersection, payload-size threshold (< 512 B stays
//          identity), and decompression-bomb ratio guards (R-042,
//          NEXT_TODO.md:399).
//
// Capability contract:
//   - needs: none (Go standard library only)
//   - fails: ErrInvalidPolicy, ErrInvalidCodecList, ErrNoCommonCodec,
//            ErrInvalidPayload, ErrBombGuardConfig, ErrDecompressionBomb,
//            ErrInvalidCompressedStream
//   - provide: Codec, Policy, DefaultPolicy, Request, Decision, Intersect,
//              Negotiate, BombGuard, DefaultBombGuard, CheckDecompression,
//              SafeGzipDecompress
//
// Security:
//   - CWE-20: rejects blank, oversized, or control-character codec names,
//     negative/oversized payloads, and invalid policy/guard bounds.
//   - CWE-400: bounds codec advertisement list length (MaxAdvertisedCodecs) and
//     maximum payload / compressed stream bytes.
//   - CWE-409: enforces MaxDecompressedBytes and MaxExpansionRatio before
//     accepting declared sizes and via io.LimitReader during gzip inflation.
// =============================================================================

package compneg

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// Codec names a wire compression algorithm supported by the negotiation layer.
type Codec string

const (
	// CodecZstd is the preferred high-ratio, fast-decode wire codec.
	CodecZstd Codec = "zstd"
	// CodecLZ4 favors minimal CPU latency on LAN/fast links.
	CodecLZ4 Codec = "lz4"
	// CodecGzip is the ubiquitous stdlib baseline codec.
	CodecGzip Codec = "gzip"
	// CodecIdentity sends bytes uncompressed.
	CodecIdentity Codec = "identity"
)

const (
	// DefaultMinCompressBytes keeps frames smaller than 512 B uncompressed.
	DefaultMinCompressBytes int64 = 512
	// DefaultMaxPayloadBytes bounds a single negotiated payload (64 MiB).
	DefaultMaxPayloadBytes int64 = 64 << 20
	// DefaultMaxCompressedBytes bounds an accepted compressed stream (16 MiB).
	DefaultMaxCompressedBytes int64 = 16 << 20
	// DefaultMaxDecompressedBytes caps inflated output bytes (64 MiB).
	DefaultMaxDecompressedBytes int64 = 64 << 20
	// DefaultMaxExpansionRatio caps decompressed/compressed expansion (CWE-409).
	DefaultMaxExpansionRatio = 20.0
	// MaxAllowedDecompressedBytes is the hard ceiling for BombGuard (256 MiB).
	MaxAllowedDecompressedBytes int64 = 256 << 20
	// MaxAllowedExpansionRatio is the hard ceiling on expansion ratio (CWE-409).
	MaxAllowedExpansionRatio = 100.0
	// MaxAdvertisedCodecs bounds peer codec capability lists (CWE-400).
	MaxAdvertisedCodecs = 16
	// MaxCodecNameBytes bounds each advertised codec identifier (CWE-20).
	MaxCodecNameBytes = 32
)

var (
	// ErrInvalidPolicy indicates bad preference order or threshold bounds.
	ErrInvalidPolicy = errors.New("compneg: invalid negotiation policy")
	// ErrInvalidCodecList indicates oversized, blank, or control-char codec entries.
	ErrInvalidCodecList = errors.New("compneg: invalid codec capability list")
	// ErrNoCommonCodec indicates local and remote peers share no known codec.
	ErrNoCommonCodec = errors.New("compneg: no common supported codec")
	// ErrInvalidPayload indicates negative or oversized payload byte count.
	ErrInvalidPayload = errors.New("compneg: invalid payload size")
	// ErrBombGuardConfig indicates invalid decompression-bomb guard bounds.
	ErrBombGuardConfig = errors.New("compneg: invalid bomb guard configuration")
	// ErrDecompressionBomb indicates size or expansion ratio exceeded safe bounds.
	ErrDecompressionBomb = errors.New("compneg: decompression bomb limit exceeded")
	// ErrInvalidCompressedStream indicates malformed or empty gzip input.
	ErrInvalidCompressedStream = errors.New("compneg: invalid compressed stream")
)

var knownCodecs = map[Codec]struct{}{
	CodecZstd:     {},
	CodecLZ4:      {},
	CodecGzip:     {},
	CodecIdentity: {},
}

// Policy configures codec preference ordering and compression thresholds.
type Policy struct {
	Preference       []Codec
	MinCompressBytes int64
	MaxPayloadBytes  int64
}

// DefaultPolicy returns standard zstd > lz4 > gzip > identity preferences with
// a 512-byte minimum compression threshold.
func DefaultPolicy() Policy {
	return Policy{
		Preference:       []Codec{CodecZstd, CodecLZ4, CodecGzip, CodecIdentity},
		MinCompressBytes: DefaultMinCompressBytes,
		MaxPayloadBytes:  DefaultMaxPayloadBytes,
	}
}

// Request captures peer codec capabilities and payload hints for negotiation.
type Request struct {
	LocalCodecs       []Codec
	RemoteCodecs      []Codec
	PayloadBytes      int64
	AlreadyCompressed bool
}

// Decision describes the negotiated codec and deterministic reason code.
type Decision struct {
	Codec  Codec
	Reason string
}

// BombGuard bounds compressed input size, inflated output size, and ratio.
type BombGuard struct {
	MaxCompressedBytes   int64
	MaxDecompressedBytes int64
	MaxExpansionRatio    float64
}

// DefaultBombGuard returns conservative anti-bomb defaults (64 MiB / 20x).
func DefaultBombGuard() BombGuard {
	return BombGuard{
		MaxCompressedBytes:   DefaultMaxCompressedBytes,
		MaxDecompressedBytes: DefaultMaxDecompressedBytes,
		MaxExpansionRatio:    DefaultMaxExpansionRatio,
	}
}

func validCodecToken(raw string) (Codec, bool) {
	if raw == "" || len(raw) > MaxCodecNameBytes {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x21 || c > 0x7e {
			return "", false
		}
	}
	return Codec(strings.ToLower(raw)), true
}

func parseCodecSet(list []Codec) (map[Codec]struct{}, error) {
	if len(list) == 0 || len(list) > MaxAdvertisedCodecs {
		return nil, fmt.Errorf("%w: codec list length must be in 1..%d", ErrInvalidCodecList, MaxAdvertisedCodecs)
	}
	set := make(map[Codec]struct{}, len(list))
	for _, entry := range list {
		norm, ok := validCodecToken(string(entry))
		if !ok {
			return nil, fmt.Errorf("%w: malformed codec token", ErrInvalidCodecList)
		}
		if _, known := knownCodecs[norm]; known {
			set[norm] = struct{}{}
		}
	}
	return set, nil
}

func validatePolicy(p Policy) ([]Codec, error) {
	if p.MinCompressBytes < 0 || p.MaxPayloadBytes <= 0 || p.MaxPayloadBytes > MaxAllowedDecompressedBytes {
		return nil, ErrInvalidPolicy
	}
	if p.MinCompressBytes > p.MaxPayloadBytes {
		return nil, ErrInvalidPolicy
	}
	if len(p.Preference) == 0 || len(p.Preference) > MaxAdvertisedCodecs {
		return nil, ErrInvalidPolicy
	}
	seen := make(map[Codec]struct{}, len(p.Preference))
	out := make([]Codec, 0, len(p.Preference))
	for _, entry := range p.Preference {
		norm, ok := validCodecToken(string(entry))
		if !ok {
			return nil, fmt.Errorf("%w: malformed preference codec", ErrInvalidPolicy)
		}
		if _, known := knownCodecs[norm]; !known {
			return nil, fmt.Errorf("%w: unsupported preference codec %q", ErrInvalidPolicy, norm)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

// Intersect returns known codecs advertised by both local and remote peers,
// ordered according to preference (or DefaultPolicy().Preference when empty).
func Intersect(local, remote, preference []Codec) ([]Codec, error) {
	if len(preference) == 0 {
		preference = DefaultPolicy().Preference
	}
	pref := DefaultPolicy()
	pref.Preference = preference
	ordered, err := validatePolicy(pref)
	if err != nil {
		return nil, err
	}
	localSet, err := parseCodecSet(local)
	if err != nil {
		return nil, err
	}
	remoteSet, err := parseCodecSet(remote)
	if err != nil {
		return nil, err
	}
	common := make([]Codec, 0, len(ordered))
	for _, c := range ordered {
		_, inLocal := localSet[c]
		_, inRemote := remoteSet[c]
		if inLocal && inRemote {
			common = append(common, c)
		}
	}
	return common, nil
}

// Negotiate picks the highest-priority mutually supported codec, keeping
// payloads below policy.MinCompressBytes (default 512 B) or already-compressed
// payloads on identity to avoid negative compression overhead.
func Negotiate(req Request, policy Policy) (Decision, error) {
	ordered, err := validatePolicy(policy)
	if err != nil {
		return Decision{}, err
	}
	if req.PayloadBytes < 0 || req.PayloadBytes > policy.MaxPayloadBytes {
		return Decision{}, fmt.Errorf("%w: %d bytes outside 0..%d", ErrInvalidPayload, req.PayloadBytes, policy.MaxPayloadBytes)
	}
	common, err := Intersect(req.LocalCodecs, req.RemoteCodecs, ordered)
	if err != nil {
		return Decision{}, err
	}
	if len(common) == 0 {
		return Decision{}, ErrNoCommonCodec
	}
	if req.AlreadyCompressed {
		if containsCodec(common, CodecIdentity) {
			return Decision{Codec: CodecIdentity, Reason: "already_compressed"}, nil
		}
		return Decision{Codec: CodecIdentity, Reason: "already_compressed_identity_fallback"}, nil
	}
	if req.PayloadBytes < policy.MinCompressBytes {
		return Decision{Codec: CodecIdentity, Reason: "below_size_threshold"}, nil
	}
	best := common[0]
	if best == CodecIdentity {
		return Decision{Codec: CodecIdentity, Reason: "identity_only"}, nil
	}
	return Decision{Codec: best, Reason: "negotiated"}, nil
}

func containsCodec(list []Codec, target Codec) bool {
	for _, c := range list {
		if c == target {
			return true
		}
	}
	return false
}

func (g BombGuard) validate() error {
	if g.MaxCompressedBytes <= 0 || g.MaxCompressedBytes > MaxAllowedDecompressedBytes {
		return ErrBombGuardConfig
	}
	if g.MaxDecompressedBytes <= 0 || g.MaxDecompressedBytes > MaxAllowedDecompressedBytes {
		return ErrBombGuardConfig
	}
	if math.IsNaN(g.MaxExpansionRatio) || math.IsInf(g.MaxExpansionRatio, 0) ||
		g.MaxExpansionRatio < 1.0 || g.MaxExpansionRatio > MaxAllowedExpansionRatio {
		return ErrBombGuardConfig
	}
	return nil
}

// CheckDecompression validates compressed and claimed/actual decompressed sizes
// against MaxCompressedBytes, MaxDecompressedBytes, and MaxExpansionRatio.
func (g BombGuard) CheckDecompression(codec Codec, compressedBytes, decompressedBytes int64) error {
	if err := g.validate(); err != nil {
		return err
	}
	norm, ok := validCodecToken(string(codec))
	if !ok {
		return fmt.Errorf("%w: malformed codec", ErrInvalidPolicy)
	}
	if _, known := knownCodecs[norm]; !known {
		return fmt.Errorf("%w: unknown codec %q", ErrInvalidPolicy, norm)
	}
	if compressedBytes < 0 || decompressedBytes < 0 {
		return fmt.Errorf("%w: negative byte count", ErrInvalidPayload)
	}
	if compressedBytes > g.MaxCompressedBytes {
		return fmt.Errorf("%w: compressed size %d exceeds %d", ErrDecompressionBomb, compressedBytes, g.MaxCompressedBytes)
	}
	if decompressedBytes > g.MaxDecompressedBytes {
		return fmt.Errorf("%w: decompressed size %d exceeds %d", ErrDecompressionBomb, decompressedBytes, g.MaxDecompressedBytes)
	}
	if norm == CodecIdentity {
		if decompressedBytes != compressedBytes {
			return fmt.Errorf("%w: identity size mismatch", ErrDecompressionBomb)
		}
		return nil
	}
	if compressedBytes == 0 {
		if decompressedBytes > 0 {
			return fmt.Errorf("%w: non-empty output from empty compressed stream", ErrDecompressionBomb)
		}
		return nil
	}
	ratio := float64(decompressedBytes) / float64(compressedBytes)
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio > g.MaxExpansionRatio {
		return fmt.Errorf("%w: expansion ratio %.2fx exceeds %.2fx", ErrDecompressionBomb, ratio, g.MaxExpansionRatio)
	}
	return nil
}

// SafeGzipDecompress inflates a gzip payload under strict byte and expansion
// ratio bounds using io.LimitReader to neutralize decompression bombs (CWE-409).
func SafeGzipDecompress(src []byte, guard BombGuard) ([]byte, error) {
	if err := guard.validate(); err != nil {
		return nil, err
	}
	if len(src) == 0 {
		return nil, fmt.Errorf("%w: empty gzip input", ErrInvalidCompressedStream)
	}
	compressedLen := int64(len(src))
	if compressedLen > guard.MaxCompressedBytes {
		return nil, fmt.Errorf("%w: compressed size %d exceeds %d", ErrDecompressionBomb, compressedLen, guard.MaxCompressedBytes)
	}
	gr, err := gzip.NewReader(bytes.NewReader(src))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCompressedStream, err)
	}
	defer func() {
		_ = gr.Close()
	}()
	// Limit by the tighter of MaxDecompressedBytes and floor(compressedLen * MaxExpansionRatio).
	maxAllowed := guard.MaxDecompressedBytes
	ratioCapFloat := math.Floor(float64(compressedLen) * guard.MaxExpansionRatio)
	if ratioCapFloat < float64(maxAllowed) {
		ratioCap := int64(ratioCapFloat)
		if ratioCap < maxAllowed {
			maxAllowed = ratioCap
		}
	}
	limited := io.LimitReader(gr, maxAllowed+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCompressedStream, err)
	}
	if int64(len(out)) > maxAllowed {
		return nil, fmt.Errorf("%w: inflated output exceeds bounded limit %d", ErrDecompressionBomb, maxAllowed)
	}
	if err := gr.Close(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCompressedStream, err)
	}
	if err := guard.CheckDecompression(CodecGzip, compressedLen, int64(len(out))); err != nil {
		return nil, err
	}
	return out, nil
}
