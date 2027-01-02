// =============================================================================
// File: P2P-AI-Gateways/Go/internal/peerdrift/peerdrift.go
// Purpose: Opt-in (default_enabled=false) Nexus automatic peering advert
//          validator and redundant shard-stage sampling drift scorer with
//          L1/Linf tolerance gating and quorum quarantine triggering
//          (PRC-F-20/21/37).
//
// Capability contract:
//   - needs: Go standard library only (bytes, crypto/ed25519, encoding/binary,
//            errors, fmt, math, net/netip, net/url, sort, strconv, strings,
//            time)
//   - fails: ErrAutoPeeringDisabled, ErrInvalidPolicy, ErrInvalidAdvert,
//            ErrInvalidEndpoint, ErrAdvertExpired, ErrInvalidSignature,
//            ErrInvalidSample, ErrVectorLengthMismatch, ErrNonFiniteValue,
//            ErrDuplicateSampler, ErrTooManySamplers, ErrInvalidReport
//   - provide: PeeringPolicy, DefaultPeeringPolicy, PeerAdvert,
//              CanonicalAdvertBytes, SignPeerAdvert, ValidatePeerAdvert,
//              DriftPolicy, DefaultDriftPolicy, ShardSample, DriftReport,
//              ScoreDrift, QuorumAssessment, AssessQuorumQuarantine
//
// Security:
//   - CWE-20 / CWE-400: bounds identifiers, endpoint lists, shard stage
//     ranges, TTLs, sample vector lengths, and sampler report batches.
//   - CWE-276 / secure defaults: automatic peering is disabled by default
//     (Enabled: false) and fails closed unless explicitly opted in.
//   - CWE-345 / CWE-347: domain-separated Ed25519 signature verification over
//     canonical advert framing with optional pinned TrustedPeers.
//   - CWE-918: advert endpoints require encrypted schemes (https, quic, tls),
//     valid ports, and block private/loopback/link-local/unspecified/multicast
//     IP literals unless AllowPrivateEndpoints is explicitly enabled.
// =============================================================================

package peerdrift

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultAutoPeeringEnabled keeps automatic peering strictly opt-in.
	DefaultAutoPeeringEnabled = false
	// ProtocolVersion is the supported Nexus peering advert version.
	ProtocolVersion uint16 = 1

	// MaxIDBytes bounds peer and stage identifiers.
	MaxIDBytes = 128
	// MaxEndpointBytes bounds each advertised endpoint URL.
	MaxEndpointBytes = 256
	// MaxAdvertisedEndpoints caps endpoints carried in one peer advert.
	MaxAdvertisedEndpoints = 8
	// MaxShardStages bounds valid shard stage indices (0..MaxShardStages-1).
	MaxShardStages uint16 = 64
	// DefaultMaxAdvertTTL caps default advert lifetime.
	DefaultMaxAdvertTTL = 15 * time.Minute
	// MaxAllowedAdvertTTL is the hard ceiling on advert lifetime.
	MaxAllowedAdvertTTL = 1 * time.Hour
	// DefaultMaxClockSkew bounds acceptable advert IssuedAt skew.
	DefaultMaxClockSkew = 2 * time.Minute
	// MaxAllowedClockSkew is the hard ceiling on clock skew allowance.
	MaxAllowedClockSkew = 15 * time.Minute

	// MaxSampleVectorLen bounds activation vector lengths per drift sample.
	MaxSampleVectorLen = 4096
	// MaxSamplerReports caps independent sampler reports per quorum assessment.
	MaxSamplerReports = 32
	// DefaultMaxL1Mean is the default mean absolute error tolerance.
	DefaultMaxL1Mean = 1e-3
	// DefaultMaxLInf is the default max absolute error tolerance.
	DefaultMaxLInf = 1e-2
	// DefaultQuarantineQuorum is the default distinct-sampler drift quorum.
	DefaultQuarantineQuorum = 2

	advertDomainTag = "P2PGPU-PEERDRIFT-ADVERT-V1\x00"
	sha256HexLen    = 64
)

var (
	// ErrAutoPeeringDisabled indicates peering validation ran with opt-in off.
	ErrAutoPeeringDisabled = errors.New("peerdrift: automatic peering disabled (default_enabled=false)")
	// ErrInvalidPolicy indicates invalid peering or drift policy bounds.
	ErrInvalidPolicy = errors.New("peerdrift: invalid policy")
	// ErrInvalidAdvert indicates malformed peer advert fields.
	ErrInvalidAdvert = errors.New("peerdrift: invalid peer advert")
	// ErrInvalidEndpoint indicates disallowed scheme, host, port, or IP scope.
	ErrInvalidEndpoint = errors.New("peerdrift: invalid advert endpoint")
	// ErrAdvertExpired indicates expired, future-dated, or excessive-TTL advert.
	ErrAdvertExpired = errors.New("peerdrift: peer advert expired or skew exceeded")
	// ErrInvalidSignature indicates missing, unpinned, or invalid Ed25519 sig.
	ErrInvalidSignature = errors.New("peerdrift: invalid advert signature")
	// ErrInvalidSample indicates invalid IDs, self-sampling, or empty/huge vectors.
	ErrInvalidSample = errors.New("peerdrift: invalid shard drift sample")
	// ErrVectorLengthMismatch indicates reference and observed lengths differ.
	ErrVectorLengthMismatch = errors.New("peerdrift: reference and observed vector length mismatch")
	// ErrNonFiniteValue indicates NaN or Inf in input vectors or computed metrics.
	ErrNonFiniteValue = errors.New("peerdrift: non-finite floating-point value")
	// ErrDuplicateSampler indicates duplicate sampler peer ID in a quorum set.
	ErrDuplicateSampler = errors.New("peerdrift: duplicate sampler peer id")
	// ErrTooManySamplers indicates report slice exceeded MaxSamplerReports.
	ErrTooManySamplers = errors.New("peerdrift: too many sampler reports")
	// ErrInvalidReport indicates mismatched target/stage/model or invalid report.
	ErrInvalidReport = errors.New("peerdrift: invalid drift report")
)

// PeeringPolicy controls opt-in Nexus automatic peering advert admission.
type PeeringPolicy struct {
	Enabled               bool
	AllowPrivateEndpoints bool
	MaxTTL                time.Duration
	MaxClockSkew          time.Duration
	AllowedModels         map[string]struct{}
	TrustedPeers          map[string]ed25519.PublicKey
}

// DefaultPeeringPolicy returns the safe default with Enabled=false and private
// endpoint literals blocked.
func DefaultPeeringPolicy() PeeringPolicy {
	return PeeringPolicy{
		Enabled:               DefaultAutoPeeringEnabled,
		AllowPrivateEndpoints: false,
		MaxTTL:                DefaultMaxAdvertTTL,
		MaxClockSkew:          DefaultMaxClockSkew,
	}
}

// PeerAdvert describes a signed Nexus shard-stage peering advertisement.
type PeerAdvert struct {
	PeerID          string
	ProtocolVersion uint16
	ModelDigest     string
	ShardStart      uint16
	ShardEnd        uint16
	Endpoints       []string
	IssuedAtUnix    int64
	ExpiresAtUnix   int64
	PubKey          []byte
	Signature       []byte
}

// CanonicalAdvertBytes encodes all signed advert fields using length-prefixed
// framing and a domain separation tag.
func CanonicalAdvertBytes(a PeerAdvert) ([]byte, error) {
	if err := validateAdvertShape(a); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString(advertDomainTag)
	writeLenStr(&buf, a.PeerID)
	var num [8]byte
	binary.BigEndian.PutUint16(num[:2], a.ProtocolVersion)
	buf.Write(num[:2])
	writeLenStr(&buf, a.ModelDigest)
	binary.BigEndian.PutUint16(num[:2], a.ShardStart)
	buf.Write(num[:2])
	binary.BigEndian.PutUint16(num[:2], a.ShardEnd)
	buf.Write(num[:2])
	binary.BigEndian.PutUint32(num[:4], uint32(len(a.Endpoints)))
	buf.Write(num[:4])
	for _, ep := range a.Endpoints {
		writeLenStr(&buf, ep)
	}
	binary.BigEndian.PutUint64(num[:], uint64(a.IssuedAtUnix))
	buf.Write(num[:])
	binary.BigEndian.PutUint64(num[:], uint64(a.ExpiresAtUnix))
	buf.Write(num[:])
	return buf.Bytes(), nil
}

// SignPeerAdvert returns a copy of a signed with priv.
func SignPeerAdvert(a PeerAdvert, priv ed25519.PrivateKey) (PeerAdvert, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return PeerAdvert{}, ErrInvalidSignature
	}
	canonical, err := CanonicalAdvertBytes(a)
	if err != nil {
		return PeerAdvert{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	out := a
	out.PubKey = append([]byte(nil), pub...)
	out.Signature = ed25519.Sign(priv, canonical)
	return out, nil
}

// ValidatePeerAdvert enforces opt-in admission, endpoint hardening, TTL/skew
// limits, optional model/peer allow-lists, and Ed25519 signature verification.
func ValidatePeerAdvert(policy PeeringPolicy, a PeerAdvert, now time.Time) error {
	// SECURITY: automatic peering stays off unless explicitly opted in.
	if !policy.Enabled {
		return ErrAutoPeeringDisabled
	}
	maxTTL := policy.MaxTTL
	if maxTTL == 0 {
		maxTTL = DefaultMaxAdvertTTL
	}
	if maxTTL < 0 || maxTTL > MaxAllowedAdvertTTL {
		return ErrInvalidPolicy
	}
	maxSkew := policy.MaxClockSkew
	if maxSkew == 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if maxSkew < 0 || maxSkew > MaxAllowedClockSkew {
		return ErrInvalidPolicy
	}

	if err := validateAdvertShape(a); err != nil {
		return err
	}
	if len(policy.AllowedModels) > 0 {
		if _, ok := policy.AllowedModels[a.ModelDigest]; !ok {
			return fmt.Errorf("%w: model digest not allow-listed", ErrInvalidAdvert)
		}
	}
	for _, ep := range a.Endpoints {
		if err := validateEndpoint(ep, policy.AllowPrivateEndpoints); err != nil {
			return err
		}
	}

	nowUTC := now.UTC()
	issued := time.Unix(a.IssuedAtUnix, 0).UTC()
	expires := time.Unix(a.ExpiresAtUnix, 0).UTC()
	if expires.Sub(issued) <= 0 || expires.Sub(issued) > maxTTL {
		return ErrAdvertExpired
	}
	if issued.After(nowUTC.Add(maxSkew)) || !expires.After(nowUTC) {
		return ErrAdvertExpired
	}

	if len(a.PubKey) != ed25519.PublicKeySize || len(a.Signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	verifyKey := ed25519.PublicKey(a.PubKey)
	if len(policy.TrustedPeers) > 0 {
		pinned, ok := policy.TrustedPeers[a.PeerID]
		if !ok || len(pinned) != ed25519.PublicKeySize || !bytes.Equal(pinned, a.PubKey) {
			return ErrInvalidSignature
		}
		verifyKey = pinned
	}
	canonical, err := CanonicalAdvertBytes(a)
	if err != nil {
		return err
	}
	if !ed25519.Verify(verifyKey, canonical, a.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// DriftPolicy configures L1/Linf drift tolerances and quarantine quorum count.
type DriftPolicy struct {
	MaxL1Mean        float64
	MaxLInf          float64
	QuarantineQuorum int
}

// DefaultDriftPolicy returns conservative defaults for activation drift checks.
func DefaultDriftPolicy() DriftPolicy {
	return DriftPolicy{
		MaxL1Mean:        DefaultMaxL1Mean,
		MaxLInf:          DefaultMaxLInf,
		QuarantineQuorum: DefaultQuarantineQuorum,
	}
}

// ShardSample holds paired activation vectors from a redundant shard sample.
type ShardSample struct {
	StageID       string
	TargetPeerID  string
	SamplerPeerID string
	ModelDigest   string
	Reference     []float64
	Observed      []float64
}

// DriftReport records computed L1/Linf drift metrics and gate verdict.
type DriftReport struct {
	StageID       string
	TargetPeerID  string
	SamplerPeerID string
	ModelDigest   string
	SampleLen     int
	L1Sum         float64
	L1Mean        float64
	LInf          float64
	Drifted       bool
	Reason        string
}

// ScoreDrift compares reference and observed shard activations using L1 mean
// and Linf norms, rejecting NaN/Inf, self-sampling, and mismatched lengths.
func ScoreDrift(policy DriftPolicy, sample ShardSample) (DriftReport, error) {
	if err := validateDriftPolicy(policy); err != nil {
		return DriftReport{}, err
	}
	if !validID(sample.StageID) || !validID(sample.TargetPeerID) || !validID(sample.SamplerPeerID) {
		return DriftReport{}, ErrInvalidSample
	}
	if !validNonZeroHex64(sample.ModelDigest) {
		return DriftReport{}, ErrInvalidSample
	}
	// SECURITY: peers may not certify their own shard-stage outputs.
	if strings.EqualFold(sample.TargetPeerID, sample.SamplerPeerID) {
		return DriftReport{}, ErrInvalidSample
	}
	n := len(sample.Reference)
	if n == 0 || n > MaxSampleVectorLen || len(sample.Observed) > MaxSampleVectorLen {
		return DriftReport{}, ErrInvalidSample
	}
	if n != len(sample.Observed) {
		return DriftReport{}, ErrVectorLengthMismatch
	}

	var l1Sum float64
	var lInf float64
	for i := 0; i < n; i++ {
		ref := sample.Reference[i]
		obs := sample.Observed[i]
		if !isFinite(ref) || !isFinite(obs) {
			return DriftReport{}, ErrNonFiniteValue
		}
		diff := math.Abs(ref - obs)
		if !isFinite(diff) {
			return DriftReport{}, ErrNonFiniteValue
		}
		if diff > lInf {
			lInf = diff
		}
		l1Sum += diff
		if !isFinite(l1Sum) {
			return DriftReport{}, ErrNonFiniteValue
		}
	}
	l1Mean := l1Sum / float64(n)
	if !isFinite(l1Mean) {
		return DriftReport{}, ErrNonFiniteValue
	}

	l1Breach := l1Mean > policy.MaxL1Mean
	lInfBreach := lInf > policy.MaxLInf
	drifted := l1Breach || lInfBreach
	reason := "within_tolerance"
	switch {
	case l1Breach && lInfBreach:
		reason = "l1_and_linf_exceeded"
	case l1Breach:
		reason = "l1_mean_exceeded"
	case lInfBreach:
		reason = "linf_exceeded"
	}

	return DriftReport{
		StageID:       sample.StageID,
		TargetPeerID:  sample.TargetPeerID,
		SamplerPeerID: sample.SamplerPeerID,
		ModelDigest:   sample.ModelDigest,
		SampleLen:     n,
		L1Sum:         l1Sum,
		L1Mean:        l1Mean,
		LInf:          lInf,
		Drifted:       drifted,
		Reason:        reason,
	}, nil
}

// QuorumAssessment aggregates redundant sampler verdicts for one target peer.
type QuorumAssessment struct {
	StageID          string
	TargetPeerID     string
	ModelDigest      string
	TotalSamplers    int
	DriftedCount     int
	QuarantineQuorum int
	Quarantine       bool
	DriftedSamplers  []string
	HealthySamplers  []string
}

// AssessQuorumQuarantine triggers quarantine once at least QuarantineQuorum
// distinct non-target samplers report drift exceeding L1/Linf thresholds.
func AssessQuorumQuarantine(policy DriftPolicy, reports []DriftReport) (QuorumAssessment, error) {
	if err := validateDriftPolicy(policy); err != nil {
		return QuorumAssessment{}, err
	}
	if len(reports) == 0 {
		return QuorumAssessment{}, ErrInvalidReport
	}
	if len(reports) > MaxSamplerReports {
		return QuorumAssessment{}, ErrTooManySamplers
	}

	first := reports[0]
	if !validID(first.StageID) || !validID(first.TargetPeerID) || !validNonZeroHex64(first.ModelDigest) {
		return QuorumAssessment{}, ErrInvalidReport
	}

	seen := make(map[string]struct{}, len(reports))
	driftedList := make([]string, 0, len(reports))
	healthyList := make([]string, 0, len(reports))

	for _, r := range reports {
		if !validID(r.StageID) || !validID(r.TargetPeerID) || !validID(r.SamplerPeerID) || !validNonZeroHex64(r.ModelDigest) {
			return QuorumAssessment{}, ErrInvalidReport
		}
		if r.StageID != first.StageID || r.TargetPeerID != first.TargetPeerID || r.ModelDigest != first.ModelDigest {
			return QuorumAssessment{}, ErrInvalidReport
		}
		if strings.EqualFold(r.SamplerPeerID, r.TargetPeerID) {
			return QuorumAssessment{}, ErrInvalidReport
		}
		if r.SampleLen <= 0 || r.SampleLen > MaxSampleVectorLen ||
			!isFinite(r.L1Sum) || !isFinite(r.L1Mean) || !isFinite(r.LInf) ||
			r.L1Sum < 0 || r.L1Mean < 0 || r.LInf < 0 {
			return QuorumAssessment{}, ErrInvalidReport
		}
		norm := strings.ToLower(r.SamplerPeerID)
		if _, dup := seen[norm]; dup {
			return QuorumAssessment{}, ErrDuplicateSampler
		}
		seen[norm] = struct{}{}

		// Re-evaluate against policy tolerances so caller cannot spoof Drifted=false.
		isDrifted := r.Drifted || r.L1Mean > policy.MaxL1Mean || r.LInf > policy.MaxLInf
		if isDrifted {
			driftedList = append(driftedList, r.SamplerPeerID)
		} else {
			healthyList = append(healthyList, r.SamplerPeerID)
		}
	}

	sort.Strings(driftedList)
	sort.Strings(healthyList)
	driftedCount := len(driftedList)

	return QuorumAssessment{
		StageID:          first.StageID,
		TargetPeerID:     first.TargetPeerID,
		ModelDigest:      first.ModelDigest,
		TotalSamplers:    len(reports),
		DriftedCount:     driftedCount,
		QuarantineQuorum: policy.QuarantineQuorum,
		Quarantine:       driftedCount >= policy.QuarantineQuorum,
		DriftedSamplers:  driftedList,
		HealthySamplers:  healthyList,
	}, nil
}

func validateAdvertShape(a PeerAdvert) error {
	if !validID(a.PeerID) || a.ProtocolVersion != ProtocolVersion || !validNonZeroHex64(a.ModelDigest) {
		return ErrInvalidAdvert
	}
	if a.ShardEnd < a.ShardStart || a.ShardEnd >= MaxShardStages {
		return ErrInvalidAdvert
	}
	if len(a.Endpoints) == 0 || len(a.Endpoints) > MaxAdvertisedEndpoints {
		return ErrInvalidAdvert
	}
	if a.IssuedAtUnix <= 0 || a.ExpiresAtUnix <= a.IssuedAtUnix {
		return ErrAdvertExpired
	}
	return nil
}

func validateEndpoint(raw string, allowPrivate bool) error {
	if raw == "" || len(raw) > MaxEndpointBytes || strings.TrimSpace(raw) != raw {
		return ErrInvalidEndpoint
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f {
			return ErrInvalidEndpoint
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ErrInvalidEndpoint
	}
	// SECURITY: permit encrypted peer transport schemes only (CWE-319).
	switch u.Scheme {
	case "https", "quic", "tls":
	default:
		return ErrInvalidEndpoint
	}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" || portStr == "" {
		return ErrInvalidEndpoint
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return ErrInvalidEndpoint
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		// SECURITY: block non-routable IP literals by default (CWE-918).
		if !allowPrivate && (addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified()) {
			return ErrInvalidEndpoint
		}
		return nil
	}
	if !allowPrivate && strings.EqualFold(host, "localhost") {
		return ErrInvalidEndpoint
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' {
			continue
		}
		return ErrInvalidEndpoint
	}
	return nil
}

func validateDriftPolicy(p DriftPolicy) error {
	if !isFinite(p.MaxL1Mean) || !isFinite(p.MaxLInf) || p.MaxL1Mean < 0 || p.MaxLInf < 0 {
		return ErrInvalidPolicy
	}
	if p.QuarantineQuorum < 1 || p.QuarantineQuorum > MaxSamplerReports {
		return ErrInvalidPolicy
	}
	return nil
}

func writeLenStr(buf *bytes.Buffer, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	buf.Write(lenBuf[:])
	buf.WriteString(s)
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func validNonZeroHex64(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if c != '0' {
				allZero = false
			}
			continue
		}
		return false
	}
	return !allZero
}
