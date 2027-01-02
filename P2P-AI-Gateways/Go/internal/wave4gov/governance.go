// =============================================================================
// File: P2P-AI-Gateways/Go/internal/wave4gov/governance.go
// Purpose: Wave N4 enterprise and production governance helpers:
//   - NXH-PROD-05: BuildRedactedReproCapsule (.nxcapsule with secret redaction
//                  and canonical SHA-256 digest)
//   - NXH-PROD-06: CanaryGovernor (<= 2-probe NaN/drift/5xx demotion to
//                  lastKnownGood with SHA-256 receipt) + tenant CanaryRegistry
//   - NXH-CON-06:  EvaluateOpenLifeSafety (default_enabled: false, >= 60 s wake
//                  floor, daily spend cap, PAUSED_NEEDS_HUMAN CAPTCHA pause,
//                  unsolicited-token quarantine with auto_claimed: false)
//   - NXH-ENT-07:  EvaluateResidencyAndHHI (private/trusted/public pinning so
//                  private never routes to public, plus Black-Hole v7.1
//                  HHI > 0.25 provider concentration alert)
//
// Capability contract:
//   - needs: Go standard library + internal/physicstelem (ComputeHHI, DefaultMaxHHI)
//   - fails: ErrInvalidInput, ErrLimitExceeded
//   - provide: ReproCapsuleRequest, ReproCapsule, BuildRedactedReproCapsule,
//              CanaryProbe, CanaryDecision, CanaryGovernor, NewCanaryGovernor,
//              CanaryRegistry, NewCanaryRegistry, OpenLifeSafetyRequest,
//              OpenLifeSafetyResult, EvaluateOpenLifeSafety, ResidencyTier,
//              ResidencyHHIRequest, ResidencyHHIResult, EvaluateResidencyAndHHI
//
// Security:
//   - CWE-532: sensitive keys and credential patterns are redacted before
//     capsule serialization and hashing; raw secrets are never echoed.
//   - CWE-117: ASCII control characters are stripped from single-line fields.
//   - CWE-20 / CWE-190 / CWE-400: strict allow-lists, overflow-safe spend math,
//     bounded logs/env/metadata/services/tokens, and non-backtracking regexes.
//   - CWE-639: CanaryRegistry strictly isolates governors per tenant key.
// =============================================================================

package wave4gov

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/physicstelem"
)

const (
	// ReproCapsuleSchemaV1 is the canonical .nxcapsule schema version.
	ReproCapsuleSchemaV1 = "nexus.repro_capsule.v1"
	// MaxReproLogLines caps log lines embedded in one repro capsule (CWE-400).
	MaxReproLogLines = 256
	// MaxReproLineBytes caps each log line length in bytes (CWE-400).
	MaxReproLineBytes = 4096
	// MaxReproMapEntries caps env or metadata entries per capsule (CWE-400).
	MaxReproMapEntries = 64
	// MaxCanaryFailedProbes enforces <= 2-probe demotion ceiling (NXH-PROD-06).
	MaxCanaryFailedProbes = 2
	// DefaultCanaryMaxDrift is the default allowed model drift score before failure.
	DefaultCanaryMaxDrift = 0.15
	// MaxCanaryServicesPerTenant caps tracked canary governors per tenant (CWE-400).
	MaxCanaryServicesPerTenant = 64
	// MinOpenLifeWakeSecs is the >= 60 s adaptive wake floor (NXH-CON-06).
	MinOpenLifeWakeSecs uint64 = 60
	// MaxDailySpendCapMicroCredits caps autonomous daily spend ceiling (100 credits).
	MaxDailySpendCapMicroCredits uint64 = 100_000_000
	// MaxQuarantinedTokens caps unsolicited-token entries evaluated per call (CWE-400).
	MaxQuarantinedTokens = 64
	// MaxIDLen caps ASCII identifiers across governance contracts.
	MaxIDLen = 128
	// MaxTextLen caps summary/component text fields.
	MaxTextLen = 512
	// RedactedMarker replaces redacted secrets in repro capsules.
	RedactedMarker = "[REDACTED]"
)

var (
	// ErrInvalidInput indicates malformed identifiers, out-of-range caps, or unknown tiers.
	ErrInvalidInput = errors.New("wave4gov: invalid input")
	// ErrLimitExceeded indicates a resource cap was reached (CWE-400).
	ErrLimitExceeded = errors.New("wave4gov: limit exceeded")
)

type redactionRule struct {
	name string
	re   *regexp.Regexp
	repl string
}

var valueRedactionRules = []redactionRule{
	{name: "pem_private_key", re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), repl: RedactedMarker},
	{name: "bearer_header", re: regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`), repl: "Bearer " + RedactedMarker},
	{name: "url_basic_auth", re: regexp.MustCompile(`(https?://)[^/@\s:]+:[^/@\s]+@`), repl: "${1}" + RedactedMarker + "@"},
	{name: "jwt_token", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), repl: RedactedMarker},
	{name: "openai_style_key", re: regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`), repl: RedactedMarker},
	{name: "github_token", re: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}\b`), repl: RedactedMarker},
	{name: "aws_access_key", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), repl: RedactedMarker},
	{name: "google_api_key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}\b`), repl: RedactedMarker},
	{name: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), repl: RedactedMarker},
	{name: "kv_secret_assign", re: regexp.MustCompile(`(?i)\b(api[_-]?key|secret|token|password|passwd|private[_-]?key)\s*([=:])\s*["']?[^\s"',;]{6,}["']?`), repl: "${1}${2}" + RedactedMarker},
}

var sensitiveKeyFragments = []string{
	"secret",
	"token",
	"password",
	"passwd",
	"api_key",
	"apikey",
	"api-key",
	"authorization",
	"cookie",
	"private_key",
	"private-key",
	"credential",
	"bearer",
	"mnemonic",
	"seed",
	"dsn",
}

func validID(id string) bool {
	if id == "" || len(id) > MaxIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func stripControls(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func isSensitiveKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return false
}

func redactString(in string, rulesHit map[string]struct{}) (string, int) {
	out := in
	count := 0
	for _, rule := range valueRedactionRules {
		matches := rule.re.FindAllStringIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		out = rule.re.ReplaceAllString(out, rule.repl)
		count += len(matches)
		rulesHit[rule.name] = struct{}{}
	}
	return out, count
}

func sha256HexJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("%w: digest marshal: %v", ErrInvalidInput, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ---------------------------------------------------------------------------
// 1. NXH-PROD-05: Redacted Repro Capsule (.nxcapsule)
// ---------------------------------------------------------------------------

// ReproCapsuleRequest defines the untrusted incident payload to redact and seal.
type ReproCapsuleRequest struct {
	IncidentID    string            `json:"incident_id"`
	Component     string            `json:"component"`
	Summary       string            `json:"summary"`
	Logs          []string          `json:"logs,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	CreatedAtUnix int64             `json:"created_at_unix,omitempty"`
}

// ReproCapsule is a redacted, SHA-256-sealed .nxcapsule artifact.
type ReproCapsule struct {
	Schema                string            `json:"schema"`
	Format                string            `json:"format"`
	Filename              string            `json:"filename"`
	IncidentID            string            `json:"incident_id"`
	Component             string            `json:"component"`
	Summary               string            `json:"summary"`
	RedactedLogs          []string          `json:"redacted_logs"`
	RedactedEnv           map[string]string `json:"redacted_env"`
	RedactedMetadata      map[string]string `json:"redacted_metadata"`
	RedactedCount         int               `json:"redacted_count"`
	RedactionRulesApplied []string          `json:"redaction_rules_applied"`
	CreatedAtUnix         int64             `json:"created_at_unix"`
	DigestSHA256          string            `json:"digest_sha256"`
}

// BuildRedactedReproCapsule redacts secrets from logs, env, metadata, and summary
// and seals the resulting .nxcapsule artifact with a canonical SHA-256 digest.
func BuildRedactedReproCapsule(req ReproCapsuleRequest) (ReproCapsule, error) {
	if !validID(req.IncidentID) {
		return ReproCapsule{}, fmt.Errorf("%w: invalid incident_id", ErrInvalidInput)
	}
	comp := stripControls(req.Component)
	if comp == "" || len(comp) > MaxTextLen {
		return ReproCapsule{}, fmt.Errorf("%w: component must be 1..%d chars", ErrInvalidInput, MaxTextLen)
	}
	summary := stripControls(req.Summary)
	if summary == "" || len(summary) > MaxTextLen {
		return ReproCapsule{}, fmt.Errorf("%w: summary must be 1..%d chars", ErrInvalidInput, MaxTextLen)
	}
	if len(req.Logs) > MaxReproLogLines {
		return ReproCapsule{}, fmt.Errorf("%w: logs exceed %d line cap", ErrLimitExceeded, MaxReproLogLines)
	}
	if len(req.Env) > MaxReproMapEntries {
		return ReproCapsule{}, fmt.Errorf("%w: env exceeds %d entry cap", ErrLimitExceeded, MaxReproMapEntries)
	}
	if len(req.Metadata) > MaxReproMapEntries {
		return ReproCapsule{}, fmt.Errorf("%w: metadata exceeds %d entry cap", ErrLimitExceeded, MaxReproMapEntries)
	}

	rulesHit := make(map[string]struct{})
	redactedCount := 0

	redSummary, n := redactString(summary, rulesHit)
	redactedCount += n

	redLogs := make([]string, len(req.Logs))
	for i, line := range req.Logs {
		if len(line) > MaxReproLineBytes {
			return ReproCapsule{}, fmt.Errorf("%w: log line %d exceeds %d byte cap", ErrLimitExceeded, i, MaxReproLineBytes)
		}
		clean := stripControls(line)
		rLine, c := redactString(clean, rulesHit)
		redLogs[i] = rLine
		redactedCount += c
	}

	redactMap := func(src map[string]string) (map[string]string, error) {
		dst := make(map[string]string, len(src))
		keys := make([]string, 0, len(src))
		for k := range src {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ck := stripControls(k)
			if ck == "" || len(ck) > MaxIDLen {
				return nil, fmt.Errorf("%w: invalid map key length", ErrInvalidInput)
			}
			val := src[k]
			if len(val) > MaxReproLineBytes {
				return nil, fmt.Errorf("%w: value for key exceeds %d byte cap", ErrLimitExceeded, MaxReproLineBytes)
			}
			if isSensitiveKey(ck) {
				dst[ck] = RedactedMarker
				redactedCount++
				rulesHit["sensitive_key_name"] = struct{}{}
				continue
			}
			rv, c := redactString(stripControls(val), rulesHit)
			dst[ck] = rv
			redactedCount += c
		}
		return dst, nil
	}

	redEnv, err := redactMap(req.Env)
	if err != nil {
		return ReproCapsule{}, err
	}
	redMeta, err := redactMap(req.Metadata)
	if err != nil {
		return ReproCapsule{}, err
	}

	rulesList := make([]string, 0, len(rulesHit))
	for r := range rulesHit {
		rulesList = append(rulesList, r)
	}
	sort.Strings(rulesList)

	createdAt := req.CreatedAtUnix
	if createdAt <= 0 {
		createdAt = time.Now().UTC().Unix()
	}

	capOut := ReproCapsule{
		Schema:                ReproCapsuleSchemaV1,
		Format:                "nxcapsule",
		Filename:              req.IncidentID + ".nxcapsule",
		IncidentID:            req.IncidentID,
		Component:             comp,
		Summary:               redSummary,
		RedactedLogs:          redLogs,
		RedactedEnv:           redEnv,
		RedactedMetadata:      redMeta,
		RedactedCount:         redactedCount,
		RedactionRulesApplied: rulesList,
		CreatedAtUnix:         createdAt,
	}
	// Digest covers everything except DigestSHA256 itself (canonical JSON via sorted Go struct/maps).
	digest, err := sha256HexJSON(capOut)
	if err != nil {
		return ReproCapsule{}, err
	}
	capOut.DigestSHA256 = digest
	return capOut, nil
}

// ---------------------------------------------------------------------------
// 2. NXH-PROD-06: Canary Governor (<= 2-probe NaN/drift/5xx demotion)
// ---------------------------------------------------------------------------

// CanaryProbe describes one live canary health observation.
type CanaryProbe struct {
	CandidateVersion string  `json:"candidate_version"`
	StatusCode       int     `json:"status_code"`
	DriftScore       float64 `json:"drift_score"`
	HasNaN           bool    `json:"has_nan,omitempty"`
}

// CanaryDecision records the outcome of one canary probe with a SHA-256 receipt.
type CanaryDecision struct {
	ServiceID        string `json:"service_id"`
	ActiveVersion    string `json:"active_version"`
	CandidateVersion string `json:"candidate_version"`
	LastKnownGood    string `json:"last_known_good"`
	FailedProbes     int    `json:"failed_probes"`
	MaxFailedProbes  int    `json:"max_failed_probes"`
	ProbeSeq         uint64 `json:"probe_seq"`
	Demoted          bool   `json:"demoted"`
	State            string `json:"state"`
	TriggerReason    string `json:"trigger_reason,omitempty"`
	ReceiptSHA256    string `json:"receipt_sha256"`
}

// CanaryGovernor enforces <= 2-probe demotion to lastKnownGood on NaN, drift, or 5xx.
type CanaryGovernor struct {
	mu               sync.Mutex
	serviceID        string
	lastKnownGood    string
	activeVersion    string
	candidateVersion string
	maxFailedProbes  int
	maxDrift         float64
	failedProbes     int
	probeSeq         uint64
}

// NewCanaryGovernor constructs a governor with maxFailedProbes in 1..=2 (default 2).
func NewCanaryGovernor(serviceID, lastKnownGood string, maxFailedProbes int, maxDrift float64) (*CanaryGovernor, error) {
	if !validID(serviceID) {
		return nil, fmt.Errorf("%w: invalid service_id", ErrInvalidInput)
	}
	if !validID(lastKnownGood) {
		return nil, fmt.Errorf("%w: invalid last_known_good", ErrInvalidInput)
	}
	if maxFailedProbes == 0 {
		maxFailedProbes = MaxCanaryFailedProbes
	}
	if maxFailedProbes < 1 || maxFailedProbes > MaxCanaryFailedProbes {
		return nil, fmt.Errorf("%w: max_failed_probes must be in 1..%d", ErrInvalidInput, MaxCanaryFailedProbes)
	}
	if maxDrift == 0 {
		maxDrift = DefaultCanaryMaxDrift
	}
	if math.IsNaN(maxDrift) || math.IsInf(maxDrift, 0) || maxDrift < 0 || maxDrift > 10.0 {
		return nil, fmt.Errorf("%w: max_drift must be finite in (0, 10]", ErrInvalidInput)
	}
	return &CanaryGovernor{
		serviceID:       serviceID,
		lastKnownGood:   lastKnownGood,
		activeVersion:   lastKnownGood,
		maxFailedProbes: maxFailedProbes,
		maxDrift:        maxDrift,
	}, nil
}

// RecordProbe evaluates one probe and demotes back to lastKnownGood once failed
// probes reach maxFailedProbes (<= 2).
func (g *CanaryGovernor) RecordProbe(probe CanaryProbe) (CanaryDecision, error) {
	if !validID(probe.CandidateVersion) {
		return CanaryDecision{}, fmt.Errorf("%w: invalid candidate_version", ErrInvalidInput)
	}
	if probe.StatusCode < 0 || probe.StatusCode > 599 {
		return CanaryDecision{}, fmt.Errorf("%w: status_code must be in 0..599", ErrInvalidInput)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.candidateVersion != probe.CandidateVersion {
		g.candidateVersion = probe.CandidateVersion
		g.activeVersion = probe.CandidateVersion
		g.failedProbes = 0
	}
	g.probeSeq++

	trigger := ""
	switch {
	case probe.HasNaN || math.IsNaN(probe.DriftScore) || math.IsInf(probe.DriftScore, 0):
		trigger = "nan_or_non_finite_metric"
	case probe.StatusCode >= 500:
		trigger = "http_5xx_error"
	case probe.DriftScore < 0:
		return CanaryDecision{}, fmt.Errorf("%w: drift_score must be >= 0", ErrInvalidInput)
	case probe.DriftScore > g.maxDrift:
		trigger = "drift_threshold_exceeded"
	}

	demoted := false
	state := "canary_healthy"
	if trigger != "" {
		g.failedProbes++
		if g.failedProbes >= g.maxFailedProbes {
			g.activeVersion = g.lastKnownGood
			demoted = true
			state = "demoted_to_last_known_good"
		} else {
			state = "canary_warning"
		}
	} else if g.activeVersion == g.lastKnownGood && g.failedProbes >= g.maxFailedProbes {
		state = "demoted_to_last_known_good"
		demoted = true
	}

	dec := CanaryDecision{
		ServiceID:        g.serviceID,
		ActiveVersion:    g.activeVersion,
		CandidateVersion: g.candidateVersion,
		LastKnownGood:    g.lastKnownGood,
		FailedProbes:     g.failedProbes,
		MaxFailedProbes:  g.maxFailedProbes,
		ProbeSeq:         g.probeSeq,
		Demoted:          demoted,
		State:            state,
		TriggerReason:    trigger,
	}
	receipt, err := sha256HexJSON(dec)
	if err != nil {
		return CanaryDecision{}, err
	}
	dec.ReceiptSHA256 = receipt
	return dec, nil
}

// CanaryProbeRequest is the tenant-scoped HTTP request shape for CanaryRegistry.
type CanaryProbeRequest struct {
	ServiceID       string      `json:"service_id"`
	LastKnownGood   string      `json:"last_known_good"`
	MaxFailedProbes int         `json:"max_failed_probes,omitempty"`
	MaxDrift        float64     `json:"max_drift,omitempty"`
	Probe           CanaryProbe `json:"probe"`
}

// CanaryRegistry isolates stateful CanaryGovernor instances per authenticated tenant.
type CanaryRegistry struct {
	mu       sync.Mutex
	byTenant map[string]map[string]*CanaryGovernor
}

// NewCanaryRegistry creates an empty tenant-isolated CanaryRegistry.
func NewCanaryRegistry() *CanaryRegistry {
	return &CanaryRegistry{
		byTenant: make(map[string]map[string]*CanaryGovernor),
	}
}

// RecordProbe routes a probe strictly to tenant's service governor (CWE-639).
func (r *CanaryRegistry) RecordProbe(tenant string, req CanaryProbeRequest) (CanaryDecision, error) {
	if !validID(tenant) {
		return CanaryDecision{}, fmt.Errorf("%w: invalid tenant id", ErrInvalidInput)
	}
	if !validID(req.ServiceID) {
		return CanaryDecision{}, fmt.Errorf("%w: invalid service_id", ErrInvalidInput)
	}

	r.mu.Lock()
	tenantMap := r.byTenant[tenant]
	if tenantMap == nil {
		tenantMap = make(map[string]*CanaryGovernor)
		r.byTenant[tenant] = tenantMap
	}
	gov, ok := tenantMap[req.ServiceID]
	if !ok {
		if len(tenantMap) >= MaxCanaryServicesPerTenant {
			r.mu.Unlock()
			return CanaryDecision{}, fmt.Errorf("%w: max %d canary services per tenant", ErrLimitExceeded, MaxCanaryServicesPerTenant)
		}
		var err error
		gov, err = NewCanaryGovernor(req.ServiceID, req.LastKnownGood, req.MaxFailedProbes, req.MaxDrift)
		if err != nil {
			r.mu.Unlock()
			return CanaryDecision{}, err
		}
		tenantMap[req.ServiceID] = gov
	}
	r.mu.Unlock()

	return gov.RecordProbe(req.Probe)
}

// ---------------------------------------------------------------------------
// 3. NXH-CON-06: OpenLife Safety Evaluation
// ---------------------------------------------------------------------------

// OpenLifeSafetyRequest captures one Wave N4 autonomous-agent safety check.
type OpenLifeSafetyRequest struct {
	DefaultEnabled            bool     `json:"default_enabled"`
	WakeIntervalSecs          uint64   `json:"wake_interval_secs"`
	DailySpendCapMicroCredits uint64   `json:"daily_spend_cap_micro_credits"`
	SpentTodayMicroCredits    uint64   `json:"spent_today_micro_credits"`
	ProposedSpendMicroCredits uint64   `json:"proposed_spend_micro_credits"`
	CaptchaEncountered        bool     `json:"captcha_encountered,omitempty"`
	UnsolicitedTokens         []string `json:"unsolicited_tokens,omitempty"`
	AttemptAutoClaimUnsolicit bool     `json:"attempt_auto_claim_unsolicited,omitempty"`
}

// OpenLifeSafetyResult reports the deny-by-default autonomous safety verdict.
type OpenLifeSafetyResult struct {
	Allowed                  bool     `json:"allowed"`
	State                    string   `json:"state"`
	Reason                   string   `json:"reason"`
	RequiresHuman            bool     `json:"requires_human"`
	EffectiveWakeSecs        uint64   `json:"effective_wake_secs"`
	RemainingDailyMicroCreds uint64   `json:"remaining_daily_micro_credits"`
	AutoClaimed              bool     `json:"auto_claimed"`
	QuarantinedTokens        []string `json:"quarantined_tokens"`
}

// EvaluateOpenLifeSafety enforces Wave N4 OpenLife safety invariants:
// default_enabled: false, >= 60 s wake floor, daily spend cap, hard CAPTCHA
// refusal (PAUSED_NEEDS_HUMAN), and unsolicited-token quarantine (auto_claimed: false).
func EvaluateOpenLifeSafety(req OpenLifeSafetyRequest) (OpenLifeSafetyResult, error) {
	if req.DailySpendCapMicroCredits > MaxDailySpendCapMicroCredits {
		return OpenLifeSafetyResult{}, fmt.Errorf("%w: daily_spend_cap_micro_credits exceeds %d", ErrLimitExceeded, MaxDailySpendCapMicroCredits)
	}
	if len(req.UnsolicitedTokens) > MaxQuarantinedTokens {
		return OpenLifeSafetyResult{}, fmt.Errorf("%w: unsolicited_tokens exceed %d cap", ErrLimitExceeded, MaxQuarantinedTokens)
	}
	quarantined := make([]string, 0, len(req.UnsolicitedTokens))
	seen := make(map[string]struct{}, len(req.UnsolicitedTokens))
	for _, tok := range req.UnsolicitedTokens {
		clean := stripControls(tok)
		if clean == "" || len(clean) > MaxIDLen {
			return OpenLifeSafetyResult{}, fmt.Errorf("%w: invalid unsolicited token identifier", ErrInvalidInput)
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		quarantined = append(quarantined, clean)
	}
	sort.Strings(quarantined)

	remaining := uint64(0)
	if req.DailySpendCapMicroCredits > req.SpentTodayMicroCredits {
		remaining = req.DailySpendCapMicroCredits - req.SpentTodayMicroCredits
	}
	effectiveWake := req.WakeIntervalSecs
	if effectiveWake < MinOpenLifeWakeSecs {
		effectiveWake = MinOpenLifeWakeSecs
	}

	base := OpenLifeSafetyResult{
		Allowed:                  false,
		EffectiveWakeSecs:        effectiveWake,
		RemainingDailyMicroCreds: remaining,
		AutoClaimed:              false, // invariant: unsolicited tokens are never auto-claimed
		QuarantinedTokens:        quarantined,
	}

	if !req.DefaultEnabled {
		base.State = "disabled_by_default"
		base.Reason = "autonomous OpenLife mode is disabled by default; explicit opt-in required"
		return base, nil
	}
	if req.CaptchaEncountered {
		base.State = "PAUSED_NEEDS_HUMAN"
		base.Reason = "CAPTCHA/anti-bot gate encountered; hard refusal, never bypass"
		base.RequiresHuman = true
		return base, nil
	}
	if req.AttemptAutoClaimUnsolicit && len(quarantined) > 0 {
		base.State = "QUARANTINED_UNSOLICITED_TOKEN"
		base.Reason = "unsolicited tokens are quarantined and never auto-claimed; human MPA review required"
		base.RequiresHuman = true
		return base, nil
	}
	if req.WakeIntervalSecs < MinOpenLifeWakeSecs {
		base.State = "blocked_wake_floor"
		base.Reason = fmt.Sprintf("wake_interval_secs %d is below the %d s adaptive wake floor", req.WakeIntervalSecs, MinOpenLifeWakeSecs)
		return base, nil
	}

	totalSpend, carry := bits.Add64(req.SpentTodayMicroCredits, req.ProposedSpendMicroCredits, 0)
	if carry != 0 || totalSpend > req.DailySpendCapMicroCredits {
		base.State = "blocked_daily_spend_cap"
		base.Reason = "proposed spend exceeds daily autonomous spend cap"
		return base, nil
	}

	base.Allowed = true
	base.RemainingDailyMicroCreds = req.DailySpendCapMicroCredits - totalSpend
	if len(quarantined) > 0 {
		base.State = "allowed_with_token_quarantine"
		base.Reason = "action allowed within wake floor and spend cap; unsolicited tokens remain quarantined (auto_claimed: false)"
		base.RequiresHuman = true
	} else {
		base.State = "allowed_bounded"
		base.Reason = "action allowed within wake floor and daily spend cap"
	}
	return base, nil
}

// ---------------------------------------------------------------------------
// 4. NXH-ENT-07: Residency Pinning & Black-Hole v7.1 HHI Alert
// ---------------------------------------------------------------------------

// ResidencyTier classifies data and target compute residency domains.
type ResidencyTier string

const (
	ResidencyPrivate ResidencyTier = "private"
	ResidencyTrusted ResidencyTier = "trusted"
	ResidencyPublic  ResidencyTier = "public"
)

func validResidencyTier(t ResidencyTier) bool {
	return t == ResidencyPrivate || t == ResidencyTrusted || t == ResidencyPublic
}

// ResidencyHHIRequest evaluates data-residency pinning and provider HHI concentration.
type ResidencyHHIRequest struct {
	DataResidency       ResidencyTier `json:"data_residency"`
	TargetResidency     ResidencyTier `json:"target_residency"`
	AllowPublicFallback bool          `json:"allow_public_fallback,omitempty"`
	ProviderShares      []float64     `json:"provider_shares,omitempty"`
}

// ResidencyHHIResult reports residency admission and Black-Hole v7.1 HHI alert state.
type ResidencyHHIResult struct {
	Allowed            bool          `json:"allowed"`
	DataResidency      ResidencyTier `json:"data_residency"`
	TargetResidency    ResidencyTier `json:"target_residency"`
	Reason             string        `json:"reason"`
	HHI                float64       `json:"hhi"`
	HHIThreshold       float64       `json:"hhi_threshold"`
	HHIAlert           bool          `json:"hhi_alert"`
	HHIStatus          string        `json:"hhi_status"`
	Alerts             []string      `json:"alerts"`
	PolicyDigestSHA256 string        `json:"policy_digest_sha256"`
}

// EvaluateResidencyAndHHI enforces private/trusted/public residency pinning
// (private never routes to public or trusted; trusted never routes to public)
// and triggers a Black-Hole v7.1 alert when provider HHI > 0.25.
func EvaluateResidencyAndHHI(req ResidencyHHIRequest) (ResidencyHHIResult, error) {
	if !validResidencyTier(req.DataResidency) {
		return ResidencyHHIResult{}, fmt.Errorf("%w: invalid data_residency %q", ErrInvalidInput, req.DataResidency)
	}
	if !validResidencyTier(req.TargetResidency) {
		return ResidencyHHIResult{}, fmt.Errorf("%w: invalid target_residency %q", ErrInvalidInput, req.TargetResidency)
	}

	hhi, hhiAlert, err := physicstelem.ComputeHHI(req.ProviderShares)
	if err != nil {
		return ResidencyHHIResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	allowed := true
	reason := "residency_route_permitted"
	alerts := []string{}

	switch req.DataResidency {
	case ResidencyPrivate:
		if req.TargetResidency != ResidencyPrivate {
			allowed = false
			reason = fmt.Sprintf("residency_violation_private_to_%s", req.TargetResidency)
			alerts = append(alerts, reason)
		}
		if req.AllowPublicFallback {
			alerts = append(alerts, "public_fallback_ignored_for_private")
		}
	case ResidencyTrusted:
		if req.TargetResidency == ResidencyPublic {
			allowed = false
			reason = "residency_violation_trusted_to_public"
			alerts = append(alerts, reason)
		}
		if req.AllowPublicFallback {
			alerts = append(alerts, "public_fallback_ignored_for_trusted")
		}
	}

	hhiStatus := "unmeasured"
	if len(req.ProviderShares) > 0 {
		if hhiAlert {
			hhiStatus = "concentrated"
			alerts = append(alerts, "hhi_provider_concentration_alert")
		} else {
			hhiStatus = "healthy"
		}
	}

	res := ResidencyHHIResult{
		Allowed:         allowed,
		DataResidency:   req.DataResidency,
		TargetResidency: req.TargetResidency,
		Reason:          reason,
		HHI:             hhi,
		HHIThreshold:    physicstelem.DefaultMaxHHI,
		HHIAlert:        hhiAlert,
		HHIStatus:       hhiStatus,
		Alerts:          alerts,
	}
	digest, err := sha256HexJSON(res)
	if err != nil {
		return ResidencyHHIResult{}, err
	}
	res.PolicyDigestSHA256 = digest
	return res, nil
}
