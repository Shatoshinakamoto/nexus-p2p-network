// =============================================================================
// File: P2P-AI-Gateways/Go/internal/egressguard/egressguard.go
// Purpose: Security guardrails for outbound relay/egress and privileged control
//          actions (docs/production-readiness.md:32/34,
//          docs/features/egress-proxy.md:173/174,
//          docs/features/reach-post-quantum.md):
//            1. Post-quantum key-exchange requirement gate (post_quantum_required)
//               verifying TLS 1.3 + X25519MLKEM768 without trusting self-reported labels.
//            2. Strict IP/CIDR classifier rejecting loopback, link-local, RFC1918,
//               metadata, CGNAT, ULA, multicast, reserved, and transition ranges
//               with code address_not_allowed.
//            3. Role and MFA step-up verifier requiring strong recent MFA for
//               apply/admin actions.
//
// Capability contract:
//   - needs: Go standard library only (crypto/tls, errors, fmt, net/netip,
//            strings, time)
//   - fails: ErrInvalidConfig, ErrInvalidInput
//   - provide: HandshakeInfo, PQDecision, CheckPostQuantum, CheckTLSState,
//              AddrDecision, ClassifyIP, ClassifyAddr, ClassifyCIDR,
//              StepUpPolicy, DefaultStepUpPolicy, Principal, StepUpDecision,
//              AuthorizeAction
//
// Security:
//   - CWE-918 / NIST SC-7 / AC-4: unmaps IPv4-mapped IPv6 addresses, rejects
//     IPv6 zone IDs, blocks CIDR supernets overlapping forbidden prefixes, and
//     rejects NAT64/6to4/Teredo transition ranges.
//   - CWE-295 / CWE-327 / FIPS 203: enforces TLS 1.3 with X25519MLKEM768 when
//     requirePQ is true; never trusts string labels over CurveID.
//   - CWE-287 / CWE-306 / CWE-863 / NIST SP 800-63B: deny-by-default RBAC and
//     mandatory phishing-resistant/TOTP MFA step-up window for apply and admin.
//   - CWE-20 / CWE-400: bounds string inputs, policy durations, and allowed
//     MFA method sets.
// =============================================================================

package egressguard

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	// CodeOK indicates a passing security check.
	CodeOK = "ok"
	// CodePostQuantumRequired matches docs/features/egress-proxy.md:173.
	CodePostQuantumRequired = "post_quantum_required"
	// CodeAddressNotAllowed matches docs/features/egress-proxy.md:174.
	CodeAddressNotAllowed = "address_not_allowed"

	// Key-exchange display labels matching docs/features/reach-post-quantum.md.
	KXPostQuantumHybrid = "post-quantum hybrid"
	KXClassical         = "classical"
	KXUnknown           = "unknown"

	// Roles accepted by AuthorizeAction (deny by default).
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"

	// Actions accepted by AuthorizeAction (closed allow-list).
	ActionRead  = "read"
	ActionWrite = "write"
	ActionApply = "apply"
	ActionAdmin = "admin"

	// Fixed audit refusal codes for step-up authorization.
	CodeForbiddenRole        = "forbidden_role"
	CodeMFARequired          = "mfa_required"
	CodeMFAExpired           = "mfa_expired"
	CodeMFAMethodUnsupported = "mfa_method_unsupported"
	CodeInvalidAction        = "invalid_action"
	CodeInvalidPrincipal     = "invalid_principal"

	// DefaultMaxMFAAge is the default step-up freshness window for apply/admin.
	DefaultMaxMFAAge = 5 * time.Minute
	// MaxAllowedMFAAge caps the configurable MFA step-up window (CWE-613).
	MaxAllowedMFAAge = 15 * time.Minute
	// MaxAllowedClockSkew caps permissible forward clock skew on MFA timestamps.
	MaxAllowedClockSkew = 30 * time.Second
	// MaxPrincipalIDLen caps principal identifier length (CWE-20).
	MaxPrincipalIDLen = 128
	// MaxRawAddrLen caps IP or CIDR text length before parsing (CWE-20 / CWE-400).
	MaxRawAddrLen = 64
)

var (
	// ErrInvalidConfig is returned when StepUpPolicy bounds are invalid.
	ErrInvalidConfig = errors.New("egressguard: invalid config")
	// ErrInvalidInput is returned when a required timestamp argument is unset.
	ErrInvalidInput = errors.New("egressguard: invalid input")
)

type blockedRange struct {
	prefix netip.Prefix
	detail string
}

// blockedPrefixes enumerates every non-global, private, metadata, CGNAT,
// multicast, reserved, or transition range blocked by ClassifyAddr/ClassifyCIDR.
var blockedPrefixes = []blockedRange{
	// Explicit cloud metadata endpoints checked first for precise audit detail.
	{netip.MustParsePrefix("169.254.169.254/32"), "metadata"},
	{netip.MustParsePrefix("169.254.170.2/32"), "metadata"},
	{netip.MustParsePrefix("100.100.100.200/32"), "metadata"},
	{netip.MustParsePrefix("fd00:ec2::254/128"), "metadata"},

	// IPv4 non-public ranges.
	{netip.MustParsePrefix("0.0.0.0/8"), "unspecified"},
	{netip.MustParsePrefix("10.0.0.0/8"), "rfc1918"},
	{netip.MustParsePrefix("100.64.0.0/10"), "cgnat"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link_local"},
	{netip.MustParsePrefix("172.16.0.0/12"), "rfc1918"},
	{netip.MustParsePrefix("192.0.0.0/24"), "reserved"},
	{netip.MustParsePrefix("192.0.2.0/24"), "reserved"},
	{netip.MustParsePrefix("192.168.0.0/16"), "rfc1918"},
	{netip.MustParsePrefix("198.18.0.0/15"), "reserved"},
	{netip.MustParsePrefix("198.51.100.0/24"), "reserved"},
	{netip.MustParsePrefix("203.0.113.0/24"), "reserved"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved"},
	{netip.MustParsePrefix("255.255.255.255/32"), "reserved"},

	// IPv6 non-public and transition ranges (preventing embedded private IPv4 bypasses).
	{netip.MustParsePrefix("::/128"), "unspecified"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("::ffff:0:0/96"), "transition_prefix"},
	{netip.MustParsePrefix("64:ff9b::/96"), "transition_prefix"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "transition_prefix"},
	{netip.MustParsePrefix("2001::/32"), "transition_prefix"},
	{netip.MustParsePrefix("2001:db8::/32"), "reserved"},
	{netip.MustParsePrefix("2002::/16"), "transition_prefix"},
	{netip.MustParsePrefix("fc00::/7"), "ipv6_ula"},
	{netip.MustParsePrefix("fe80::/10"), "link_local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// HandshakeInfo holds the negotiated TLS version and key-exchange curve ID.
type HandshakeInfo struct {
	Version uint16
	CurveID tls.CurveID
}

// PQDecision reports the classified key exchange and whether policy allowed it.
type PQDecision struct {
	Allowed     bool
	KeyExchange string
	Code        string
	Detail      string
}

// CheckPostQuantum enforces TLS 1.3 with X25519MLKEM768 when requirePQ is true.
// Security: evaluates only the negotiated Version and CurveID, never self-reported
// label strings (CWE-295, CWE-327, FIPS 203).
func CheckPostQuantum(info HandshakeInfo, requirePQ bool) PQDecision {
	label := classifyKeyExchange(info)
	if !requirePQ {
		return PQDecision{
			Allowed:     true,
			KeyExchange: label,
			Code:        CodeOK,
			Detail:      "post_quantum_optional",
		}
	}
	if info.Version == tls.VersionTLS13 && info.CurveID == tls.X25519MLKEM768 {
		return PQDecision{
			Allowed:     true,
			KeyExchange: KXPostQuantumHybrid,
			Code:        CodeOK,
			Detail:      "hybrid_x25519_mlkem768",
		}
	}
	detail := "missing_hybrid_key_exchange"
	if info.Version == 0 {
		detail = "no_tls_handshake"
	} else if info.Version < tls.VersionTLS13 {
		detail = "tls_below_1_3"
	}
	return PQDecision{
		Allowed:     false,
		KeyExchange: label,
		Code:        CodePostQuantumRequired,
		Detail:      detail,
	}
}

// CheckTLSState adapts a stdlib tls.ConnectionState to CheckPostQuantum.
func CheckTLSState(state tls.ConnectionState, requirePQ bool) PQDecision {
	if !state.HandshakeComplete {
		return CheckPostQuantum(HandshakeInfo{}, requirePQ)
	}
	return CheckPostQuantum(HandshakeInfo{
		Version: state.Version,
		CurveID: state.CurveID,
	}, requirePQ)
}

func classifyKeyExchange(info HandshakeInfo) string {
	if info.Version == 0 {
		return KXUnknown
	}
	if info.Version < tls.VersionTLS13 {
		return KXClassical
	}
	if info.CurveID == tls.X25519MLKEM768 {
		return KXPostQuantumHybrid
	}
	if info.CurveID == tls.X25519 || info.CurveID == tls.CurveP256 || info.CurveID == tls.CurveP384 || info.CurveID == tls.CurveP521 {
		return KXClassical
	}
	return KXUnknown
}

// AddrDecision reports whether an IP or CIDR target is globally routable and allowed.
type AddrDecision struct {
	Allowed bool
	Code    string
	Detail  string
}

// ClassifyAddr validates a parsed netip.Addr against all disallowed ranges.
// Security: rejects invalid addresses, IPv6 zone IDs, and unmaps IPv4-mapped
// IPv6 literals before evaluating blocked prefixes (CWE-918).
func ClassifyAddr(addr netip.Addr) AddrDecision {
	if !addr.IsValid() {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "invalid_addr"}
	}
	if addr.Zone() != "" {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "zone_not_allowed"}
	}
	// SECURITY: unmap ::ffff:a.b.c.d so IPv4 loopback/private/metadata cannot bypass IPv4 rules.
	unmapped := addr.Unmap()
	for _, b := range blockedPrefixes {
		if b.prefix.Contains(unmapped) {
			// Distinguish unmapped IPv4-mapped IPv6 private/loopback from pure transition prefixes.
			if addr.Is4In6() && b.prefix.Addr().Is4() {
				return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: b.detail}
			}
			if !addr.Is4In6() {
				return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: b.detail}
			}
		}
	}
	if addr.Is4In6() {
		// Any remaining IPv4-mapped IPv6 address (even public IPv4) is refused for strictness.
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "transition_prefix"}
	}
	if !unmapped.IsGlobalUnicast() {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "non_global"}
	}
	return AddrDecision{Allowed: true, Code: CodeOK, Detail: "public_global"}
}

// ClassifyIP parses a raw IP string (bounded to MaxRawAddrLen) and classifies it.
func ClassifyIP(raw string) AddrDecision {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > MaxRawAddrLen {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "invalid_addr"}
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "invalid_addr"}
	}
	return ClassifyAddr(addr)
}

// ClassifyCIDR parses a raw CIDR prefix and rejects it if its masked range
// overlaps any forbidden range (blocking supernets like 0.0.0.0/0 or 127.0.0.0/7).
// Security: CWE-918 SSRF and allow-list smuggling protection.
func ClassifyCIDR(raw string) AddrDecision {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > MaxRawAddrLen {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "invalid_cidr"}
	}
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "invalid_cidr"}
	}
	masked := prefix.Masked()
	if masked.Addr().Zone() != "" {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "zone_not_allowed"}
	}
	for _, b := range blockedPrefixes {
		if masked.Overlaps(b.prefix) {
			return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: b.detail}
		}
	}
	if !masked.Addr().IsGlobalUnicast() {
		return AddrDecision{Allowed: false, Code: CodeAddressNotAllowed, Detail: "non_global"}
	}
	return AddrDecision{Allowed: true, Code: CodeOK, Detail: "public_global_cidr"}
}

// defaultAllowedMFAMethods lists NIST SP 800-63B approved strong authenticators.
var defaultAllowedMFAMethods = map[string]struct{}{
	"totp":     {},
	"webauthn": {},
	"passkey":  {},
	"fido2":    {},
}

// StepUpPolicy configures MFA step-up verification for privileged actions.
type StepUpPolicy struct {
	MaxMFAAge          time.Duration
	MaxClockSkew       time.Duration
	RequireMFAForWrite bool
	AllowedMFAMethods  []string
}

// DefaultStepUpPolicy enforces a 5-minute strong-MFA window for apply and admin actions.
func DefaultStepUpPolicy() StepUpPolicy {
	return StepUpPolicy{
		MaxMFAAge:          DefaultMaxMFAAge,
		MaxClockSkew:       MaxAllowedClockSkew,
		RequireMFAForWrite: false,
		AllowedMFAMethods:  []string{"totp", "webauthn", "passkey", "fido2"},
	}
}

// Principal describes an authenticated caller's role and recent MFA assertion.
type Principal struct {
	ID                 string
	Role               string
	MFAVerified        bool
	MFAMethod          string
	MFAAuthenticatedAt time.Time
	MFAActionScope     string
}

// StepUpDecision records the authorization verdict and audit code.
type StepUpDecision struct {
	Allowed        bool
	Code           string
	Detail         string
	StepUpRequired bool
}

func validPrincipalID(raw string) bool {
	if len(raw) == 0 || len(raw) > MaxPrincipalIDLen {
		return false
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

func buildAllowedMFASet(methods []string) (map[string]struct{}, error) {
	if len(methods) == 0 {
		out := make(map[string]struct{}, len(defaultAllowedMFAMethods))
		for m := range defaultAllowedMFAMethods {
			out[m] = struct{}{}
		}
		return out, nil
	}
	out := make(map[string]struct{}, len(methods))
	for _, m := range methods {
		norm := strings.ToLower(strings.TrimSpace(m))
		if _, approved := defaultAllowedMFAMethods[norm]; !approved {
			return nil, fmt.Errorf("%w: unsupported MFA method %q in policy", ErrInvalidConfig, m)
		}
		out[norm] = struct{}{}
	}
	return out, nil
}

func roleAllows(role, action string) bool {
	switch role {
	case RoleViewer:
		return action == ActionRead
	case RoleOperator:
		return action == ActionRead || action == ActionWrite || action == ActionApply
	case RoleAdmin:
		return action == ActionRead || action == ActionWrite || action == ActionApply || action == ActionAdmin
	default:
		return false
	}
}

// AuthorizeAction enforces deny-by-default RBAC and mandatory recent strong MFA
// for apply and admin actions (and optionally write actions).
//
// Security:
//   - apply and admin actions unconditionally require verified strong MFA within
//     MaxMFAAge regardless of RequireMFAForWrite (CWE-287, CWE-306, CWE-863).
//   - Rejects weak methods (e.g., sms, email), future timestamps beyond MaxClockSkew,
//     stale assertions, and mismatched action scopes.
func AuthorizeAction(policy StepUpPolicy, principal Principal, action string, now time.Time) (StepUpDecision, error) {
	if policy.MaxMFAAge <= 0 || policy.MaxMFAAge > MaxAllowedMFAAge {
		return StepUpDecision{}, fmt.Errorf("%w: MaxMFAAge=%s out of (0,%s]", ErrInvalidConfig, policy.MaxMFAAge, MaxAllowedMFAAge)
	}
	if policy.MaxClockSkew < 0 || policy.MaxClockSkew > MaxAllowedClockSkew {
		return StepUpDecision{}, fmt.Errorf("%w: MaxClockSkew=%s out of [0,%s]", ErrInvalidConfig, policy.MaxClockSkew, MaxAllowedClockSkew)
	}
	allowedMFA, err := buildAllowedMFASet(policy.AllowedMFAMethods)
	if err != nil {
		return StepUpDecision{}, err
	}
	if now.IsZero() {
		return StepUpDecision{}, fmt.Errorf("%w: now must be non-zero", ErrInvalidInput)
	}

	if !validPrincipalID(principal.ID) {
		return StepUpDecision{Allowed: false, Code: CodeInvalidPrincipal, Detail: "invalid_principal_id"}, nil
	}

	act := strings.ToLower(strings.TrimSpace(action))
	if act != ActionRead && act != ActionWrite && act != ActionApply && act != ActionAdmin {
		return StepUpDecision{Allowed: false, Code: CodeInvalidAction, Detail: "unknown_action"}, nil
	}

	role := strings.ToLower(strings.TrimSpace(principal.Role))
	if !roleAllows(role, act) {
		return StepUpDecision{Allowed: false, Code: CodeForbiddenRole, Detail: "role_not_authorized"}, nil
	}

	needsMFA := act == ActionApply || act == ActionAdmin || (act == ActionWrite && policy.RequireMFAForWrite)
	if !needsMFA {
		return StepUpDecision{Allowed: true, Code: CodeOK, Detail: "authorized_no_stepup", StepUpRequired: false}, nil
	}

	if !principal.MFAVerified {
		return StepUpDecision{Allowed: false, Code: CodeMFARequired, Detail: "mfa_not_verified", StepUpRequired: true}, nil
	}
	method := strings.ToLower(strings.TrimSpace(principal.MFAMethod))
	if _, ok := allowedMFA[method]; !ok {
		return StepUpDecision{Allowed: false, Code: CodeMFAMethodUnsupported, Detail: "mfa_method_rejected", StepUpRequired: true}, nil
	}
	if principal.MFAAuthenticatedAt.IsZero() {
		return StepUpDecision{Allowed: false, Code: CodeMFAExpired, Detail: "mfa_timestamp_missing", StepUpRequired: true}, nil
	}
	age := now.Sub(principal.MFAAuthenticatedAt)
	if age < -policy.MaxClockSkew {
		return StepUpDecision{Allowed: false, Code: CodeMFAExpired, Detail: "mfa_timestamp_future", StepUpRequired: true}, nil
	}
	if age > policy.MaxMFAAge {
		return StepUpDecision{Allowed: false, Code: CodeMFAExpired, Detail: "mfa_window_expired", StepUpRequired: true}, nil
	}
	if scope := strings.ToLower(strings.TrimSpace(principal.MFAActionScope)); scope != "" && scope != act {
		return StepUpDecision{Allowed: false, Code: CodeMFARequired, Detail: "mfa_scope_mismatch", StepUpRequired: true}, nil
	}

	return StepUpDecision{Allowed: true, Code: CodeOK, Detail: "authorized_stepup_verified", StepUpRequired: true}, nil
}
