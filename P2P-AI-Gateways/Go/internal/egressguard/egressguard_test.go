package egressguard

import (
	"crypto/tls"
	"errors"
	"testing"
	"time"
)

func TestCheckPostQuantumGate(t *testing.T) {
	// Required mode accepts only TLS 1.3 + X25519MLKEM768.
	dec := CheckPostQuantum(HandshakeInfo{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, true)
	if !dec.Allowed || dec.KeyExchange != KXPostQuantumHybrid || dec.Code != CodeOK {
		t.Fatalf("expected hybrid PQ allowed, got %+v", dec)
	}

	// Classical X25519 on TLS 1.3 is refused when required, allowed when optional.
	dec = CheckPostQuantum(HandshakeInfo{Version: tls.VersionTLS13, CurveID: tls.X25519}, true)
	if dec.Allowed || dec.KeyExchange != KXClassical || dec.Code != CodePostQuantumRequired {
		t.Fatalf("expected post_quantum_required for X25519, got %+v", dec)
	}
	dec = CheckPostQuantum(HandshakeInfo{Version: tls.VersionTLS13, CurveID: tls.X25519}, false)
	if !dec.Allowed || dec.KeyExchange != KXClassical {
		t.Fatalf("expected optional classical allowed, got %+v", dec)
	}

	// TLS 1.2 and incomplete handshake fail closed when required.
	dec = CheckPostQuantum(HandshakeInfo{Version: tls.VersionTLS12, CurveID: tls.X25519MLKEM768}, true)
	if dec.Allowed || dec.Code != CodePostQuantumRequired || dec.Detail != "tls_below_1_3" {
		t.Fatalf("expected tls_below_1_3 refusal, got %+v", dec)
	}
	dec = CheckTLSState(tls.ConnectionState{HandshakeComplete: false, Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, true)
	if dec.Allowed || dec.Code != CodePostQuantumRequired || dec.Detail != "no_tls_handshake" {
		t.Fatalf("expected no_tls_handshake refusal, got %+v", dec)
	}
}

func TestClassifyIPAndCIDR(t *testing.T) {
	blockedIPs := []struct {
		raw    string
		detail string
	}{
		{"127.0.0.1", "loopback"},
		{"::1", "loopback"},
		{"::ffff:127.0.0.1", "loopback"},
		{"169.254.10.2", "link_local"},
		{"fe80::1", "link_local"},
		{"10.0.0.5", "rfc1918"},
		{"172.16.0.1", "rfc1918"},
		{"192.168.1.1", "rfc1918"},
		{"::ffff:10.1.2.3", "rfc1918"},
		{"169.254.169.254", "metadata"},
		{"100.100.100.200", "metadata"},
		{"fd00:ec2::254", "metadata"},
		{"100.64.0.1", "cgnat"},
		{"fc00::1", "ipv6_ula"},
		{"224.0.0.1", "multicast"},
		{"64:ff9b::10.0.0.1", "transition_prefix"},
		{"2002:7f00:0001::", "transition_prefix"},
		{"fe80::1%eth0", "zone_not_allowed"},
		{"not-an-ip", "invalid_addr"},
	}
	for _, tc := range blockedIPs {
		d := ClassifyIP(tc.raw)
		if d.Allowed || d.Code != CodeAddressNotAllowed || d.Detail != tc.detail {
			t.Fatalf("ClassifyIP(%q) = %+v, want denied %q", tc.raw, d, tc.detail)
		}
	}

	// Global unicast public addresses pass.
	for _, okIP := range []string{"93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"} {
		d := ClassifyIP(okIP)
		if !d.Allowed || d.Code != CodeOK {
			t.Fatalf("ClassifyIP(%q) unexpectedly denied: %+v", okIP, d)
		}
	}

	// Broad CIDR supernets overlapping blocked ranges must fail closed.
	for _, badCIDR := range []string{"0.0.0.0/0", "127.0.0.0/7", "8.0.0.0/6", "10.0.0.0/7", "100.64.0.0/10", "169.254.169.254/32", "::/0"} {
		d := ClassifyCIDR(badCIDR)
		if d.Allowed || d.Code != CodeAddressNotAllowed {
			t.Fatalf("ClassifyCIDR(%q) unexpectedly allowed: %+v", badCIDR, d)
		}
	}
	// Clean public CIDR passes.
	if d := ClassifyCIDR("93.184.216.0/24"); !d.Allowed || d.Code != CodeOK {
		t.Fatalf("ClassifyCIDR public failed: %+v", d)
	}
}

func TestAuthorizeActionRoleAndMFAStepUp(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	policy := DefaultStepUpPolicy()

	// Viewer read succeeds without MFA; viewer apply is denied by role.
	dec, err := AuthorizeAction(policy, Principal{ID: "u-viewer", Role: RoleViewer}, ActionRead, now)
	if err != nil || !dec.Allowed || dec.StepUpRequired {
		t.Fatalf("viewer read failed: dec=%+v err=%v", dec, err)
	}
	dec, err = AuthorizeAction(policy, Principal{ID: "u-viewer", Role: RoleViewer, MFAVerified: true, MFAMethod: "passkey", MFAAuthenticatedAt: now}, ActionApply, now)
	if err != nil || dec.Allowed || dec.Code != CodeForbiddenRole {
		t.Fatalf("viewer apply should fail role check: dec=%+v err=%v", dec, err)
	}

	// Operator apply requires recent strong MFA.
	dec, err = AuthorizeAction(policy, Principal{ID: "u-op", Role: RoleOperator, MFAVerified: false}, ActionApply, now)
	if err != nil || dec.Allowed || dec.Code != CodeMFARequired {
		t.Fatalf("operator apply without MFA should fail: dec=%+v err=%v", dec, err)
	}

	// Weak SMS MFA is rejected.
	dec, err = AuthorizeAction(policy, Principal{ID: "u-op", Role: RoleOperator, MFAVerified: true, MFAMethod: "sms", MFAAuthenticatedAt: now}, ActionApply, now)
	if err != nil || dec.Allowed || dec.Code != CodeMFAMethodUnsupported {
		t.Fatalf("weak MFA method should fail: dec=%+v err=%v", dec, err)
	}

	// Expired MFA assertion is rejected.
	dec, err = AuthorizeAction(policy, Principal{
		ID: "u-admin", Role: RoleAdmin, MFAVerified: true, MFAMethod: "totp",
		MFAAuthenticatedAt: now.Add(-6 * time.Minute),
	}, ActionAdmin, now)
	if err != nil || dec.Allowed || dec.Code != CodeMFAExpired {
		t.Fatalf("expired MFA should fail: dec=%+v err=%v", dec, err)
	}

	// Future MFA timestamp beyond skew is rejected.
	dec, err = AuthorizeAction(policy, Principal{
		ID: "u-admin", Role: RoleAdmin, MFAVerified: true, MFAMethod: "webauthn",
		MFAAuthenticatedAt: now.Add(2 * time.Minute),
	}, ActionAdmin, now)
	if err != nil || dec.Allowed || dec.Code != CodeMFAExpired {
		t.Fatalf("future MFA should fail: dec=%+v err=%v", dec, err)
	}

	// Scope mismatch is rejected.
	dec, err = AuthorizeAction(policy, Principal{
		ID: "u-admin", Role: RoleAdmin, MFAVerified: true, MFAMethod: "passkey",
		MFAAuthenticatedAt: now.Add(-1 * time.Minute), MFAActionScope: ActionApply,
	}, ActionAdmin, now)
	if err != nil || dec.Allowed || dec.Code != CodeMFARequired || dec.Detail != "mfa_scope_mismatch" {
		t.Fatalf("mismatched scope should fail: dec=%+v err=%v", dec, err)
	}

	// Valid recent passkey MFA succeeds for admin action.
	dec, err = AuthorizeAction(policy, Principal{
		ID: "u-admin", Role: RoleAdmin, MFAVerified: true, MFAMethod: "passkey",
		MFAAuthenticatedAt: now.Add(-2 * time.Minute), MFAActionScope: ActionAdmin,
	}, ActionAdmin, now)
	if err != nil || !dec.Allowed || !dec.StepUpRequired || dec.Code != CodeOK {
		t.Fatalf("valid admin step-up failed: dec=%+v err=%v", dec, err)
	}

	// Policy rejecting weak method fails closed.
	badPolicy := DefaultStepUpPolicy()
	badPolicy.AllowedMFAMethods = []string{"sms"}
	if _, err := AuthorizeAction(badPolicy, Principal{ID: "u-admin", Role: RoleAdmin}, ActionAdmin, now); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for sms in policy, got %v", err)
	}
}
