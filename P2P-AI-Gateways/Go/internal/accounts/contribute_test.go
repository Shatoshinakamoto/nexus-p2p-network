// File: contribute_test.go — tests for the "contribute" scope (PRC-B-31, docs/features/contributor-accounts.md): a
// contributor's token for one gateway, used there to bind node keys to the account.
//
// Security cases: contribute never rides along by default (least privilege, NIST AC-6), is refused at the service's
// own audience, is refused when the sign-in did not grant it (CWE-269), and is granted only to a multi-factor sign-in
// (NIST SP 800-63B AAL2, IA-2(1)).
package accounts

import (
	"strings"
	"testing"
)

func TestContributeScope(t *testing.T) {
	f := newFixture(t, nil)
	id, _ := f.createAccount("contrib@example.org")
	a := f.h.S.Store.accounts[id]
	_, x, serr := f.h.S.NewSession(a, "p2p-desktop", "t", append(append([]string{}, DefaultScopes...), ContributeScope), "127.0.0.1")
	if serr != nil {
		t.Fatal(serr)
	}
	// Default scopes at a gateway: contribute is left out.
	tok, scopes, e := f.h.S.IssueAccess(x, "gw-a", nil)
	if e != nil || contains(scopes, ContributeScope) {
		t.Fatalf("default token carries contribute: %v %v", scopes, e)
	}
	if c, err := Verify(tok, f.h.S.publicKeys(), "http://accounts.test", "gw-a", f.now); err != nil || c.HasScope(ContributeScope) {
		t.Fatalf("default token: %v", err)
	}
	// Asked for by name at a gateway: issued, with the pairwise subject of that gateway.
	tok, scopes, e = f.h.S.IssueAccess(x, "gw-a", []string{ContributeScope})
	if e != nil || len(scopes) != 1 || scopes[0] != ContributeScope {
		t.Fatalf("contribute token: %v %v", scopes, e)
	}
	c, err := Verify(tok, f.h.S.publicKeys(), "http://accounts.test", "gw-a", f.now)
	if err != nil || !c.HasScope(ContributeScope) || c.Sub != f.h.S.Keys.PairwiseSubject(id, "gw-a") {
		t.Fatalf("contribute claims: %+v %v", c, err)
	}
	// At the service itself: refused.
	if _, _, e := f.h.S.IssueAccess(x, "http://accounts.test", []string{ContributeScope}); e == nil || e.Code != "invalid_scope" {
		t.Fatalf("contribute at the issuer: %v", e)
	}
	// A session without the grant cannot get it.
	_, y, _ := f.h.S.NewSession(a, "p2p-desktop", "t2", DefaultScopes, "127.0.0.1")
	if _, _, e := f.h.S.IssueAccess(y, "gw-a", []string{ContributeScope}); e == nil || e.Code != "invalid_scope" {
		t.Fatalf("contribute without the grant: %v", e)
	}
	if !MFAOnlyScope(ContributeScope) || !MFAOnlyScope(OperateScope) || MFAOnlyScope("chat") {
		t.Fatal("MFAOnlyScope")
	}
}

// TestContributeNeedsMultiFactor: a sign-in that asks for "contribute" with a password alone is refused and audited;
// with password plus TOTP it is issued.
func TestContributeNeedsMultiFactor(t *testing.T) {
	f := newFixture(t, nil)
	id, otp := f.createAccount("contrib2@example.org")
	q := authQuery("p2p-desktop", "http://127.0.0.1:53111/cb")
	q.Set("scope", "chat contribute")
	resp, body := f.signIn(noRedirect(), q, "contrib2@example.org", otp, "")
	if resp.StatusCode != 403 || !strings.Contains(body, "passkey or an authenticator code") {
		t.Fatalf("password-only contribute sign-in: %d", resp.StatusCode)
	}
	if !strings.Contains(f.logs.String(), "contribute_needs_mfa") {
		t.Fatal("refusal not audited")
	}
	sec, _ := NewTOTPSecret()
	raw, _ := b32.DecodeString(sec)
	f.h.S.Store.accounts[id].TOTP = sec
	resp, _ = f.signIn(noRedirect(), q, "contrib2@example.org", otp, totpCode(raw, f.now.Unix()/30))
	if resp.StatusCode != 303 {
		t.Fatalf("password + TOTP contribute sign-in: %d", resp.StatusCode)
	}
}
