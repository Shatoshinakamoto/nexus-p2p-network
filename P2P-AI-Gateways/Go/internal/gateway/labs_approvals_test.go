// File: P2P-AI-Gateways/Go/internal/gateway/labs_approvals_test.go
// Purpose: tests for per-run lab tool approvals (POST /v1/labs approve_tools, B5 part 2, 2026-12-12).
//
// Security checks covered: deny by default (GATEWAY_OFFLINE_LAB_APPROVABLE empty approves nothing, NIST AC-6);
// bounded, pattern-checked, duplicate-free ids (CWE-20, CWE-770); start-up refuses a bad allow-list (fail closed);
// the runner's signed attestation must name exactly the approved tools (NIST AU-10, AC-3); the operator's extra
// approval gates (GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL, 2026-12-12) are validated, signed and attested the same way.
// Dependencies: Go standard library, the nodes module's labattest package.
package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/labattest"
)

func labBody(approve any) Map {
	b := Map{"engine": "native", "inputs": []any{Map{"file_id": "x", "name": "app.har"}}, "authorization": Map{"statement": "own_code"}}
	if approve != nil {
		b["approve_tools"] = approve
	}
	return b
}

func TestParseLabApprovals(t *testing.T) {
	g := labGateway()
	// SECURITY: deny by default: with the operator list empty, no tool can be approved.
	if _, _, _, e := g.parseLabRequest(labBody([]any{"whatweb"})); e == nil || e.status != 403 {
		t.Fatalf("approval accepted with an empty operator list: %v", e)
	}
	// No approvals is always fine, and an empty list means none.
	for _, v := range []any{nil, []any{}} {
		if _, _, auth, e := g.parseLabRequest(labBody(v)); e != nil || auth.Approved != nil {
			t.Fatalf("%v: %v %v", v, e, auth.Approved)
		}
	}
	g.Cfg.OfflineLabApprovable = []string{"whatweb", "nmap"}
	_, _, auth, e := g.parseLabRequest(labBody([]any{"whatweb", "nmap"}))
	if e != nil || !reflect.DeepEqual(auth.Approved, []string{"nmap", "whatweb"}) {
		t.Fatalf("listed tools: %v %v", e, auth.Approved)
	}
	if _, _, _, e := g.parseLabRequest(labBody([]any{"sqlmap"})); e == nil || e.status != 403 {
		t.Fatalf("an unlisted tool was approvable: %v", e)
	}
	g.Cfg.OfflineLabApprovable = []string{"all"}
	if _, _, _, e := g.parseLabRequest(labBody([]any{"sqlmap"})); e != nil {
		t.Fatalf("all: %v", e)
	}
	many := make([]any, maxLabApprovals+1)
	for i := range many {
		many[i] = fmt.Sprintf("t%d", i)
	}
	for name, v := range map[string]any{
		"not a list": "whatweb", "too many": many, "number": []any{1.0}, "space": []any{"what web"},
		"path": []any{"../x"}, "upper": []any{"WhatWeb"}, "repeat": []any{"nmap", "nmap"},
		"long": []any{strings.Repeat("a", 65)}, "url": []any{"http://x"}, "empty id": []any{""},
	} {
		if _, _, _, e := g.parseLabRequest(labBody(v)); e == nil || e.status != 400 {
			t.Errorf("%s: %v", name, e)
		}
	}
}

func TestOfflineLabApprovableConfig(t *testing.T) {
	for _, bad := range [][]string{{"all", "nmap"}, {"Nmap"}, {"a b"}, {"../x"}} {
		c := DefaultConfig()
		c.OfflineLabApprovable = bad
		if err := validRunConfig(&c); err == nil || !strings.Contains(err.Error(), "GATEWAY_OFFLINE_LAB_APPROVABLE") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	for _, good := range [][]string{nil, {"all"}, {"whatweb", "nmap"}} {
		c := DefaultConfig()
		c.OfflineLabApprovable = good
		if err := validRunConfig(&c); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_OFFLINE_LAB_APPROVABLE": " WhatWeb , nmap "}
	c, err := ConfigFromEnv(func(k string) string { return env[k] })
	if err != nil || !reflect.DeepEqual(c.OfflineLabApprovable, []string{"whatweb", "nmap"}) {
		t.Fatalf("env: %v %v", err, c.OfflineLabApprovable)
	}
	if DefaultConfig().OfflineLabApprovable != nil {
		t.Fatal("the default must approve nothing")
	}
}

// SECURITY: the signed record must list exactly the approved tools (NIST AU-10).
func TestVerifyLabAttestationApprovals(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	pubHex := hex.EncodeToString(pub)
	g := &Gateway{attach: &nodeAttach{peers: map[string]*attachedPeer{
		"peer1": {peerID: "peer1", sandbox: &sandboxCaps{Lab: &labCaps{Pubkey: pubHex}}},
	}}}
	signed := func(tools []string) Map {
		return Map{"result": Map{"lab_attestation": Map(labattest.Sign(priv, labattest.Attestation{V: 1, JobID: "lab-1",
			Engine: "native", PreOK: true, PostOK: true, Pubkey: pubHex, ApprovedTools: tools}))}}
	}
	if _, e := g.verifyLabAttestation("peer1", "lab-1", "native", []string{"nmap", "whatweb"}, nil, signed([]string{"nmap", "whatweb"})); e != nil {
		t.Fatalf("matching approvals refused: %v", e)
	}
	for name, c := range map[string]struct{ want, got []string }{
		"runner added one":   {[]string{"whatweb"}, []string{"sqlmap", "whatweb"}},
		"runner dropped one": {[]string{"nmap", "whatweb"}, []string{"whatweb"}},
		"none asked":         {nil, []string{"whatweb"}},
		"none attested":      {[]string{"whatweb"}, nil},
	} {
		if _, e := g.verifyLabAttestation("peer1", "lab-1", "native", c.want, nil, signed(c.got)); e == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestOfflineLabRequireApprovalConfig covers GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL (2026-12-12): off by default,
// read lower-cased and sorted, tool ids only (no "all"), each once, at most maxLabApprovals; anything else stops
// start-up (CWE-20, CWE-770, fail closed).
func TestOfflineLabRequireApprovalConfig(t *testing.T) {
	if DefaultConfig().OfflineLabRequireApproval != nil {
		t.Fatal("the default must add no approval gates")
	}
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_ENROLL_TOKEN": enroll,
		"GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL": " REA , checksec "}
	c, err := ConfigFromEnv(func(k string) string { return env[k] })
	if err != nil || !reflect.DeepEqual(c.OfflineLabRequireApproval, []string{"checksec", "rea"}) {
		t.Fatalf("env: %v %v", err, c.OfflineLabRequireApproval)
	}
	many := make([]string, maxLabApprovals+1)
	for i := range many {
		many[i] = fmt.Sprintf("t%02d", i)
	}
	for _, bad := range [][]string{{"all"}, {"Rea"}, {"a b"}, {"../x"}, {"rea", "rea"}, many} {
		c := DefaultConfig()
		c.OfflineLabRequireApproval = bad
		if err := validRunConfig(&c); err == nil || !strings.Contains(err.Error(), "GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	for _, good := range [][]string{nil, {"rea"}, {"checksec", "rea"}, many[:maxLabApprovals]} {
		c := DefaultConfig()
		c.OfflineLabRequireApproval = good
		if err := validRunConfig(&c); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
}

// TestLabJobSpecRequireApproval: the signed lab object carries the operator's extra gates only when set, so the
// default job keeps the shape older runners accept, and approvals and gates stay separate lists.
func TestLabJobSpecRequireApproval(t *testing.T) {
	g := labGateway()
	if got := g.labJobSpec("native", nil); !reflect.DeepEqual(got, Map{"engine": "native"}) {
		t.Fatalf("default spec: %v", got)
	}
	g.Cfg.OfflineLabRequireApproval = []string{"rea"}
	got := g.labJobSpec("native", []string{"rea"})
	want := Map{"engine": "native", "approve_tools": []any{"rea"}, "require_approval": []any{"rea"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("spec: %v", got)
	}
}

// SECURITY: the signed record must show exactly this gateway's extra approval gates, so a runner that dropped
// (or invented) them cannot return a report as if they applied (NIST AU-10, AC-6).
func TestVerifyLabAttestationRequireApproval(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	pubHex := hex.EncodeToString(pub)
	g := &Gateway{attach: &nodeAttach{peers: map[string]*attachedPeer{
		"peer1": {peerID: "peer1", sandbox: &sandboxCaps{Lab: &labCaps{Pubkey: pubHex}}},
	}}}
	signed := func(req []string) Map {
		return Map{"result": Map{"lab_attestation": Map(labattest.Sign(priv, labattest.Attestation{V: 1, JobID: "lab-1",
			Engine: "native", PreOK: true, PostOK: true, Pubkey: pubHex, RequireApproval: req}))}}
	}
	if _, e := g.verifyLabAttestation("peer1", "lab-1", "native", nil, []string{"rea"}, signed([]string{"rea"})); e != nil {
		t.Fatalf("matching gates refused: %v", e)
	}
	for name, c := range map[string]struct{ want, got []string }{
		"runner dropped them": {[]string{"rea"}, nil},
		"runner dropped one":  {[]string{"checksec", "rea"}, []string{"rea"}},
		"runner added one":    {nil, []string{"rea"}},
	} {
		if _, e := g.verifyLabAttestation("peer1", "lab-1", "native", nil, c.want, signed(c.got)); e == nil || e.status != 422 {
			t.Errorf("%s: %v", name, e)
		}
	}
}
