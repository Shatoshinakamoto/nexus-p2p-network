// File: P2P-AI-Nodes/Go/internal/sandbox/lab_approvals_test.go
// Purpose: tests for per-run tool approvals in a lab job (B5 part 2, 2026-12-12): the signed lab spec's
//
//	approve_tools list is validated, passed to the lab engine as P2P_LAB_APPROVED_TOOLS and recorded in the
//	runner's signed attestation; the operator's extra gates (require_approval -> P2P_LAB_REQUIRE_APPROVAL, 2026-12-12)
//	take the same path.
//
// Security checks covered: bounded, pattern-checked, duplicate-free list (CWE-20, CWE-770); a job env value cannot
// approve a tool (only the signed spec can, NIST AC-3); the attestation records the approvals (NIST AU-10).
// Dependencies: Go standard library and the package's test helpers (lab_test.go).
package sandbox

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseLabSpecApprovals(t *testing.T) {
	s, err := parseLabSpec(map[string]any{"engine": "native", "approve_tools": []any{"whatweb", "nmap"}})
	if err != nil || !reflect.DeepEqual(s.ApprovedTools, []string{"nmap", "whatweb"}) {
		t.Fatalf("valid approvals: %v %+v", err, s)
	}
	if s, err := parseLabSpec(map[string]any{"engine": "native"}); err != nil || s.ApprovedTools != nil {
		t.Fatalf("no approvals: %v %+v", err, s)
	}
	many := make([]any, MaxLabApprovedTools+1)
	for i := range many {
		many[i] = fmt.Sprintf("tool%d", i)
	}
	for name, v := range map[string]any{
		"not a list":     "whatweb",
		"too many":       many,
		"not a string":   []any{1.0},
		"bad id":         []any{"what web"},
		"path":           []any{"../x"},
		"upper case":     []any{"WhatWeb"},
		"empty":          []any{""},
		"repeated":       []any{"nmap", "nmap"},
		"too long":       []any{strings.Repeat("a", 65)},
		"shell":          []any{"x;rm"},
		"null in list":   []any{nil},
		"object in list": []any{map[string]any{"id": "nmap"}},
	} {
		if _, err := parseLabSpec(map[string]any{"engine": "native", "approve_tools": v}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRunLabApprovalsAttested(t *testing.T) {
	s := &Server{Lab: testLab(t, true)}
	// SECURITY: a job env value cannot approve a tool; only the signed lab spec can (AC-3).
	job := &Job{JobID: "j2", Lab: &LabSpec{Engine: "native"}, Env: map[string]string{"P2P_LAB_APPROVED_TOOLS": "sqlmap"}}
	if _, _, _, err := s.runLab(job, func() (*Evidence, error) {
		if _, set := job.Env["P2P_LAB_APPROVED_TOOLS"]; set {
			t.Error("a job-set approval reached the lab engine")
		}
		return &Evidence{JobID: "j2", Status: "succeeded"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	job = &Job{JobID: "j3", Lab: &LabSpec{Engine: "native", ApprovedTools: []string{"nmap", "whatweb"}}, Env: map[string]string{}}
	_, att, code, err := s.runLab(job, func() (*Evidence, error) {
		if got := job.Env["P2P_LAB_APPROVED_TOOLS"]; got != "nmap,whatweb" {
			t.Errorf("engine saw approvals %q", got)
		}
		return &Evidence{JobID: "j3", Status: "succeeded"}, nil
	})
	if err != nil || code != "" {
		t.Fatalf("runLab: %v %s", err, code)
	}
	a, err := VerifyAttestation(s.Lab.PublicKeyHex(), att)
	if err != nil || !reflect.DeepEqual(a.ApprovedTools, []string{"nmap", "whatweb"}) {
		t.Fatalf("attestation approvals: %v %+v", err, a)
	}
}

// TestParseLabSpecRequireApproval: the operator's extra approval gates (require_approval, 2026-12-12) take the
// same bounded, pattern-checked, duplicate-free shape as approve_tools (CWE-20, CWE-770).
func TestParseLabSpecRequireApproval(t *testing.T) {
	s, err := parseLabSpec(map[string]any{"engine": "native", "require_approval": []any{"rea", "checksec"},
		"approve_tools": []any{"rea"}})
	if err != nil || !reflect.DeepEqual(s.RequireApproval, []string{"checksec", "rea"}) || !reflect.DeepEqual(s.ApprovedTools, []string{"rea"}) {
		t.Fatalf("valid spec: %v %+v", err, s)
	}
	if s, err := parseLabSpec(map[string]any{"engine": "native"}); err != nil || s.RequireApproval != nil {
		t.Fatalf("none: %v %+v", err, s)
	}
	many := make([]any, MaxLabApprovedTools+1)
	for i := range many {
		many[i] = fmt.Sprintf("tool%d", i)
	}
	for name, v := range map[string]any{
		"not a list": "rea", "too many": many, "bad id": []any{"r ea"}, "path": []any{"../x"},
		"repeated": []any{"rea", "rea"}, "upper case": []any{"REA"}, "not a string": []any{true},
	} {
		if _, err := parseLabSpec(map[string]any{"engine": "native", "require_approval": v}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestRunLabRequireApprovalAttested: only the signed spec sets P2P_LAB_REQUIRE_APPROVAL (a job env value is
// dropped, so a job can neither add nor remove the gates; NIST AC-3), and the attestation records them (AU-10).
func TestRunLabRequireApprovalAttested(t *testing.T) {
	s := &Server{Lab: testLab(t, true)}
	job := &Job{JobID: "j4", Lab: &LabSpec{Engine: "native"}, Env: map[string]string{"P2P_LAB_REQUIRE_APPROVAL": ""}}
	_, att, _, err := s.runLab(job, func() (*Evidence, error) {
		if _, set := job.Env["P2P_LAB_REQUIRE_APPROVAL"]; set {
			t.Error("a job-set value reached the lab engine")
		}
		return &Evidence{JobID: "j4", Status: "succeeded"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if a, err := VerifyAttestation(s.Lab.PublicKeyHex(), att); err != nil || a.RequireApproval != nil {
		t.Fatalf("no gates attested: %v %+v", err, a)
	}
	job = &Job{JobID: "j5", Lab: &LabSpec{Engine: "native", RequireApproval: []string{"rea"}}, Env: map[string]string{"P2P_LAB_REQUIRE_APPROVAL": "nothing"}}
	_, att, code, err := s.runLab(job, func() (*Evidence, error) {
		if got := job.Env["P2P_LAB_REQUIRE_APPROVAL"]; got != "rea" {
			t.Errorf("engine saw gates %q", got)
		}
		return &Evidence{JobID: "j5", Status: "succeeded"}, nil
	})
	if err != nil || code != "" {
		t.Fatalf("runLab: %v %s", err, code)
	}
	a, err := VerifyAttestation(s.Lab.PublicKeyHex(), att)
	if err != nil || !reflect.DeepEqual(a.RequireApproval, []string{"rea"}) {
		t.Fatalf("attested gates: %v %+v", err, a)
	}
}
