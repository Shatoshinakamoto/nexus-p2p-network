// File: P2P-AI-Nodes/Go/internal/sandbox/lab_approvals_test.go
// Purpose: tests for per-run tool approvals in a lab job (B5 part 2, 2026-12-12): the signed lab spec's
//
//	approve_tools list is validated, passed to the lab engine as P2P_LAB_APPROVED_TOOLS and recorded in the
//	runner's signed attestation.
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
