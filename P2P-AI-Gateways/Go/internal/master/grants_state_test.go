package master

import (
	"io"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestValidateRevokedIDs(t *testing.T) {
	re := regexp.MustCompile(`^g-[0-9a-f]{16}$`)
	if err := ValidateRevokedIDs("g-0123456789abcdef, ", re); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidateRevokedIDs("bad-id", re); err == nil {
		t.Fatal("expected invalid id rejected")
	}
}

func TestReadAndRestoreBody(t *testing.T) {
	req := httptest.NewRequest("POST", "/", strings.NewReader("payload"))
	b, ok := ReadAndRestoreBody(req, 7)
	if !ok || string(b) != "payload" {
		t.Fatalf("unexpected: %q %v", string(b), ok)
	}
	restored, err := io.ReadAll(req.Body)
	if err != nil || string(restored) != "payload" {
		t.Fatalf("body not restored: %q %v", string(restored), err)
	}
	big := httptest.NewRequest("POST", "/", strings.NewReader("12345678"))
	if _, ok := ReadAndRestoreBody(big, 7); ok {
		t.Fatal("expected oversized body rejected")
	}
}

func TestSortedGrantViews(t *testing.T) {
	seen := map[string]*GrantUse{
		"g-b": {Scope: "s2", Uses: 2},
		"g-a": {Scope: "s1", Uses: 1},
	}
	revoked := map[string]bool{"g-z": true, "g-a": true}
	out, rev := SortedGrantViews(seen, revoked)
	if len(out) != 2 || out[0]["id"] != "g-a" || out[0]["revoked"] != true || out[1]["id"] != "g-b" || out[1]["revoked"] != false {
		t.Fatalf("unexpected out: %+v", out)
	}
	if len(rev) != 2 || rev[0] != "g-a" || rev[1] != "g-z" {
		t.Fatalf("unexpected rev: %v", rev)
	}
}
