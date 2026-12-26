package agent

import "testing"

func TestApprovalTypesAndDigest(t *testing.T) {
	if !ApprovalIDRe.MatchString("apr_0123456789abcdef0123456789abcdef") || ApprovalIDRe.MatchString("apr_BAD") {
		t.Fatal("ApprovalIDRe mismatch")
	}
	d1 := ArgsDigest(map[string]any{"b": 2, "a": 1})
	d2 := ArgsDigest(map[string]any{"a": 1, "b": 2})
	if d1 != d2 || !DigestRe.MatchString(d1) {
		t.Fatalf("ArgsDigest not canonical: %q vs %q", d1, d2)
	}
}
