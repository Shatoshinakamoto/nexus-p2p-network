package registry

import (
	"math"
	"testing"
)

func TestTrustLeaf(t *testing.T) {
	if Trust(0) != TrustPublic || Trust(99).String() != "public" || Trust(99).Meets(TrustTrusted) {
		t.Fatal("Trust must fail closed to public")
	}
	for _, tc := range []struct {
		s    string
		want Trust
		ok   bool
	}{
		{"public", TrustPublic, true},
		{"trusted", TrustTrusted, true},
		{"private", TrustPrivate, true},
		{"Private", TrustPublic, false},
		{" private ", TrustPublic, false},
		{"", TrustPublic, false},
	} {
		got, ok := ParseTrust(tc.s)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("ParseTrust(%q) = (%v, %v), want (%v, %v)", tc.s, got, ok, tc.want, tc.ok)
		}
	}
	if StricterTrust(TrustTrusted, TrustPrivate) != TrustPrivate || StricterTrust(TrustTrusted, TrustPublic) != TrustTrusted {
		t.Fatal("StricterTrust must only raise")
	}
}

func TestParseClustersLeaf(t *testing.T) {
	cs, err := ParseClusters("edge:0, mid:12, apex:24", 64)
	if err != nil || len(cs) != 3 || cs[2].Name != "apex" || cs[2].MinGB != 64 {
		t.Fatalf("unexpected clusters: %v %v", cs, err)
	}
	for _, bad := range []string{"", "bad name:0", "a:10,b:10", "a:0,a:1", "distributed:0", "a:-1"} {
		if _, err := ParseClusters(bad, -1); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestReputationLeaf(t *testing.T) {
	e := &RepEntry{Good: 4, Bad: 0, At: 10}
	e.Decay(20, 10)
	if math.Abs(e.Good-2.0) > 1e-9 || e.At != 20 {
		t.Fatalf("unexpected decay: %+v", e)
	}
	want := (2.0 + RepPriorGood) / (2.0 + RepPriorGood + RepPriorBad)
	if math.Abs(e.Score()-want) > 1e-9 {
		t.Fatalf("score = %v, want %v", e.Score(), want)
	}
	if !RepWhyRe.MatchString("canary_mismatch") || RepWhyRe.MatchString("Bad Reason") {
		t.Fatal("RepWhyRe allow-list mismatch")
	}
}
