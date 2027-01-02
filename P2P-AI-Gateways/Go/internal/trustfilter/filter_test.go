package trustfilter

import (
	"errors"
	"testing"
)

func TestFilterEligibleBlocksMixedTrustPools(t *testing.T) {
	cands := []Candidate{
		{ID: "pub", Members: []Level{LevelPublic}},
		{ID: "mixed", Members: []Level{LevelPrivate, LevelPublic}},
		{ID: "trusted-only", Members: []Level{LevelTrusted, LevelPrivate}},
		{ID: "private-only", Members: []Level{LevelPrivate}},
		{ID: "bad", Members: []Level{LevelPrivate, LevelUnknown}},
	}
	gotPriv := FilterEligible(LevelPrivate, cands)
	if len(gotPriv) != 1 || gotPriv[0].ID != "private-only" {
		t.Fatalf("expected only private-only for LevelPrivate, got %+v", gotPriv)
	}
	gotTrusted := FilterEligible(LevelTrusted, cands)
	if len(gotTrusted) != 2 || gotTrusted[0].ID != "trusted-only" || gotTrusted[1].ID != "private-only" {
		t.Fatalf("unexpected LevelTrusted result: %+v", gotTrusted)
	}
	if _, err := ParseLevel("vip"); !errors.Is(err, ErrInvalidLevel) {
		t.Fatalf("expected ErrInvalidLevel, got %v", err)
	}
}
