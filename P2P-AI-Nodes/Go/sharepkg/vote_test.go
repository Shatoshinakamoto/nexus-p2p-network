// File: P2P-AI-Nodes/Go/sharepkg/vote_test.go
// Purpose: cross-language checks of the vote reader (CSH-25): votes signed by the Rust `nexus-share vote` command
// (Ed25519-only and hybrid, testdata/vote-*.json) verify here; tampering, cross-format replay, bad labels, notes
// with control characters and post-dated votes are refused; the tally matches vote.rs (one per key and target,
// newest wins, publisher left out, Wilson lower bound).
// Security exercised: CWE-347, CWE-20, CWE-117, CWE-613, OWASP API6.
package sharepkg

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// voteNow is just after both vector votes were signed.
const voteNow = 1797920000

func TestRustVoteVectorsVerify(t *testing.T) {
	l, _ := VerifyManifest(vec(t, "manifest-ed25519.json"), Policy{})
	l2, _ := VerifyManifest(vec(t, "manifest-hybrid.json"), Policy{})
	v, err := VerifyVote(vec(t, "vote-ed25519.json"), Policy{}, voteNow)
	if err != nil || !v.Works || v.ManifestCID != l.CID || v.With == nil || *v.With != "Qwen/Qwen2.5-0.5B-Instruct" ||
		v.Note == nil || *v.Note != "loads and answers" || v.PQ {
		t.Fatalf("ed25519 vote: %v %+v", err, v)
	}
	vh, err := VerifyVote(vec(t, "vote-hybrid.json"), Policy{RequirePQ: true}, voteNow)
	if err != nil || vh.Works || !vh.PQ || vh.ManifestCID != l2.CID || vh.With != nil {
		t.Fatalf("hybrid vote: %v %+v", err, vh)
	}
	if _, err := VerifyVote(vec(t, "vote-ed25519.json"), Policy{RequirePQ: true}, voteNow); err != ErrPQRequired {
		t.Fatalf("v1 vote under require-pq: %v", err)
	}
	// Signed at about voteNow-400: refused by a reader whose clock is 20 minutes behind.
	if _, err := VerifyVote(vec(t, "vote-ed25519.json"), Policy{}, voteNow-1600); err == nil || err.Error() != "post_dated" {
		t.Fatalf("post-dated: %v", err)
	}
	// Tamper: flip the verdict.
	b := bytes.Replace(vec(t, "vote-hybrid.json"), []byte(`"broken"`), []byte(`"works"`), 1)
	if _, err := VerifyVote(b, Policy{}, voteNow); err == nil {
		t.Fatal("tampered vote verified")
	}
	// Cross-format replay: a lease is not a vote and a vote is not a lease or manifest.
	if _, err := VerifyVote(vec(t, "lease-ed25519.json"), Policy{}, voteNow); err == nil {
		t.Fatal("lease accepted as a vote")
	}
	if _, err := VerifyLease(vec(t, "vote-ed25519.json"), Policy{}, voteNow); err == nil {
		t.Fatal("vote accepted as a lease")
	}
	if _, err := VerifyManifest(vec(t, "vote-ed25519.json"), Policy{}); err == nil {
		t.Fatal("vote accepted as a manifest")
	}
}

func goVote(cid string, verdict string, with string, at int64) map[string]any {
	m := map[string]any{"format": VoteFormat, "manifest_cid": cid, "verdict": verdict, "at": at}
	if with != "" {
		m["with"] = with
	}
	return m
}

func TestVoteFieldRulesAndTally(t *testing.T) {
	cid := CIDOf([]byte("m"))
	keys := make([]ed25519.PrivateKey, 4)
	for i := range keys {
		_, keys[i], _ = ed25519.GenerateKey(rand.Reader)
	}
	sign := func(k ed25519.PrivateKey, m map[string]any) *Vote {
		t.Helper()
		b, err := SignRecord(m, k, voteNow)
		if err != nil {
			t.Fatal(err)
		}
		v, err := VerifyVote(b, Policy{}, voteNow)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		field string
		value any
		code  string
	}{
		{"with", "a b", "bad_with"},
		{"with", string(bytes.Repeat([]byte("x"), 161)), "bad_with"},
		{"note", "line\nbreak", "bad_note"},
		{"verdict", "maybe", "bad_verdict"},
		{"at", int64(voteNow + 3600), "post_dated"},
		{"extra", "x", "unknown_field"},
	} {
		m := goVote(cid, "works", "", voteNow)
		m[c.field] = c.value
		if _, err := SignRecord(m, keys[0], voteNow); err == nil || err.Error() != c.code {
			t.Errorf("%s: got %v want %s", c.field, err, c.code)
		}
	}
	pub := sign(keys[0], goVote(cid, "works", "", voteNow)).Voter
	votes := []*Vote{
		sign(keys[0], goVote(cid, "works", "", voteNow)),             // publisher: ignored
		sign(keys[1], goVote(cid, "works", "", voteNow-100)),         // replaced below
		sign(keys[1], goVote(cid, "broken", "", voteNow)),            // broken
		sign(keys[1], goVote(cid, "works", "qwen2.5-0.5b", voteNow)), // works with qwen
		sign(keys[2], goVote(cid, "works", "", voteNow)),             // works
		sign(keys[2], goVote(cid, "works", "qwen2.5-0.5b", voteNow)),
		sign(keys[3], goVote(cid, "works", "qwen2.5-0.5b", voteNow)),
		sign(keys[3], goVote(CIDOf([]byte("other")), "broken", "", voteNow)), // another item: ignored
	}
	tl := TallyVotes(votes, cid, pub)
	if len(tl) != 2 || tl[0].With == nil || *tl[0].With != "qwen2.5-0.5b" || tl[0].Works != 3 || tl[0].Broken != 0 ||
		tl[1].With != nil || tl[1].Works != 1 || tl[1].Broken != 1 {
		t.Fatalf("tally %+v", tl)
	}
	// Same numbers as vote.rs: 2 of 2 is 0.342, 90 of 100 is between 0.82 and 0.86, 1/1 ranks below 90/100.
	if s := WilsonLower(2, 0); s < 0.3415 || s > 0.3425 {
		t.Fatalf("wilson(2,0) %v", s)
	}
	if s := WilsonLower(90, 10); s < 0.82 || s > 0.86 || WilsonLower(1, 0) >= s {
		t.Fatalf("wilson(90,10) %v", s)
	}
}
