// File: P2P-AI-Nodes/Go/sharepkg/vote.go
// Purpose: the Go reader of `nexus-share-vote-v1` community votes and "works with" reports (plan row CSH-25, gateway
// side in CSH-14): identical rules to the Rust writer nexus-share vote.rs, so the gateway hub can accept, keep and
// tally votes without trusting the uploader, and readers can re-verify every vote the hub serves.
//
// Inputs / trust boundary: vote bytes from any key holder (UNTRUSTED).
// Outputs: a verified vote (voter key, verdict, target) or a fixed refusal code; a tally per target.
//
// Security controls:
//   - CWE-347 / NIST SC-13: Ed25519 or hybrid Ed25519 + ML-DSA-65 over the canonical record without `sig`, own
//     domain `nexus-share-vote-v1` (a vote is never a manifest or lease signature and back); canonical bytes only.
//   - Vote stuffing (OWASP API6): TallyVotes keeps one vote per voter key and target (newest `at` wins, a tie counts
//     as broken), ignores the publisher's own key, and ranks by the Wilson lower bound (95 %).
//   - CWE-20 / CWE-117 / CWE-400: 16 KiB cap before parsing, exact key set, allow-listed `with` label, `note` of at
//     most 280 characters without control characters; post-dated votes (more than 10 minutes ahead) refused (CWE-613).
//
// Dependencies: Go standard library only (math, sort); the signature helpers in sharepkg.go.
package sharepkg

import (
	"errors"
	"math"
	"sort"
	"unicode"
	"unicode/utf8"
)

const (
	// VoteFormat is the vote format id and its signature domain (vote.rs FORMAT / SIG_DOMAIN).
	VoteFormat = "nexus-share-vote-v1"
	// MaxVote is the largest vote accepted (vote.rs MAX_BYTES; a hybrid vote is about 11 KB).
	MaxVote = 16 * 1024
	// MaxVoteWith is the longest `with` label (vote.rs MAX_WITH).
	MaxVoteWith = 160
	// MaxVoteNote is the longest note in characters (vote.rs MAX_NOTE).
	MaxVoteNote = 280
)

// Vote is a verified vote.
type Vote struct {
	ManifestCID string  `json:"manifest_cid"`
	Works       bool    `json:"works"`
	With        *string `json:"with,omitempty"`
	Note        *string `json:"note,omitempty"`
	At          int64   `json:"at"`
	Voter       string  `json:"voter"`
	PQ          bool    `json:"pq"`
}

// VoteWithOK reports whether s is an allowed `with` label: 1..160 bytes of A-Z a-z 0-9 . _ - : / @ +.
func VoteWithOK(s string) bool {
	if s == "" || len(s) > MaxVoteWith {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '/' || c == '@' || c == '+'
		if !ok {
			return false
		}
	}
	return true
}

func voteNoteOK(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > MaxVoteNote {
		return false
	}
	for _, r := range s {
		// SECURITY: no control characters (log and terminal injection, CWE-117).
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// VerifyVote checks vote bytes at Unix time now (seconds) and returns the vote and its voter key.
//
// Security: mirrors vote.rs check and verify (CWE-347, CWE-20, CWE-613); see the file header.
func VerifyVote(b []byte, pol Policy, now int64) (*Vote, error) {
	// SECURITY: size cap before parsing (CWE-400).
	if len(b) > MaxVote {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	if e := keys(obj, []string{"format", "manifest_cid", "verdict", "at", "sig"}, []string{"with", "note"}); e != nil {
		return nil, e
	}
	if f, _ := obj["format"].(string); f != VoteFormat {
		return nil, errors.New("bad_format")
	}
	v := &Vote{}
	v.ManifestCID, _ = obj["manifest_cid"].(string)
	if !ValidCID(v.ManifestCID) {
		return nil, errors.New("bad_cid")
	}
	switch obj["verdict"] {
	case "works":
		v.Works = true
	case "broken":
	default:
		return nil, errors.New("bad_verdict")
	}
	if w, has := obj["with"]; has {
		s, _ := w.(string)
		if !VoteWithOK(s) {
			return nil, errors.New("bad_with")
		}
		v.With = &s
	}
	if n, has := obj["note"]; has {
		s, _ := n.(string)
		if !voteNoteOK(s) {
			return nil, errors.New("bad_note")
		}
		v.Note = &s
	}
	at, ok := obj["at"].(int64)
	if !ok || at < 0 {
		return nil, errors.New("bad_json")
	}
	// SECURITY: no post-dated votes, so a vote cannot stay "newest" forever (CWE-613).
	if at > now+600 {
		return nil, errors.New("post_dated")
	}
	v.At = at
	pub, pq, err := verifySig(obj, VoteFormat, pol)
	if err != nil {
		return nil, err
	}
	v.Voter, v.PQ = pub, pq
	return v, nil
}

// WilsonLower is the Wilson score lower bound (95 %, z = 1.96) of works out of works+broken; 0 with no votes.
func WilsonLower(works, broken int) float64 {
	n := float64(works + broken)
	if n == 0 {
		return 0
	}
	const z = 1.96
	p := float64(works) / n
	z2 := z * z
	centre := p + z2/(2*n)
	margin := z * math.Sqrt((p*(1-p)+z2/(4*n))/n)
	return math.Max(0, (centre-margin)/(1+z2/n))
}

// VoteTally is the tally for one target (With nil = the item itself).
type VoteTally struct {
	With   *string `json:"with"`
	Works  int     `json:"works"`
	Broken int     `json:"broken"`
	Score  float64 `json:"score"`
}

// TallyVotes tallies verified votes for exactly manifestCID: one per voter key and target (newest `at` wins; on a
// tie broken wins), the publisher's own key left out; sorted by score, then votes, then target. Same rules as
// vote.rs tally.
func TallyVotes(votes []*Vote, manifestCID, publisher string) []VoteTally {
	type key struct{ voter, with string }
	best := map[key]*Vote{}
	for _, v := range votes {
		// SECURITY: only votes for this exact item version; the publisher cannot vote for itself.
		if v.ManifestCID != manifestCID || v.Voter == publisher {
			continue
		}
		k := key{v.Voter, "\x00"}
		if v.With != nil {
			k.with = *v.With
		}
		if old, has := best[k]; has && (old.At > v.At || (old.At == v.At && !old.Works)) {
			continue
		}
		best[k] = v
	}
	type wb struct{ works, broken int }
	per := map[string]*wb{}
	for k, v := range best {
		e := per[k.with]
		if e == nil {
			e = &wb{}
			per[k.with] = e
		}
		if v.Works {
			e.works++
		} else {
			e.broken++
		}
	}
	out := make([]VoteTally, 0, len(per))
	for w, e := range per {
		t := VoteTally{Works: e.works, Broken: e.broken, Score: math.Round(WilsonLower(e.works, e.broken)*1000) / 1000}
		if w != "\x00" {
			s := w
			t.With = &s
		}
		out = append(out, t)
	}
	label := func(t VoteTally) string {
		if t.With == nil {
			return ""
		}
		return "\x01" + *t.With
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Works+a.Broken != b.Works+b.Broken {
			return a.Works+a.Broken > b.Works+b.Broken
		}
		return label(a) < label(b)
	})
	return out
}
