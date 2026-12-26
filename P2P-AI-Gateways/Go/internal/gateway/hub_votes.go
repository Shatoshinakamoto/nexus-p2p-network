package gateway

// hub_votes.go -- signed community votes and "works with" reports on the gateway hub (plan rows CSH-14 and CSH-25;
// feature page docs/features/community-hub.md section 13). Part of the opt-in community hub (GATEWAY_HUB=on).
//
//	POST /v1/hub/votes                     {vote}   post a signed nexus-share-vote-v1 record for a listed item
//	GET  /v1/hub/listings/{cid}/votes               the tally per target and the newest signed vote texts
//
// One score per pack (CSH-37): `embodied-pack` and `nxdb-pack` listings take no votes here. The embodied commons
// already replays packs and scores them (GET /v1/embodied/hub, embodied_hub_bridge.go); a second, unmeasured score
// for the same pack could disagree with it.
//
// Inputs / trust boundaries: vote texts from any key holder (UNTRUSTED). The hub is not a trust anchor: it serves the
// signed texts so readers can verify and tally them again (nexus-share votes, sharepkg.TallyVotes).
//
// Security controls:
//   - Authenticity (CWE-347, NIST SI-7): sharepkg.VerifyVote (canonical text, Ed25519 or hybrid, own signature
//     domain, NEXUS_REQUIRE_PQ) before anything is stored, and again when votes.json is loaded.
//   - Vote stuffing (OWASP API6, plan section 9): one vote per voter key and target, only a newer one replaces it
//     (replay, CWE-294); the publisher's own key is refused; revoked voter keys are refused (CSH-18 list); the tally
//     counts each key once per target and ranks by the Wilson lower bound. Packs take none: only replays score them.
//   - Resource limits (CWE-400, CWE-770): 16 KiB per vote, 2,000 votes per listing, 64 MiB of vote text per gateway,
//     120 votes per API key per hour; 500 vote texts per answer.
//   - Storage (CWE-732): votes.json in the owner-only hub folder, written atomically.
//   - Logging (CWE-117, CWE-532, NIST AU-3): API key id, CID and fixed words only; notes are never logged.
//
// Dependencies: Go standard library; sharepkg (the Go reader of nexus-share records).

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	hubVotesFile       = "votes.json"
	hubMaxVotesListing = 2000
	hubMaxVoteBytes    = 64 << 20
	hubVoteRatePerHour = 120
	hubVotesPage       = 500
)

// hubVote is one verified vote.
type hubVote struct {
	vote *sharepkg.Vote
	raw  []byte
}

// hubVoteWindow counts one API key's votes in the current hour.
type hubVoteWindow struct {
	start time.Time
	n     int
}

// hubScoredByReplays says whether items of this kind get their score from the replays of the embodied commons and not
// from votes on the hub (CSH-37). The kind is the listing's, taken from its signed manifest, never from the voter.
func hubScoredByReplays(kind string) bool { return kind == "embodied-pack" || kind == "nxdb-pack" }

func hubVoteKey(v *sharepkg.Vote) string {
	if v.With == nil {
		return v.Voter + "\n"
	}
	return v.Voter + "\n" + *v.With
}

// putVoteLocked stores a verified vote; false when an equal or newer vote from the same key and target is held or
// a cap is reached.
func (h *communityHub) putVoteLocked(v *sharepkg.Vote, raw []byte) bool {
	m := h.votes[v.ManifestCID]
	if m == nil {
		m = map[string]*hubVote{}
		h.votes[v.ManifestCID] = m
	}
	k := hubVoteKey(v)
	old, has := m[k]
	// SECURITY: one vote per key and target; only a newer one replaces it (replay, CWE-294).
	if has && old.vote.At >= v.At {
		return false
	}
	if !has && len(m) >= hubMaxVotesListing {
		return false
	}
	delta := len(raw)
	if has {
		delta -= len(old.raw)
	}
	// SECURITY: gateway-wide cap on stored vote text (CWE-400).
	if h.voteBytes+delta > hubMaxVoteBytes {
		return false
	}
	m[k] = &hubVote{vote: v, raw: raw}
	h.voteBytes += delta
	return true
}

// dropVotesLocked forgets a listing's votes (the listing was removed or revoked).
func (h *communityHub) dropVotesLocked(cid string) {
	for _, x := range h.votes[cid] {
		h.voteBytes -= len(x.raw)
	}
	delete(h.votes, cid)
}

// hubVotesDoc is votes.json.
type hubVotesDoc struct {
	Votes []string `json:"votes"`
}

// loadVotes reads votes.json and keeps only votes that verify again and name a listed item. A missing file is fine.
func (h *communityHub) loadVotes(now time.Time) error {
	if h.dir == "" {
		return nil
	}
	b, err := commonsReadCapped(filepath.Join(h.dir, hubVotesFile), 2*hubMaxVoteBytes)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var doc hubVotesDoc
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("community hub votes unreadable")
	}
	pol := sharepkg.PolicyFromEnv()
	dropped := 0
	for _, t := range doc.Votes {
		// SECURITY: every stored vote is verified again (NIST SI-7); one changed on disk is dropped, not trusted.
		v, err := sharepkg.VerifyVote([]byte(t), pol, now.Unix())
		if err != nil {
			dropped++
			continue
		}
		l := h.listings[v.ManifestCID]
		// Votes for packs that an older version stored are dropped here (CSH-37).
		if l == nil || v.Voter == l.Publisher || hubScoredByReplays(l.Kind) || !h.putVoteLocked(v, []byte(t)) {
			dropped++
		}
	}
	if dropped > 0 {
		log.Printf("community hub: %d stored vote(s) dropped at load", dropped)
	}
	return nil
}

// saveVotesLocked writes votes.json atomically (owner-only folder).
func (h *communityHub) saveVotesLocked() error {
	if h.dir == "" {
		return nil
	}
	doc := hubVotesDoc{Votes: []string{}}
	for _, m := range h.votes {
		for _, x := range m {
			doc.Votes = append(doc.Votes, string(x.raw))
		}
	}
	sort.Strings(doc.Votes)
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(h.dir, hubVotesFile), b)
}

// votesViewLocked is the answer of GET /v1/hub/listings/{cid}/votes. `scored_by` tells a reader where the score of this
// item comes from: "votes" (the tally here) or "replays" (GET /v1/embodied/hub?cid=, the tally here is empty).
func (h *communityHub) votesViewLocked(l *hubListing) Map {
	list := make([]*hubVote, 0, len(h.votes[l.CID]))
	vs := make([]*sharepkg.Vote, 0, len(h.votes[l.CID]))
	for _, x := range h.votes[l.CID] {
		list = append(list, x)
		vs = append(vs, x.vote)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].vote.At != list[j].vote.At {
			return list[i].vote.At > list[j].vote.At
		}
		return string(list[i].raw) < string(list[j].raw)
	})
	data := []string{}
	for i, x := range list {
		if i == hubVotesPage {
			break
		}
		data = append(data, string(x.raw))
	}
	by := "votes"
	if hubScoredByReplays(l.Kind) {
		by = "replays"
	}
	return Map{"object": "list", "data": data, "total": len(list), "scored_by": by, "tally": sharepkg.TallyVotes(vs, l.CID, l.Publisher)}
}

// hubVotePost handles POST /v1/hub/votes {vote}.
func (g *Gateway) hubVotePost(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	raw, e := hubReadText(w, r, "vote", sharepkg.MaxVote)
	if e != nil {
		return e
	}
	now := time.Now()
	// SECURITY: verified before use (CWE-347); post-dated votes refused inside VerifyVote (CWE-613).
	v, err := sharepkg.VerifyVote(raw, sharepkg.PolicyFromEnv(), now.Unix())
	if err != nil {
		return newErr(400, "the vote is not a valid signed nexus-share-vote-v1 record ("+err.Error()+")", "bad_vote")
	}
	// SECURITY: a revoked voter key (or item) cannot vote (CSH-18).
	if g.hubRev.revoked(v.ManifestCID, v.Voter) {
		return newErr(403, "this key or item has been revoked by the hub authority", "revoked")
	}
	h := g.share
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.listings[v.ManifestCID]
	if l == nil {
		return newErr(404, "the vote names an item that is not listed on this hub", "not_found")
	}
	// SECURITY: the publisher cannot vote for its own item (OWASP API6).
	if v.Voter == l.Publisher {
		return newErr(403, "the publisher cannot vote on its own item", "forbidden")
	}
	// CSH-37: one score per pack, the measured one. SECURITY: votes cannot be used to talk a pack up (OWASP API6).
	if hubScoredByReplays(l.Kind) {
		return newErr(409, "packs are scored by replays in the embodied commons, not by votes", "scored_by_replays")
	}
	// SECURITY: per-key rate limit (CWE-770).
	win := h.voteRate[k.ID]
	if win == nil || now.Sub(win.start) >= time.Hour {
		win = &hubVoteWindow{start: now}
		h.voteRate[k.ID] = win
	}
	if win.n >= hubVoteRatePerHour {
		return newErr(429, "too many votes from this key; try again later", "rate_limited")
	}
	if !h.putVoteLocked(v, raw) {
		return newErr(409, "an equal or newer vote from this key for this target is already held, or the vote limit is reached", "conflict")
	}
	win.n++
	if err := h.saveVotesLocked(); err != nil {
		log.Printf("community hub: votes write failed")
	}
	log.Printf("community hub: vote key=%s cid=%s", k.ID, v.ManifestCID)
	send(w, 201, Map{"accepted": true, "tally": sharepkg.TallyVotes(h.voteListLocked(v.ManifestCID), l.CID, l.Publisher)}, nil)
	return nil
}

func (h *communityHub) voteListLocked(cid string) []*sharepkg.Vote {
	out := make([]*sharepkg.Vote, 0, len(h.votes[cid]))
	for _, x := range h.votes[cid] {
		out = append(out, x.vote)
	}
	return out
}
