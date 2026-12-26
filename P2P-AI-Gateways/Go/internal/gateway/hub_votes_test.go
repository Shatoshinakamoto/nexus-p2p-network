// File: P2P-AI-Gateways/Go/internal/gateway/hub_votes_test.go
// Purpose: CSH-14/CSH-25 hub votes: a vote signed by the Rust `nexus-share vote` command is accepted for its listed
// item and served byte-identical with a tally; the publisher cannot vote for itself; unlisted items, tampered votes
// and replays are refused; a newer vote replaces the older; the per-key rate limit applies; votes survive a restart
// (re-verified on load) and are dropped with their listing. CSH-37: packs take no votes, also not from an old votes.json.
// Security exercised: CWE-347, CWE-294, CWE-770, OWASP API6, NIST SI-7.
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

func goVote(t *testing.T, ed ed25519.PrivateKey, cid, verdict, with string, at int64) string {
	t.Helper()
	m := map[string]any{"format": sharepkg.VoteFormat, "manifest_cid": cid, "verdict": verdict, "at": at}
	if with != "" {
		m["with"] = with
	}
	b, err := sharepkg.SignRecord(m, ed, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHubVotes(t *testing.T) {
	dir := t.TempDir()
	e := shareHubEnv(t, dir, false)
	k := e.userKey(-1)
	// The Rust vector vote names the Rust vector manifest.
	m := shareVector(t, "manifest-ed25519.json")
	cid := sharepkg.CIDOf([]byte(m))
	rv := shareVector(t, "vote-ed25519.json")
	if r := e.call("POST", "/v1/hub/votes", k, Map{"vote": rv}); r.status != 404 {
		t.Fatalf("unlisted item: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": m}); r.status != 201 {
		t.Fatalf("list: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/hub/votes", k, Map{"vote": rv}); r.status != 201 {
		t.Fatalf("rust vote: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/hub/votes", k, Map{"vote": rv}); r.status != 409 {
		t.Fatalf("replay: %d", r.status)
	}
	if r := e.call("POST", "/v1/hub/votes", k, Map{"vote": strings.Replace(rv, `"works"`, `"broken"`, 1)}); r.status != 400 {
		t.Fatalf("tampered: %d", r.status)
	}
	// Go-signed votes from two more keys; one changes its mind later.
	_, a, _ := ed25519.GenerateKey(rand.Reader)
	_, b, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().Unix()
	for _, v := range []string{
		goVote(t, a, cid, "broken", "Qwen/Qwen2.5-0.5B-Instruct", now-10),
		goVote(t, a, cid, "works", "Qwen/Qwen2.5-0.5B-Instruct", now),
		goVote(t, b, cid, "works", "Qwen/Qwen2.5-0.5B-Instruct", now),
		goVote(t, b, cid, "broken", "", now),
	} {
		if r := e.call("POST", "/v1/hub/votes", k, Map{"vote": v}); r.status != 201 {
			t.Fatalf("go vote: %d %s", r.status, r.text)
		}
	}
	if r := e.call("POST", "/v1/hub/votes", k, Map{"vote": goVote(t, a, cid, "broken", "Qwen/Qwen2.5-0.5B-Instruct", now-5)}); r.status != 409 {
		t.Fatalf("older vote must not replace a newer one: %d", r.status)
	}
	check := func() {
		t.Helper()
		g := e.call("GET", "/v1/hub/listings/"+cid+"/votes", e.userKey(-1), nil)
		tally := g.json["tally"].([]any)
		first := tally[0].(map[string]any)
		if g.status != 200 || g.json["scored_by"] != "votes" || g.json["total"].(float64) != 4 || len(tally) != 2 ||
			first["with"] != "Qwen/Qwen2.5-0.5B-Instruct" || first["works"].(float64) != 3 || first["broken"].(float64) != 0 {
			t.Fatalf("tally: %s", g.text)
		}
		found := false
		for _, d := range g.json["data"].([]any) {
			found = found || d == rv
		}
		if !found {
			t.Fatal("the Rust vote must be served byte-identical")
		}
	}
	check()
	// The publisher cannot vote for its own item: list a Go manifest and vote with its key.
	_, p, _ := ed25519.GenerateKey(rand.Reader)
	gm := goShare(t, p, "prompt", "own-item", "1.0.0", nil)
	// Another API key: one listing per key per 2 s.
	if r := e.call("POST", "/v1/hub/listings", e.userKey(-1), Map{"manifest": gm}); r.status != 201 {
		t.Fatalf("list go: %d %s", r.status, r.text)
	}
	gcid := sharepkg.CIDOf([]byte(gm))
	if r := e.call("POST", "/v1/hub/votes", k, Map{"vote": goVote(t, p, gcid, "works", "", now)}); r.status != 403 {
		t.Fatalf("publisher vote: %d", r.status)
	}
	// Restart: votes are re-verified from votes.json.
	e2 := shareHubEnv(t, dir, false)
	if e2.gw.share == nil || len(e2.gw.share.votes[cid]) != 4 {
		t.Fatalf("votes after restart: %+v", e2.gw.share)
	}
	e = e2
	check()
	// Removing the listing drops its votes.
	e2.gw.share.mu.Lock()
	e2.gw.share.removeLocked(cid)
	n, bytes := len(e2.gw.share.votes[cid]), e2.gw.share.voteBytes
	e2.gw.share.mu.Unlock()
	if n != 0 || bytes != 0 {
		t.Fatalf("votes kept after delete: %d %d", n, bytes)
	}
}

// TestHubPacksTakeNoVotes covers CSH-37: a pack has one score, the one the replays in the embodied commons give it.
func TestHubPacksTakeNoVotes(t *testing.T) {
	dir := t.TempDir()
	e := shareHubEnv(t, dir, false)
	k := e.userKey(-1)
	_, p, _ := ed25519.GenerateKey(rand.Reader)
	_, voter, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().Unix()
	compat := map[string]any{"pack_format": "nexus-embodb-pack-v1", "pack_key": strings.Repeat("a", 64),
		"pack_post_quantum": false, "apps": []any{"notepad"}, "segments": []any{"atlas"}, "merkle_root": strings.Repeat("0", 64)}
	var stored string
	for _, kind := range []string{"embodied-pack", "nxdb-pack"} {
		gm := goShare(t, p, kind, "pack-"+kind, "1.0.0", func(m map[string]any) { m["compat"] = compat })
		// A fresh key per listing: the hub allows one listing per 2 seconds per key.
		if r := e.call("POST", "/v1/hub/listings", e.userKey(-1), Map{"manifest": gm}); r.status != 201 {
			t.Fatalf("list %s: %d %s", kind, r.status, r.text)
		}
		cid := sharepkg.CIDOf([]byte(gm))
		// Both forms of a vote are refused, with a code that tells the reader where the score is.
		for _, with := range []string{"", "notepad-11"} {
			stored = goVote(t, voter, cid, "works", with, now)
			if r := e.call("POST", "/v1/hub/votes", k, Map{"vote": stored}); r.status != 409 || !strings.Contains(r.text, "scored_by_replays") {
				t.Fatalf("%s vote with=%q: %d %s", kind, with, r.status, r.text)
			}
		}
		r := e.call("GET", "/v1/hub/listings/"+cid+"/votes", k, nil)
		if r.status != 200 || r.json["scored_by"] != "replays" || r.json["total"].(float64) != 0 || len(r.json["tally"].([]any)) != 0 {
			t.Fatalf("%s votes view: %d %s", kind, r.status, r.text)
		}
	}
	// A votes.json of an older version that still holds a pack vote: the vote is dropped at start, start-up goes on.
	doc, err := json.Marshal(hubVotesDoc{Votes: []string{stored}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hubVotesFile), doc, 0o600); err != nil {
		t.Fatal(err)
	}
	e2 := shareHubEnv(t, dir, false)
	if e2.gw.share == nil || len(e2.gw.share.listings) != 2 || len(e2.gw.share.votes) != 0 || e2.gw.share.voteBytes != 0 {
		t.Fatalf("an old pack vote must be dropped and the listings kept: %+v", e2.gw.share)
	}
}

func TestHubVoteRateLimit(t *testing.T) {
	e := shareHubEnv(t, "", false)
	k := e.userKey(-1)
	_, p, _ := ed25519.GenerateKey(rand.Reader)
	gm := goShare(t, p, "prompt", "rated", "1.0.0", nil)
	if r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": gm}); r.status != 201 {
		t.Fatalf("list: %d", r.status)
	}
	cid := sharepkg.CIDOf([]byte(gm))
	now := time.Now().Unix()
	for i := 0; i <= hubVoteRatePerHour; i++ {
		_, v, _ := ed25519.GenerateKey(rand.Reader)
		r := e.call("POST", "/v1/hub/votes", k, Map{"vote": goVote(t, v, cid, "works", "", now)})
		want := 201
		if i == hubVoteRatePerHour {
			want = 429
		}
		if r.status != want {
			t.Fatalf("vote %d: want %d got %d", i, want, r.status)
		}
	}
}
