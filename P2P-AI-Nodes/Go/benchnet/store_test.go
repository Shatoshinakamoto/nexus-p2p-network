// store_test.go — tests for store.go: what a store keeps, for how long, and for whom.
//
// SECURITY cases: nothing unverified is kept (CWE-347); whoever brings too much loses its own records first (CWE-770); a
// record can't stay longer by a date in the future (CWE-400); own claims are left out of the list, because a lease that
// ended early leaves one behind.
package benchnet

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const testCID = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"

var (
	storeDay0 = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) // "now" of these tests
	hubA      = Origin{Label: "m-aaaaaaaaaaaa", Run: "1"}
	hubB      = Origin{Label: "m-bbbbbbbbbbbb", Run: "1"}
)

func pubOf(k ed25519.PrivateKey) string { return hex.EncodeToString(k.Public().(ed25519.PublicKey)) }

func storeKey(c string) (ed25519.PrivateKey, string) {
	k := ed25519.NewKeyFromSeed([]byte(strings.Repeat(c, 32)))
	return k, pubOf(k)
}

func signed(k ed25519.PrivateKey, o map[string]any) []byte {
	p, _ := sharepkg.Canonical(o)
	o["sig"] = map[string]any{"public_key": pubOf(k), "signature": hex.EncodeToString(ed25519.Sign(k, p))}
	b, _ := sharepkg.Canonical(o)
	return b
}

func jobRec(k ed25519.PrivateKey, at time.Time) []byte {
	return signed(k, map[string]any{"format": sharepkg.BenchJobFormat, "model_cid": testCID, "pack_cid": testCID, "benchmark": "gsm8k",
		"tier": "quick", "shards": int64(1), "needs": map[string]any{"disk_mb": int64(1), "ram_mb": int64(1), "vram_mb": int64(0), "modality": "text"},
		"verify_permille": int64(0), "posted_at": Stamp(at)})
}

func witnessRec(k ed25519.PrivateKey, at time.Time) []byte {
	return signed(k, map[string]any{"format": sharepkg.BenchWitnessFormat, "job_cid": testCID, "seen_at": Stamp(at)})
}

func claimRec(k ed25519.PrivateKey, at time.Time) []byte {
	return signed(k, map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": testCID, "shard": int64(0), "role": "primary",
		"node_key": pubOf(k), "claimed_at": Stamp(at), "expires_at": Stamp(at.Add(30 * time.Minute))})
}

func partRec(k ed25519.PrivateKey, at time.Time) []byte {
	return signed(k, map[string]any{"format": sharepkg.BenchPartFormat, "job_cid": testCID, "shard": int64(0), "role": "primary",
		"result_cid": testCID, "created_at": Stamp(at)})
}

// resultRec is a result with n right answers.
func resultRec(k ed25519.PrivateKey, n int, at time.Time) []byte {
	scores := make([]any, n)
	for i := range scores {
		scores[i] = int64(1_000_000)
	}
	return signed(k, map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": testCID, "model_name": "m", "benchmark": "gsm8k",
		"benchmark_version": "1", "data_sha256": strings.Repeat("d", 64), "config": map[string]any{"seed": int64(1)},
		"value_micro": int64(1_000_000), "n_items": int64(n), "item_scores_micro": scores, "hardware": "cpu-test", "created_at": Stamp(at)})
}

// testStore is a store with a clock that the test sets.
func testStore() (*Store, *time.Time) {
	now := storeDay0
	return NewStore(sharepkg.Policy{}, func() time.Time { return now }), &now
}

func mustAdd(t *testing.T, s *Store, from Origin, recs ...[]byte) {
	t.Helper()
	for _, r := range recs {
		if fresh, err := s.Add(r, from); err != nil || !fresh {
			t.Fatalf("not taken: new %v, %v", fresh, err)
		}
	}
}

func TestStoreKeepsWhatVerifies(t *testing.T) {
	s, now := testStore()
	k, pub := storeKey("a")
	recs := map[string][]byte{"job": jobRec(k, *now), "witness": witnessRec(k, *now), "claim": claimRec(k, *now),
		"result": resultRec(k, 3, *now), "part": partRec(k, *now)}
	for kind, raw := range recs {
		mustAdd(t, s, hubA, raw)
		h := s.Get(sharepkg.CIDOf(raw))
		if h == nil || h.Kind != kind || h.Signer != pub || h.Origin != hubA || string(h.Raw) != string(raw) {
			t.Fatalf("%s: %+v", kind, h)
		}
		if fresh, err := s.Add(raw, hubB); fresh || err != nil || s.Get(h.CID).Origin != hubA {
			t.Fatalf("%s: a second one was taken, or changed the origin: %v, %v", kind, fresh, err)
		}
		// SECURITY: one changed byte and nothing is left of the signature (CWE-347).
		bad := []byte(strings.Replace(string(raw), `"public_key":"`+pub[:4], `"public_key":"0000`, 1))
		if fresh, err := s.Add(bad, hubA); fresh || err == nil {
			t.Fatalf("%s: a changed record was kept", kind)
		}
	}
	if s.Len() != len(recs) {
		t.Fatalf("%d records", s.Len())
	}
	future := jobRec(k, now.Add(time.Hour))
	for _, x := range []struct {
		raw  []byte
		want string
	}{{[]byte("{"), "bad_json"}, {[]byte(`{"format":"nexus-bench-host-v1"}`), ""}, {[]byte(`{}`), ""}, {make([]byte, sharepkg.MaxBenchRecord+1), "too_big"},
		{future, "from_the_future"}, {jobRec(k, now.Add(-30*24*time.Hour)), "expired"}, {claimRec(k, now.Add(-91*time.Minute)), "expired"},
		{resultRec(k, 1, now.Add(-90*24*time.Hour)), "expired"}} {
		if fresh, err := s.Add(x.raw, hubA); fresh || err == nil || (x.want != "" && err.Error() != x.want) {
			t.Errorf("%.60s: %v, %v, not %q", x.raw, fresh, err, x.want)
		}
	}
	parts := s.Signers(9, func(h *Held) bool { return h.Kind == "part" })
	if none := s.Signers(9, func(*Held) bool { return false }); s.Len() != len(recs) || !slices.Equal(parts, []string{pub}) || len(none) != 0 {
		t.Fatalf("%d records, signers %v, %v", s.Len(), parts, none)
	}
}

// The list of signers has room for a few of each origin: whoever makes up many keys pushes out nobody else's (CWE-770).
func TestStoreSignersPerOrigin(t *testing.T) {
	s, now := testStore()
	old, oldPub := storeKey("z")
	mustAdd(t, s, hubB, partRec(old, *now))
	want := []string{oldPub}
	for i, c := range []string{"a", "b", "c", "d"} {
		k, pub := storeKey(c)
		mustAdd(t, s, hubA, partRec(k, now.Add(time.Duration(i)*time.Second)), partRec(k, now.Add(time.Minute)))
		if i > 1 {
			want = append(want, pub) // the two newest keys of this origin
		}
	}
	slices.Sort(want)
	if got := s.Signers(2, func(h *Held) bool { return h.Kind == "part" }); !slices.Equal(got, want) {
		t.Fatalf("signers %v, not %v", got, want)
	}
}

// Records leave when they are of no more use; those who have a copy need not start again because of that.
func TestStoreForgets(t *testing.T) {
	s, now := testStore()
	k, _ := storeKey("a")
	claim, job, result := claimRec(k, *now), jobRec(k, *now), resultRec(k, 1, *now)
	mustAdd(t, s, hubA, claim, job, result)
	epoch := s.Epoch()
	left := func() (out []string) {
		p := s.Since(epoch, 0, 10, 1<<20, nil)
		if p.More || p.Epoch != epoch {
			t.Fatalf("more %v, epoch %s, not %s", p.More, p.Epoch, epoch)
		}
		for _, h := range p.Recs {
			out = append(out, h.Kind)
		}
		return out
	}
	for _, x := range []struct {
		after time.Duration
		want  string
	}{{89 * time.Minute, "claim job result"}, {90 * time.Minute, "job result"}, {30 * 24 * time.Hour, "result"}, {90 * 24 * time.Hour, ""}} {
		*now = storeDay0.Add(x.after)
		if got := strings.Join(left(), " "); got != x.want {
			t.Errorf("after %v: %q, not %q", x.after, got, x.want)
		}
	}
	if s.bytes != 0 || len(s.byCID) != 0 || len(s.size) != 0 {
		t.Fatalf("%d bytes, %d records, sizes %v are left", s.bytes, len(s.byCID), s.size)
	}
}

func TestStoreCaps(t *testing.T) {
	k, _ := storeKey("a")
	at := func(i int) time.Time { return storeDay0.Add(time.Duration(i-100) * time.Second) }
	kinds := func(s *Store, label string) (out []string) {
		for _, h := range s.recs {
			if h.Origin.Label == label {
				out = append(out, h.Kind)
			}
		}
		return out
	}

	// SECURITY: too many records of one kind push out the oldest of the same kind and origin, nobody else's (CWE-770).
	s, _ := testStore()
	s.kindMax = 3
	other := jobRec(k, at(50))
	mustAdd(t, s, hubB, other)
	mustAdd(t, s, hubA, witnessRec(k, at(0)))
	for i := range 5 {
		mustAdd(t, s, hubA, jobRec(k, at(i)))
	}
	if got := kinds(s, hubA.Label); len(got) != 4 || got[0] != "witness" || s.Get(sharepkg.CIDOf(jobRec(k, at(1)))) != nil ||
		s.Get(sharepkg.CIDOf(jobRec(k, at(2)))) == nil || s.Get(sharepkg.CIDOf(other)) == nil {
		t.Fatalf("kept %v", got)
	}

	// Bytes of one origin: results give way before a waiting job does.
	s, _ = testStore()
	r := len(resultRec(k, 100, at(0)))
	s.fromMax = 3*r + 100
	mustAdd(t, s, hubB, resultRec(k, 100, at(90)))
	mustAdd(t, s, hubA, jobRec(k, at(0)), resultRec(k, 100, at(1)), resultRec(k, 100, at(2)), resultRec(k, 100, at(3)), resultRec(k, 100, at(4)))
	if got := kinds(s, hubA.Label); strings.Join(got, " ") != "job result result" || s.Get(sharepkg.CIDOf(resultRec(k, 100, at(4)))) == nil ||
		len(kinds(s, hubB.Label)) != 1 || s.size[hubA.Label] > s.fromMax {
		t.Fatalf("kept %v, %d bytes", got, s.size[hubA.Label])
	}

	// All together: one of whoever holds the most goes.
	s, _ = testStore()
	s.allMax = 4*r + 100
	mustAdd(t, s, hubB, resultRec(k, 100, at(90)))
	for i := range 5 {
		mustAdd(t, s, hubA, resultRec(k, 100, at(i)))
	}
	mustAdd(t, s, hubB, resultRec(k, 100, at(91)))
	if a, b := kinds(s, hubA.Label), kinds(s, hubB.Label); len(a) != 2 || len(b) != 2 || s.bytes > s.allMax {
		t.Fatalf("kept %d and %d, %d bytes", len(a), len(b), s.bytes)
	}
}

func TestStorePages(t *testing.T) {
	s, _ := testStore()
	k, _ := storeKey("a")
	var all []string
	for i := range 7 {
		raw := jobRec(k, storeDay0.Add(-time.Duration(i)*time.Second))
		from := hubA
		if i%3 == 2 {
			from = hubB
		}
		mustAdd(t, s, from, raw)
		all = append(all, sharepkg.CIDOf(raw))
	}
	read := func(n, size int, skip func(*Held) bool) (out []string, pages int) {
		for p := (Page{More: true}); p.More; pages++ {
			at := p.Next
			if p = s.Since(p.Epoch, at, n, size, skip); len(p.Recs) > n || p.From != at || pages > 10 {
				t.Fatalf("a page of %d from %d, not %d", len(p.Recs), p.From, at)
			}
			for _, h := range p.Recs {
				out = append(out, h.CID)
			}
		}
		return out, pages
	}
	if got, pages := read(3, 1<<20, nil); !slices.Equal(got, all) || pages != 3 {
		t.Fatalf("%d records on %d pages", len(got), pages)
	}
	if got, pages := read(100, 1, nil); !slices.Equal(got, all) || pages != 7 { // always one, however small the page
		t.Fatalf("%d records on %d pages", len(got), pages)
	}
	notB := func(h *Held) bool { return h.Origin == hubB }
	if got, _ := read(2, 1<<20, notB); len(got) != 5 || slices.Contains(got, all[2]) || slices.Contains(got, all[5]) {
		t.Fatalf("%d records", len(got))
	}
	if p := s.Since(s.Epoch(), 1000, 10, 10, nil); len(p.Recs) != 0 || p.Next != 1000 || p.More {
		t.Fatalf("behind the end: %+v", p)
	}
	// A place of another life of the store means nothing: the reader gets everything.
	if p := s.Since("0123456789abcdef", 5, 10, 1<<20, nil); len(p.Recs) != 7 || p.From != 0 || p.Epoch != s.Epoch() {
		t.Fatalf("after a restart: %d records from %d", len(p.Recs), p.From)
	}
}

// SECURITY: when somebody is no longer trusted, its records go, and everybody with a copy starts again (CWE-613).
func TestStoreDrop(t *testing.T) {
	s, _ := testStore()
	k, _ := storeKey("a")
	mustAdd(t, s, hubA, jobRec(k, storeDay0), witnessRec(k, storeDay0))
	mustAdd(t, s, hubB, claimRec(k, storeDay0))
	epoch := s.Epoch()
	if n := s.Drop(func(l string) bool { return l == "m-cccccccccccc" }); n != 0 || s.Epoch() != epoch {
		t.Fatalf("%d dropped, or a new epoch for nothing", n)
	}
	if n := s.Drop(func(l string) bool { return l == hubA.Label }); n != 2 || s.Epoch() == epoch || s.Len() != 1 || len(s.Epoch()) != 16 {
		t.Fatalf("%d dropped, %d left", n, s.Len())
	}
	mustAdd(t, s, hubA, jobRec(k, storeDay0)) // it may come again
}

// The client that reads a runtime reads a store in the same way.
func TestStoreClient(t *testing.T) {
	s, now := testStore()
	k, pub := storeKey("a")
	c, ctx := s.Client(), context.Background()
	defer c.Close()
	foreign, own, job, result := claimRec(k, *now), claimRec(k, now.Add(-time.Second)), jobRec(k, *now), resultRec(k, 2000, *now)
	mustAdd(t, s, hubA, foreign)
	if left, err := c.Send(ctx, own, job, result, job); err != nil || len(left) != 0 {
		t.Fatalf("%d left, %v", len(left), err)
	}
	if h := s.Get(sharepkg.CIDOf(own)); h == nil || h.Origin != (Origin{}) {
		t.Fatalf("what this program writes is not its own: %+v", h)
	}
	for kind, want := range map[string][]byte{"job": job, "claim": foreign, "result": result, "part": nil, "witness": nil} {
		l, err := c.List(ctx, kind)
		if err != nil || (want == nil) != (len(l) == 0) || (want != nil && (len(l) != 1 || l[0] != Listed{sharepkg.CIDOf(want), pub})) {
			t.Fatalf("%s: %v, %v", kind, l, err)
		}
		if want != nil {
			if raw, err := c.Record(ctx, l[0].CID); err != nil || string(raw) != string(want) {
				t.Fatalf("%s: %v", kind, err)
			}
		}
	}
	if _, err := c.List(ctx, "host"); !errors.Is(err, ErrKind) {
		t.Errorf("an unknown kind: %v", err)
	}
	if _, err := c.Record(ctx, testCID); !errors.Is(err, ErrGone) {
		t.Errorf("a record that is not there: %v", err)
	}
	if left, err := c.Send(ctx, []byte("{}"), job); !errors.Is(err, ErrRefused) || len(left) != 2 {
		t.Errorf("a bad record: %d left, %v", len(left), err)
	}
	if m, err := c.Manifest(ctx, testCID); m != nil || err != nil {
		t.Errorf("a store has no packages: %v", err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := c.List(stopped, "job"); !errors.Is(err, ErrUnreachable) {
		t.Errorf("a reader that was stopped: %v", err)
	}

	// A list longer than one page.
	many, _ := testStore()
	for i := range pageSize + 5 {
		mustAdd(t, many, hubA, witnessRec(k, storeDay0.Add(-time.Duration(i)*time.Second)))
	}
	if l, err := many.Client().List(ctx, "witness"); err != nil || len(l) != pageSize+5 {
		t.Fatalf("%d of a long list, %v", len(l), err)
	}
}

// Several at once: run with -race.
func TestStoreAtOnce(t *testing.T) {
	s, _ := testStore()
	s.kindMax = 20
	var all sync.WaitGroup
	for n := range 4 {
		k, _ := storeKey(string(rune('a' + n)))
		all.Go(func() {
			for i := range 30 {
				_, _ = s.Add(witnessRec(k, storeDay0.Add(-time.Duration(i)*time.Second)), Origin{Label: fmt.Sprint("m-", n)})
				_ = s.Since("", 0, 5, 1000, nil)
				_ = s.Signers(9, func(h *Held) bool { return h.Kind == "witness" })
			}
			if n == 0 {
				s.Drop(func(l string) bool { return l == "m-1" })
			}
		})
	}
	all.Wait()
	if n := s.Len(); n < 40 || n > 80 {
		t.Fatalf("%d records", n)
	}
}
