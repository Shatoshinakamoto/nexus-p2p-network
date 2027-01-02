// Tests of hosts.go (NBS-52) against stand-ins for servers that keep host scores.
//
// SECURITY: they assert the address rules (CWE-319, CWE-601), what leaves this computer (CWE-200), that nothing a
// source sends counts unless it verifies and was asked for (CWE-347, CWE-345), and that no answer keeps the reader
// busy for ever (CWE-400, CWE-835).
package benchprov

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	hostsModelA = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	hostsModelB = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"
	hostsPeer   = "00112233445566778899aabbccddeeff00112233"
)

func hostsKey(c string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(c, 32)))
}

// hostsResult is a signed result of key for a model; note makes it a different record.
func hostsResult(t testing.TB, key ed25519.PrivateKey, model, bench, note string) string {
	t.Helper()
	o := map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": model, "model_name": "org/good", "benchmark": bench,
		"benchmark_version": "1", "data_sha256": strings.Repeat("d", 64), "config": map[string]any{"note": note},
		"value_micro": int64(500000), "n_items": int64(2), "hardware": "cpu-test", "created_at": "2026-12-22T08:00:00Z"}
	p, err := sharepkg.Canonical(o)
	if err != nil {
		t.Fatal(err)
	}
	o["sig"] = map[string]any{"public_key": hex.EncodeToString(key.Public().(ed25519.PublicKey)), "signature": hex.EncodeToString(ed25519.Sign(key, p))}
	b, err := sharepkg.Canonical(o)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// hostsBundle is the bundle file of a node that serves these results, made at a time of day.
func hostsBundle(t testing.TB, key ed25519.PrivateKey, hour int, results ...string) (file []byte, card string) {
	t.Helper()
	var recs [][]byte
	for _, r := range results {
		recs = append(recs, []byte(r))
	}
	file, err := sharepkg.MakeHostBundle(recs, "my-private-tag:7b", hostsPeer, key, time.Date(2026, 12, 22, hour, 0, 0, 0, time.UTC), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sharepkg.ParseHostBundle(file)
	if err != nil {
		t.Fatal(err)
	}
	return file, b.Card
}

// hostsServer starts a source that answers with f; it returns a reader for it whose waits are recorded, not slept.
func hostsServer(t testing.TB, f http.HandlerFunc) (*HostSource, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	s, err := NewHostSource(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	slept := &[]time.Duration{}
	s.sleep = func(ctx context.Context, d time.Duration) error { *slept = append(*slept, d); return ctx.Err() }
	return s, slept
}

func answer(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func TestHostSourceAddress(t *testing.T) {
	for _, u := range []string{"https://scores.example", "https://scores.example:8443/", "http://127.0.0.1:8090", "http://[::1]:1", "http://localhost:9"} {
		if s, err := NewHostSource(u); err != nil || strings.HasSuffix(s.Base, "/") {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"", "scores.example", "http://scores.example", "http://192.0.2.1:80", "http://localhost.example", "ftp://127.0.0.1",
		"file:///etc/passwd", "https://", "https://a:b@scores.example", "https://scores.example/v1", "https://scores.example?x=1",
		"https://scores.example#x", "https://scores.example/%2e%2e", "http://127.0.0.1.example", "https://:443"} {
		if _, err := NewHostSource(u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestHostPush(t *testing.T) {
	a, b := hostsKey("A"), hostsKey("B")
	var mine []string
	for i, bench := range []string{"gsm8k", "mmlu"} {
		mine = append(mine, hostsResult(t, a, hostsModelA, bench, strconv.Itoa(i)))
	}
	_, oldCard := hostsBundle(t, a, 9, mine...)
	bundle, newCard := hostsBundle(t, a, 10, mine...)
	if oldCard == newCard {
		t.Fatal("the test needs two cards")
	}
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("bundle.json", string(bundle))
	write("old-card.json", oldCard+"\n") // a line end after a record is fine
	write("same-result.json", mine[0])
	var others []string // eleven results of another provider, without a card: they need two requests
	for i := range 11 {
		r := hostsResult(t, b, hostsModelA, "gsm8k", "other"+strconv.Itoa(i))
		others = append(others, r)
		write(fmt.Sprintf("other-%02d.json", i), r)
	}
	write("altered.json", strings.Replace(mine[1], `"value_micro":500000`, `"value_micro":900000`, 1))
	write("empty.json", "")
	write("notes.txt", mine[1]) // not *.json: not looked at
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(dir, "bundle.json"), filepath.Join(dir, "link.json")); err != nil {
			t.Fatal(err)
		}
	}

	var got []hostBody
	good, _ := hostsServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.String() != hostsPath || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" {
			t.Errorf("request %s %s %v", r.Method, r.URL, r.Header)
		}
		// SECURITY: the node id, the model tag and the proof of a bundle never leave (CWE-200).
		for _, private := range []string{hostsPeer, "my-private-tag", "proof"} {
			if strings.Contains(string(raw), private) {
				t.Errorf("%q was sent", private)
			}
		}
		var h hostBody
		if json.Unmarshal(raw, &h) != nil || len(raw) > hostsMaxBody {
			t.Errorf("body of %d bytes", len(raw))
		}
		got = append(got, h)
		n := len(h.Results)
		if h.Card != "" {
			n++
		}
		answer(w, http.StatusCreated, map[string]int{"kept": n, "known": 0})
	})
	refusing, _ := hostsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusForbidden, map[string]string{"error": "not_admitted"})
	})
	rude, _ := hostsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusInternalServerError, map[string]string{"error": "stack trace \x1b[2J of /srv/secret"})
	})
	asked := 0
	full, _ := hostsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		asked++
		answer(w, http.StatusTooManyRequests, map[string]string{"error": "source_limit"})
	})
	// Finds fault with two records; the others still arrive, whatever request they were in.
	strict, _ := hostsServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var h hostBody
		if json.Unmarshal(raw, &h) != nil || slices.Contains(h.Results, others[3]) || slices.Contains(h.Results, mine[0]) {
			answer(w, http.StatusBadRequest, map[string]string{"error": "bad_created_at"})
			return
		}
		answer(w, http.StatusOK, map[string]int{"kept": 99, "known": -5}) // a count that can't be true
	})
	reps, skipped, err := HostPush(context.Background(), []*HostSource{good, refusing, rude, full, strict}, []string{dir})
	if err != nil || skipped != 2 {
		t.Fatalf("skipped %d, %v; want the altered and the empty file", skipped, err)
	}
	want := []HostPushReport{{Source: good.Base, Kept: 14}, {Source: refusing.Base, Refused: map[string]int{"not_admitted": 14}},
		{Source: rude.Base, Refused: map[string]int{"http_500": 14}}, {Source: full.Base, Refused: map[string]int{"source_limit": 14}},
		{Source: strict.Base, Kept: 12, Refused: map[string]int{"bad_created_at": 2}}}
	if !reflect.DeepEqual(reps, want) || asked != 1 { // a source that has enough is asked once
		t.Fatalf("got  %+v after %d requests\nwant %+v after 1", reps, asked, want)
	}
	slices.Sort(mine)
	slices.Sort(others)
	bodies := []hostBody{{Card: newCard, Results: mine}, {Results: others[:8]}, {Results: others[8:]}}
	if hex.EncodeToString(a.Public().(ed25519.PublicKey)) > hex.EncodeToString(b.Public().(ed25519.PublicKey)) {
		bodies = []hostBody{bodies[1], bodies[2], bodies[0]}
	}
	if !reflect.DeepEqual(got, bodies) { // the newest card only, with its own results; each record once
		t.Fatalf("%d requests: %+v", len(got), got)
	}
	if _, _, err := HostPush(context.Background(), []*HostSource{good}, []string{filepath.Join(dir, "altered.json")}); err == nil {
		t.Fatal("nothing to send is an error")
	}
	if _, _, err := HostPush(context.Background(), []*HostSource{good}, []string{filepath.Join(dir, "missing.json")}); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatalf("a missing file: %v", err) // the message has no folder in it (CWE-209)
	}
}

func TestHostBatchesStaySmall(t *testing.T) {
	long := strings.Repeat(`"`, 300<<10) // 600 KiB once quoted, so no two fit into one request
	recs := make([]hostRecord, 3)
	for i := range recs {
		recs[i] = hostRecord{cid: strconv.Itoa(i), text: long, result: &sharepkg.HostResult{BenchResult: &sharepkg.BenchResult{ProducerKey: "k"}}}
	}
	out := hostBatches(recs)
	if len(out) != 3 {
		t.Fatalf("%d requests", len(out))
	}
	for _, h := range out {
		if b, _ := json.Marshal(h); len(b) > hostsMaxBody {
			t.Errorf("a request of %d bytes", len(b))
		}
	}
}

// paged answers GET with the records of a model in pages of one, the way a source does.
func paged(records map[string][]string, seen *[]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = append(*seen, r.URL.RequestURI())
		}
		q := r.URL.Query()
		model := q.Get("model")
		if model == "" {
			var ids []string
			for id := range records {
				if id > q.Get("after") {
					ids = append(ids, id)
				}
			}
			slices.Sort(ids)
			next := ""
			if len(ids) > 1 {
				next = ids[0]
			}
			if len(ids) > 0 {
				answer(w, http.StatusOK, map[string]any{"models": []any{map[string]any{"model_cid": ids[0], "providers": 1}, map[string]any{"model_cid": "../../etc"}}, "next": next})
				return
			}
			answer(w, http.StatusOK, map[string]any{"models": []any{}})
			return
		}
		at := 0
		if a := q.Get("after"); a != "" {
			_, _ = fmt.Sscanf(strings.TrimLeft(a, "0"), "%d", &at)
		}
		a := map[string]any{"model_cid": model, "cards": []string{}, "results": []string{}}
		if at < len(records[model]) {
			text, kind := records[model][at], "results"
			if strings.Contains(text, sharepkg.BenchHostFormat) {
				kind = "cards"
			}
			a[kind] = []string{text}
			if at+1 < len(records[model]) {
				a["next"] = fmt.Sprintf("%064d", at+1)
			}
		}
		answer(w, http.StatusOK, a)
	}
}

func TestHostPull(t *testing.T) {
	a, b := hostsKey("A"), hostsKey("B")
	good, worse := hostsResult(t, a, hostsModelA, "gsm8k", "1"), hostsResult(t, b, hostsModelA, "gsm8k", "worse")
	other := hostsResult(t, a, hostsModelB, "mmlu", "1")
	_, card := hostsBundle(t, a, 9, good)
	var asked []string
	one, _ := hostsServer(t, paged(map[string][]string{hostsModelA: {card, good}, hostsModelB: {other}}, &asked)) // leaves the worse result out
	two, _ := hostsServer(t, paged(map[string][]string{hostsModelA: {good, worse}}, nil))
	have, reps := HostPull(context.Background(), []*HostSource{one, two}, nil, "", sharepkg.Policy{})
	want := map[string]string{}
	for _, text := range []string{card, good, worse, other} {
		want[sharepkg.CIDOf([]byte(text))] = text
	}
	if !reflect.DeepEqual(have, want) {
		t.Fatalf("%d records, want 4", len(have))
	}
	if !reflect.DeepEqual(reps, []HostPullReport{{Source: one.Base, Cards: 1, Results: 2}, {Source: two.Base, Results: 2}}) {
		t.Fatalf("%+v", reps)
	}
	if len(asked) != 5 || asked[0] != hostsPath || !strings.HasPrefix(asked[2], hostsPath+"?model=") {
		t.Fatalf("%q", asked)
	}
	// With a benchmark the source is told, and what does not belong to it is dropped here too.
	asked = nil
	have, reps = HostPull(context.Background(), []*HostSource{one}, []string{hostsModelB}, "gsm8k", sharepkg.Policy{})
	if len(have) != 0 || reps[0].Bad != 1 || len(asked) != 1 || !strings.Contains(asked[0], "benchmark=gsm8k") {
		t.Fatalf("%+v %q", reps, asked)
	}
	// SECURITY: with the stricter policy an Ed25519-only record is dropped (NIST SP 800-131A).
	have, reps = HostPull(context.Background(), []*HostSource{one}, []string{hostsModelA}, "", sharepkg.Policy{RequirePQ: true})
	if len(have) != 0 || reps[0].Bad != 2 {
		t.Fatalf("%+v", reps)
	}
}

func TestHostPullHostileSources(t *testing.T) {
	good := hostsResult(t, hostsKey("A"), hostsModelA, "gsm8k", "1")
	mark := func(i int) string { return fmt.Sprintf("%064d", i) }
	asks := 0 // requests so far
	secret := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a redirect was followed") }))
	defer secret.Close()
	page := func(next string, results ...string) map[string]any {
		return map[string]any{"results": results, "next": next}
	}
	for name, c := range map[string]struct {
		f    func(w http.ResponseWriter, r *http.Request)
		want HostPullReport
	}{ // every one ends after the first request, or after the second where the first page is fine
		"altered record": {func(w http.ResponseWriter, _ *http.Request) {
			answer(w, 200, page("", good, strings.Replace(good, "500000", "990000", 1)))
		}, HostPullReport{Results: 1, Bad: 1}},
		"another model": {func(w http.ResponseWriter, _ *http.Request) {
			answer(w, 200, page("", hostsResult(t, hostsKey("A"), hostsModelB, "gsm8k", "1")))
		}, HostPullReport{Bad: 1}},
		"other texts": {func(w http.ResponseWriter, _ *http.Request) {
			answer(w, 200, page("", "", "null", `{"format":"nexus-bench-job-v1"}`, strings.Repeat("x", sharepkg.MaxBenchRecord+1)))
		}, HostPullReport{Bad: 4}},
		"the same page for ever": {func(w http.ResponseWriter, _ *http.Request) { answer(w, 200, page(mark(7), good)) },
			HostPullReport{Results: 2, Error: "bad_answer"}},
		"a mark that goes back": {func(w http.ResponseWriter, _ *http.Request) { answer(w, 200, page(mark(9-asks))) },
			HostPullReport{Error: "bad_answer"}},
		"a mark that is no mark": {func(w http.ResponseWriter, _ *http.Request) { answer(w, 200, page("../x")) }, HostPullReport{Error: "bad_answer"}},
		"no JSON":                {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>") }, HostPullReport{Error: "bad_answer"}},
		"wrong types":            {func(w http.ResponseWriter, _ *http.Request) { answer(w, 200, map[string]any{"results": "x"}) }, HostPullReport{Error: "bad_answer"}},
		"no end":                 {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, hostsMaxAnswer+2)) }, HostPullReport{Error: "answer_too_long"}},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, secret.URL, http.StatusTemporaryRedirect)
		},
			HostPullReport{Error: "http_307"}},
		"text in an error": {func(w http.ResponseWriter, _ *http.Request) { answer(w, 500, map[string]string{"error": "Bad\nthing"}) },
			HostPullReport{Error: "http_500"}},
		"a word in an error": {func(w http.ResponseWriter, _ *http.Request) { answer(w, 404, map[string]string{"error": "not_found"}) },
			HostPullReport{Error: "not_found"}},
	} {
		asks = 0
		s, _ := hostsServer(t, func(w http.ResponseWriter, r *http.Request) { asks++; c.f(w, r) })
		_, reps := HostPull(context.Background(), []*HostSource{s}, []string{hostsModelA}, "", sharepkg.Policy{})
		c.want.Source = s.Base
		wantAsks := 1
		if name == "the same page for ever" || name == "a mark that goes back" {
			wantAsks = 2
		}
		if reps[0] != c.want || asks != wantAsks {
			t.Errorf("%s: got %+v after %d requests, want %+v after %d", name, reps[0], asks, c.want, wantAsks)
		}
	}
	// The list of models is held to the same rules.
	s, _ := hostsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		answer(w, 200, map[string]any{"models": []any{}, "next": hostsModelA})
	})
	if _, reps := HostPull(context.Background(), []*HostSource{s}, nil, "", sharepkg.Policy{}); reps[0].Error != "bad_answer" {
		t.Errorf("model list: %+v", reps)
	}
	// A server that is gone.
	gone := httptest.NewServer(nil)
	s, _ = NewHostSource(gone.URL)
	gone.Close()
	if _, reps := HostPull(context.Background(), []*HostSource{s}, nil, "", sharepkg.Policy{}); reps[0].Error != "unreachable" {
		t.Errorf("gone: %+v", reps)
	}
}

func TestHostSourceWaits(t *testing.T) {
	good := hostsResult(t, hostsKey("A"), hostsModelA, "gsm8k", "1")
	afters, n := []string{"2", "999999", "soon", "0"}, 0
	s, slept := hostsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		if n < len(afters) {
			w.Header().Set("Retry-After", afters[n])
			n++
			answer(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
			return
		}
		answer(w, 200, map[string]any{"results": []string{good}})
	})
	have, reps := HostPull(context.Background(), []*HostSource{s}, []string{hostsModelA}, "", sharepkg.Policy{})
	if len(have) != 1 || reps[0].Error != "" || !slices.Equal(*slept, []time.Duration{2 * time.Second, time.Minute, time.Minute, time.Minute}) {
		t.Fatalf("%+v, waited %v", reps, *slept) // never longer than a minute at a time
	}
	// A source that always asks to come back later is given up, and the next call starts afresh.
	s, slept = hostsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "1")
		answer(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
	})
	file := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(file, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		*slept = nil
		if reps, _, err := HostPush(context.Background(), []*HostSource{s}, []string{file}); err != nil || reps[0].Refused["rate_limited"] != 1 || len(*slept) != hostsMaxWaits {
			t.Fatalf("%+v %v after %d waits", reps, err, len(*slept))
		}
		*slept = nil
		if _, reps = HostPull(context.Background(), []*HostSource{s}, []string{hostsModelA}, "", sharepkg.Policy{}); reps[0].Error != "rate_limited" || len(*slept) != hostsMaxWaits {
			t.Fatalf("%+v after %d waits", reps, len(*slept))
		}
	}
	// The end of the call's time ends a wait.
	ctx, cancel := context.WithCancel(context.Background())
	s.sleep = func(c context.Context, _ time.Duration) error { cancel(); return sleepCtx(c, time.Hour) }
	if _, reps = HostPull(ctx, []*HostSource{s}, []string{hostsModelA}, "", sharepkg.Policy{}); reps[0].Error != "unreachable" {
		t.Fatalf("%+v", reps)
	}
}

func TestHostSourceKeys(t *testing.T) {
	op := hostsKey("O")
	pin := op.Public().(ed25519.PublicKey)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	k1, k2 := strings.Repeat("1", 64), strings.Repeat("a", 64)
	list := func(at time.Time, keys ...string) string {
		b, _ := json.Marshal(map[string]any{"v": 1, "issued_at": at.UnixMilli(), "keys": keys})
		return string(b)
	}
	sign := func(domain, l string) string { return hex.EncodeToString(ed25519.Sign(op, []byte(domain+l))) }
	many := make([]string, hostsMaxKeys+1)
	for i := range many {
		many[i] = fmt.Sprintf("%064x", i)
	}
	for name, c := range map[string]struct {
		list, domain, err string
		pin               ed25519.PublicKey
	}{
		"good":           {list(now.Add(-time.Minute), k1, k2), hostsKeysDomain, "", pin},
		"empty":          {list(now), hostsKeysDomain, "", pin},
		"other pin":      {list(now, k1), hostsKeysDomain, "bad_signature", hostsKey("A").Public().(ed25519.PublicKey)},
		"short pin":      {list(now, k1), hostsKeysDomain, "bad_signature", pin[:31]},
		"other domain":   {list(now, k1), "ANOTHER-LIST-V1\n", "bad_signature", pin},
		"an old list":    {list(now.Add(-16*time.Minute), k1), hostsKeysDomain, "old_list", pin},
		"a future list":  {list(now.Add(16*time.Minute), k1), hostsKeysDomain, "old_list", pin},
		"out of order":   {list(now, k2, k1), hostsKeysDomain, "bad_list", pin},
		"a key twice":    {list(now, k1, k1), hostsKeysDomain, "bad_list", pin},
		"no key":         {list(now, "x"), hostsKeysDomain, "bad_list", pin},
		"too many":       {list(now, many...), hostsKeysDomain, "bad_list", pin},
		"other version":  {strings.Replace(list(now), `"v":1`, `"v":2`, 1), hostsKeysDomain, "bad_list", pin},
		"not an object":  {"[]", hostsKeysDomain, "bad_list", pin},
		"nothing signed": {"", hostsKeysDomain, "bad_list", pin},
	} {
		s, _ := hostsServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.String() != hostsPath+"/keys" {
				t.Errorf("asked %s", r.URL)
			}
			answer(w, 200, map[string]string{"list": c.list, "sig": sign(c.domain, c.list)})
		})
		keys, err := s.Keys(context.Background(), c.pin, now)
		if msg := fmt.Sprint(err); (err == nil) != (c.err == "") || (err != nil && msg != c.err) || (name == "good" && !slices.Equal(keys, []string{k1, k2})) {
			t.Errorf("%s: %v %v", name, keys, err)
		}
	}
}

// FuzzHostAnswer: whatever a source answers, every record that is kept verifies, is about the asked model and has the
// name of its own content.
func FuzzHostAnswer(f *testing.F) {
	good := hostsResult(f, hostsKey("A"), hostsModelA, "gsm8k", "1")
	ok, _ := json.Marshal(map[string]any{"results": []string{good}, "cards": []string{good}, "next": strings.Repeat("a", 64)})
	for _, s := range []string{string(ok), "", "[]", `{"results":[null]}`, `{"next":"` + strings.Repeat("0", 64) + `"}`} {
		f.Add([]byte(s))
	}
	var body []byte
	s, _ := hostsServer(f, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	f.Fuzz(func(t *testing.T, b []byte) {
		body = b
		have, _ := HostPull(context.Background(), []*HostSource{s}, []string{hostsModelA}, "", sharepkg.Policy{})
		for cid, text := range have {
			r, err := sharepkg.VerifyHostResult([]byte(text), sharepkg.Policy{})
			if err != nil || r.CID != cid || r.ModelCID != hostsModelA {
				t.Fatalf("kept %.80q (%v)", text, err)
			}
		}
	})
}
