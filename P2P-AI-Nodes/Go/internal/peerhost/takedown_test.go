package peerhost

// takedown_test.go -- reports and refusals of shown sites (DSV-92), and the computer's limits file in the provider (DSV-72).

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

func (f *refusals) lookNow() { f.mu.Lock(); f.next = time.Time{}; f.mu.Unlock() }

func report(h http.Handler, host string, v url.Values, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://"+host+"/report", strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestReportThenRefuseThenAllow(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	r := startRig(t, nil, h)
	setProviders(t, h, 1, r)
	s, err := h.Publish("bad", siteFolder(t, map[string]string{"index.html": "bad page"}), PublishOptions{Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	keep, err := h.Publish("good", siteFolder(t, map[string]string{"index.html": "good page", "same.html": "bad page"}), PublishOptions{Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := h.Push(ctx, h.Connector(nil))
	allOK(t, rs, err)
	web := r.p.WebHandler("localhost", 8)

	// The form: only a checked id is written into it, and it runs nothing.
	w := browse(web, "GET", "localhost", `/report?site=%22%3E%3Cscript%3E`)
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script") || w.Header().Get("Content-Security-Policy") != reportPolicy {
		t.Errorf("form: %d %s", w.Code, w.Body.String())
	}
	if w := browse(web, "GET", "localhost", "/report?site="+s.ID); !strings.Contains(w.Body.String(), `value="`+s.ID+`"`) {
		t.Error("the id is not filled in")
	}
	good := url.Values{"site": {s.ID}, "reason": {"deception"}, "text": {"look\x1b[2J here\u202e\nplease"}, "contact": {"me@example.org"}}
	with := func(k, v string) url.Values {
		c := url.Values{}
		for a, b := range good {
			c[a] = b
		}
		c.Set(k, v)
		return c
	}
	for name, c := range map[string]struct {
		v    url.Values
		hdr  []string
		code int
	}{"reason": {with("reason", "boring"), nil, 400}, "id": {with("site", "../x"), nil, 400}, "not held": {with("site", strings.Repeat("a", 52)), nil, 400},
		"another site's form": {good, []string{"Sec-Fetch-Site", "same-site"}, 403}, "json": {good, []string{"Content-Type", "application/json"}, 415},
		"too long": {with("text", strings.Repeat("x", 40<<10)), nil, 413}} {
		if w := report(web, "localhost", c.v, c.hdr...); w.Code != c.code && !(name == "not held" && w.Code == 404) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if w := report(web, s.ID+".localhost", good); w.Code != 405 {
		t.Errorf("a site's own address takes no report: %d", w.Code)
	}
	if w := report(web, "localhost", good, "Sec-Fetch-Site", "same-origin"); w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body.String())
	}
	reps, err := Reports(r.opt.Dir)
	if err != nil || len(reps) != 1 || reps[0].Text != "look[2J here please" || reps[0].Reason != "deception" {
		t.Fatalf("%v %+v", err, reps)
	}
	// Many reports: a slow total rate, and no more than the cap for one site.
	codes := map[int]int{}
	for range 100 {
		codes[report(web, "localhost", good).Code]++
	}
	if codes[429] < 70 || codes[200] > reportBurst {
		t.Errorf("rate: %v", codes)
	}

	// Refused: gone for visitors, for other providers and from the disk; the other site keeps the block they share.
	before := r.pool.Used()
	if err := Refuse(r.opt.Dir, s.ID, "harmful\x07", time.Now()); err != nil {
		t.Fatal(err)
	}
	r.p.refused.lookNow()
	if w := browse(web, "GET", s.ID+".localhost", "/"); w.Code != 451 || strings.Contains(w.Body.String(), "bad page") {
		t.Errorf("still shown: %d", w.Code)
	}
	if n := r.p.dropRefused(); n != 1 || r.pool.Used() >= before {
		t.Errorf("dropped %d, %d of %d bytes left", n, r.pool.Used(), before)
	}
	if w := browse(web, "GET", keep.ID+".localhost", "/same"); w.Body.String() != "bad page" {
		t.Errorf("the other site lost a shared block: %d", w.Code)
	}
	if reps, _ := Reports(r.opt.Dir); len(reps) != 0 {
		t.Error("the reports about it are answered")
	}
	if _, err := h.Publish("bad", siteFolder(t, map[string]string{"index.html": "bad again"}), PublishOptions{Days: 30}); err != nil {
		t.Fatal(err)
	}
	rs, _ = h.Push(ctx, h.Connector(nil))
	refused := false
	for _, x := range rs {
		refused = refused || !x.OK
	}
	if !refused || r.p.holds[s.ID] != nil {
		t.Errorf("the owner could send it again: %+v", rs)
	}
	// After a restart, with a damaged list: the start stops, and a running provider keeps the last list.
	if p2, err := NewProvider(r.opt); err != nil || !p2.refused.has(s.ID) {
		t.Fatal("the refusal must survive a restart", err)
	}
	good2, _ := os.ReadFile(refusalsFile(r.opt.Dir))
	if err := os.WriteFile(refusalsFile(r.opt.Dir), []byte("[{"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.p.refused.lookNow()
	if !r.p.refused.has(s.ID) {
		t.Error("a damaged list brought the site back")
	}
	if _, err := NewProvider(r.opt); err == nil {
		t.Error("started with a damaged list")
	}
	_ = os.WriteFile(refusalsFile(r.opt.Dir), good2, 0o600)
	if err := Allow(r.opt.Dir, s.ID); err != nil {
		t.Fatal(err)
	}
	if Allow(r.opt.Dir, s.ID) == nil || Refuse(r.opt.Dir, "../x", "", time.Now()) == nil {
		t.Error("wrong ids were accepted")
	}
	r.p.refused.lookNow()
	rs, err = h.Push(ctx, h.Connector(nil))
	allOK(t, rs, err)
	if w := browse(web, "GET", s.ID+".localhost", "/"); w.Body.String() != "bad again" {
		t.Errorf("allowed again: %d", w.Code)
	}
}

func TestTheComputersLimitsHoldInTheProvider(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	file := filepath.Join(t.TempDir(), "limits.json")
	var ahead atomic.Int64
	set := func(body string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(`{"format":"nexus-lend-limits-v1"`+body+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		ahead.Add(int64(3 * time.Second))
	}
	set("")
	g, err := lendlimits.OpenFile(file, true, nil, func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) })
	if err != nil {
		t.Fatal(err)
	}
	r := startRig(t, func(o *ProviderOptions) { o.Meter.Lend, o.Pool.Lend = g, g }, h)
	setProviders(t, h, 1, r)
	s, err := h.Publish("s", siteFolder(t, map[string]string{"index.html": strings.Repeat("x", 1000)}), PublishOptions{Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := h.Push(ctx, h.Connector(nil))
	allOK(t, rs, err)
	web := r.p.WebHandler("localhost", 8)
	shown := func() int { return browse(web, "GET", s.ID+".localhost", "/").Code }
	if shown() != 200 {
		t.Fatal("not shown")
	}
	for _, body := range []string{`,"paused":true`, `,"off":["sites"]`, `,"nonsense":1`, `,"upload_per_day_bytes":1`} {
		if set(body); shown() == 200 && browse(web, "GET", s.ID+".localhost", "/").Body.Len() >= 1000 {
			t.Errorf("%s did not stop the site", body)
		}
	}
	for _, body := range []string{`,"off":["storage"]`, `,"storage_max_bytes":1`, `,"keep_free_bytes":4611686018427387904`} {
		set(body)
		if shown() != 200 {
			t.Errorf("%s: the site is another service", body)
		}
		if _, err := h.Publish("s2", siteFolder(t, map[string]string{"index.html": body}), PublishOptions{Days: 30}); err != nil {
			t.Fatal(err)
		}
		if rs, err := h.Push(ctx, h.Connector(nil)); err == nil && rs[0].OK {
			t.Errorf("%s: a new block was stored", body)
		}
	}
	set("")
	rs, err = h.Push(ctx, h.Connector(nil))
	allOK(t, rs, err)
}
