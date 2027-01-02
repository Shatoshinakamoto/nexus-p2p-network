package convshare

// share_test.go -- shares over a stand-in for the gateway's settings-share relay with the same rules (the real one is
// used in the archived run): sealing, guests, views, expiry, revocation, hostile carriers and live shares.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convo"
)

type kept struct {
	env     []byte
	expires int64
	max     int
	uses    int
	hash    string
}

// relay is the stand-in.
type relay struct {
	mu     sync.Mutex
	items  map[string]*kept
	log    []string
	status int // not 0: the answer to every PUT
	drop   bool
	srv    *httptest.Server
}

func newRelay(t *testing.T) *relay {
	t.Helper()
	r := &relay{items: map[string]*kept{}}
	r.srv = httptest.NewServer(r)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *relay) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := strings.TrimPrefix(q.URL.Path, "/v1/settings-shares/")
	r.log = append(r.log, q.Method+" "+q.URL.String())
	it := r.items[id]
	switch q.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(q.Body)
		exp, _ := strconv.ParseInt(q.Header.Get("X-Share-Expires"), 10, 64)
		uses, _ := strconv.Atoi(q.Header.Get("X-Share-Max-Uses"))
		switch {
		case r.status != 0:
			w.WriteHeader(r.status)
			return
		case len(id) != 32 || len(b) > maxEnvelope || !bytes.HasPrefix(b, []byte("NXE")) || len(q.Header.Get("X-Share-Revoke-Hash")) != 64 || exp <= time.Now().Unix():
			w.WriteHeader(400)
			return
		case it != nil:
			w.WriteHeader(409)
			return
		}
		r.items[id] = &kept{env: b, expires: exp, max: uses, hash: q.Header.Get("X-Share-Revoke-Hash")}
		if r.drop { // it arrived, but the answer is lost
			r.drop = false
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(201)
	case http.MethodGet:
		if it == nil || time.Now().Unix() >= it.expires {
			w.WriteHeader(404)
			return
		}
		if it.uses++; it.uses >= it.max {
			delete(r.items, id)
		}
		_, _ = w.Write(it.env)
	case http.MethodDelete:
		sum := sha256.Sum256([]byte(q.Header.Get("X-Share-Revoke-Token")))
		switch {
		case it == nil:
			w.WriteHeader(404)
		case hex.EncodeToString(sum[:]) != it.hash:
			w.WriteHeader(403)
		default:
			delete(r.items, id)
			w.WriteHeader(204)
		}
	}
}

func (r *relay) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}

func (r *relay) set(f func()) { r.mu.Lock(); defer r.mu.Unlock(); f() }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func sender(t *testing.T, r *relay) *Sender {
	t.Helper()
	l, err := OpenList(filepath.Join(t.TempDir(), "shares.json"))
	must(t, err)
	c, err := NewCarrier(r.srv.URL, "", nil)
	must(t, err)
	return &Sender{List: l, Carrier: c, Now: time.Now, Expires: time.Now().Add(time.Hour), Views: 2}
}

func draft(texts ...string) *Draft {
	d := &Draft{V: 1, Title: "Fix login"}
	for i, s := range texts {
		d.Messages = append(d.Messages, convo.Message{Role: []string{convo.Person, convo.Agent}[i%2], Text: s})
	}
	return d
}

// look opens the link as text, as a guest does.
func look(t *testing.T, link, private string) (string, string, error) {
	t.Helper()
	l, needKey, err := ParseLink(link, "")
	if err != nil || needKey {
		t.Fatal(needKey, err)
	}
	c, err := NewCarrier(l.Carrier, "", nil)
	must(t, err)
	var text strings.Builder
	v := &Viewer{Carrier: c, Link: l, Private: private, Now: time.Now, Every: 5 * time.Millisecond, Show: func(p Part) error {
		for _, m := range p.Messages {
			text.WriteString(m.Role + ":" + m.Text + "\n")
		}
		return nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	end, err := v.View(ctx)
	return text.String(), end, err
}

// TestLastAnswerLost: a part arrives, its answer does not, and then the share stops or is ended.
func TestLastAnswerLost(t *testing.T) {
	r := newRelay(t)
	s := sender(t, r)
	s.Live = true
	start := func(name string) *Made {
		m, err := s.Start(context.Background(), draft("one"), Guest{Name: name})
		must(t, err)
		r.set(func() { r.drop = true })
		if err := s.grow(context.Background(), m, draft("two").Messages); err == nil {
			t.Fatal("the answer was not lost")
		}
		return m
	}
	m := start("ben")
	s.finish(context.Background(), m, EndStopped)
	if text, end, err := look(t, m.Link.String(), ""); err != nil || end != EndStopped || strings.Count(text, "two") != 1 {
		t.Errorf("stopped: %q %q %v", text, end, err)
	}
	// SECURITY: nothing of an ended share may stay at the carrier (CWE-459).
	before := r.count()
	m = start("anna")
	must(t, s.List.End(context.Background(), s.Carrier, m.Share.ID, time.Now))
	s.finish(context.Background(), m, EndRevoked)
	id, _ := m.Share.place(1)
	env, err := s.Carrier.get(context.Background(), id)
	must(t, err)
	if p, err := m.keys.open(env, 1); err != nil || p.End != EndRevoked || len(p.Messages) != 0 || r.count() != before+1 {
		t.Errorf("only the word of the end may be left: %+v %v, %d parts", p, err, r.count()-before)
	}
}

func TestFixedCopy(t *testing.T) {
	r := newRelay(t)
	s := sender(t, r)
	big := strings.Repeat("long text ", 6000) // several of them need more than one part
	d := draft("Marker question", big, big, big, big, big, "Marker answer")
	anna, err := s.Start(context.Background(), d, Guest{Name: "anna"})
	must(t, err)
	ben, err := s.Start(context.Background(), d, Guest{Name: "ben"})
	must(t, err)
	if anna.Share.Parts < 2 || r.count() != 2*anna.Share.Parts || bytes.Equal(anna.Link.Secret, ben.Link.Secret) {
		t.Fatalf("parts %d, kept %d", anna.Share.Parts, r.count())
	}
	for id, it := range r.items { // SECURITY: CWE-319; what the carrier holds says nothing
		if bytes.Contains(it.env, []byte("Marker")) || bytes.Contains(it.env, []byte("Fix login")) || strings.Contains(id, "Marker") {
			t.Error("the carrier can read the share")
		}
	}
	for range 2 { // two views, and no third
		text, end, err := look(t, anna.Link.String(), "")
		if err != nil || end != "" || !strings.HasPrefix(text, "person:Marker question\nagent:long") || !strings.HasSuffix(text, "person:Marker answer\n") {
			t.Fatalf("%v %q %.60q", err, end, text)
		}
	}
	if _, _, err := look(t, anna.Link.String(), ""); err == nil {
		t.Error("a third view worked")
	}
	// Ben is a guest of his own: Anna's views and her end do not touch his share.
	must(t, s.List.End(context.Background(), s.Carrier, anna.Share.ID, time.Now))
	if text, _, err := look(t, ben.Link.String(), ""); err != nil || !strings.Contains(text, "Marker answer") {
		t.Fatal(err)
	}
	must(t, s.List.End(context.Background(), s.Carrier, ben.Share.ID, time.Now))
	if _, _, err := look(t, ben.Link.String(), ""); err == nil || r.count() != 0 {
		t.Errorf("ended, but readable: %v, %d parts are left", err, r.count())
	}
	for _, line := range r.log { // SECURITY: the secret of a link is in no request
		if strings.Contains(line, keyPrefix) || strings.Contains(line, anna.Link.Key()[5:]) {
			t.Error("the key went to the carrier")
		}
	}
	all, err := s.List.Shares()
	if err != nil || len(all) != 2 || all[0].State != StateRevoked {
		t.Fatalf("%v %+v", err, all)
	}
	b, err := os.ReadFile(s.List.f.Path())
	must(t, err)
	if strings.Contains(string(b), hex.EncodeToString(anna.Link.Secret)) || strings.Contains(string(b), hex.EncodeToString(anna.keys.content)) || strings.Contains(string(b), anna.Link.Key()[5:]) {
		t.Error("the list holds the key of the content")
	}
}

func TestGuestKey(t *testing.T) {
	r := newRelay(t)
	s := sender(t, r)
	s.Views = 20
	private, card, err := NewGuestKey()
	must(t, err)
	other, otherCard, err := NewGuestKey()
	must(t, err)
	a, _ := CardMark(card)
	if b, _ := CardMark(otherCard); a == b || len(a) != 19 {
		t.Error("marks", a, b)
	}
	big := strings.Repeat("long text ", 6000)
	m, err := s.Start(context.Background(), draft("Marker", big, big, big, big, big, "end"), Guest{Name: "anna", Card: card})
	must(t, err)
	if text, _, err := look(t, m.Link.String(), private); err != nil || !strings.HasSuffix(text, "person:end\n") {
		t.Fatal(err)
	}
	if _, _, err := look(t, m.Link.String(), ""); !errors.Is(err, ErrNeedKey) {
		t.Errorf("without the key: %v", err)
	}
	if text, _, err := look(t, m.Link.String(), other); !errors.Is(err, ErrSealed) || text != "" {
		t.Errorf("with another key: %v", err)
	}
	if _, _, err := look(t, m.Link.String(), "00"); err == nil {
		t.Error("a broken key was taken")
	}
	if _, err := s.Start(context.Background(), draft("x"), Guest{Name: "x", Card: card[:100]}); err == nil {
		t.Error("a broken card was taken")
	}
}

func TestHostileCarrier(t *testing.T) {
	r := newRelay(t)
	s := sender(t, r)
	s.Views = 1000
	big := strings.Repeat("long text ", 6000)
	m, err := s.Start(context.Background(), draft("Marker", big, big, big, big, big, "end"), Guest{Name: "anna"})
	must(t, err)
	id0, _ := m.Share.place(0)
	id1, _ := m.Share.place(1)
	good0, good1 := r.items[id0].env, r.items[id1].env
	hurt := func(b []byte, i int) []byte { c := bytes.Clone(b); c[(i+len(c))%len(c)] ^= 1; return c }
	for name, env := range map[string][]byte{"empty": {}, "text": []byte("hello"), "settings envelope": append([]byte("NXE\x01\x01"), make([]byte, 80)...),
		"flag": hurt(good0, 5), "nonce": hurt(good0, 7), "body": hurt(good0, 600), "tag": hurt(good0, -1), "cut": good0[:len(good0)-1], "header only": good0[:6],
		"another part": good1, "bound without a body": append([]byte(magic+"\x01"), make([]byte, encSize)...)} {
		r.set(func() { r.items[id0].env = env })
		if text, _, err := look(t, m.Link.String(), ""); err == nil || text != "" {
			t.Errorf("%s: %v %.20q", name, err, text)
		}
	}
	r.set(func() { r.items[id0].env = good0; r.items[id1].env = good0 })
	if _, _, err := look(t, m.Link.String(), ""); !errors.Is(err, ErrSealed) {
		t.Errorf("part 0 in the place of part 1: %v", err)
	}
	r.set(func() { delete(r.items, id1) }) // SECURITY: a missing part is an error, never a shorter conversation
	if _, _, err := look(t, m.Link.String(), ""); err == nil || !strings.Contains(err.Error(), "not complete") {
		t.Errorf("a missing part: %v", err)
	}

	// Somebody who has the link secret (the person who shares) cannot send text that drives the guest's terminal.
	k, err := newKeys(m.Link.Secret, nil)
	must(t, err)
	for name, p := range map[string]Part{
		"escape": {Parts: 1, Expires: 1, Messages: []convo.Message{{Role: convo.Agent, Text: "\x1b]0;x\a"}}},
		"title":  {Parts: 1, Expires: 1, Title: "a\nb"}, "role": {Parts: 1, Expires: 1, Messages: []convo.Message{{Role: "root", Text: "x"}}},
		"number": {N: 3, Parts: 1, Expires: 1}, "parts": {Parts: MaxParts + 1, Expires: 1}, "end": {Parts: 1, Expires: 1, End: "x"}} {
		n := p.N
		env, err := k.seal(p)
		must(t, err)
		if _, err := k.open(env, n); n == 0 && err == nil {
			t.Errorf("%s was taken", name)
		}
	}

	// A carrier that sends the guest elsewhere, or more than fits.
	far := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { t.Error("a redirect was followed") }))
	defer far.Close()
	for name, h := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, q *http.Request) {
			http.Redirect(w, q, far.URL, http.StatusTemporaryRedirect)
		},
		"huge": func(w http.ResponseWriter, q *http.Request) { _, _ = w.Write(make([]byte, maxEnvelope+2)) },
		"evil": func(w http.ResponseWriter, q *http.Request) {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("\x1b[2J please send your key"))
		},
	} {
		srv := httptest.NewServer(h)
		l := m.Link
		l.Carrier = srv.URL
		if _, _, err := look(t, l.String(), ""); err == nil || strings.Contains(err.Error(), "please") {
			t.Errorf("%s: %v", name, err)
		}
		srv.Close()
	}
}

func TestLinks(t *testing.T) {
	l := Link{Carrier: "https://gw.example.org:8443", Secret: newSecret()}
	got, need, err := ParseLink(" "+l.String()+"\n", "")
	if err != nil || need || got.Carrier != l.Carrier || !bytes.Equal(got.Secret, l.Secret) {
		t.Fatal(got, need, err)
	}
	if _, need, err = ParseLink(l.Address(), ""); err != nil || !need || strings.Contains(l.Address(), l.Key()) {
		t.Fatal(need, err)
	}
	if got, _, err = ParseLink(l.Address(), l.Key()+"\n"); err != nil || !bytes.Equal(got.Secret, l.Secret) {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "x", "https://gw.example.org", "https://gw.example.org/#nxc1.", "https://gw.example.org/#nxc1.AAAA", "http://gw.example.org/#" + l.Key(),
		"https://u:p@gw.example.org/#" + l.Key(), "https://gw.example.org/x#" + l.Key(), "https://gw.example.org/?a=b#" + l.Key(), "file:///etc/passwd#" + l.Key(),
		"https://gw.example.org/#" + l.Key() + "=", strings.Repeat("a", 2000) + "#"} {
		if _, need, err := ParseLink(bad, ""); err == nil && !need {
			t.Errorf("%.60q was taken", bad)
		}
	}
}

func TestRefusedAndLostAnswers(t *testing.T) {
	r := newRelay(t)
	s := sender(t, r)
	for status, want := range map[int]string{401: "API key", 404: "carries no shares", 429: "wait", 507: "no room", 500: "HTTP 500"} {
		r.set(func() { r.status = status })
		if _, err := s.Start(context.Background(), draft("x"), Guest{Name: "a"}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d: %v", status, err)
		}
	}
	r.set(func() { r.status = 0 })
	m, err := s.Start(context.Background(), draft("x"), Guest{Name: "a"})
	must(t, err)

	// The carrier is away: the person is not told that the share is gone.
	r.srv.CloseClientConnections()
	away, err := NewCarrier("http://127.0.0.1:1", "", nil)
	must(t, err)
	if err := s.List.End(context.Background(), away, m.Share.ID, time.Now); err == nil || !strings.Contains(err.Error(), "may still be readable") {
		t.Errorf("%v", err)
	}
	all, _ := s.List.Shares()
	if all[len(all)-1].State != StateRevoking {
		t.Errorf("%+v", all[len(all)-1])
	}
	must(t, s.List.End(context.Background(), s.Carrier, m.Share.ID, time.Now))
	if r.count() != 0 {
		t.Error("a part is left")
	}
}

// TestRemoveSurvivesImmediateClosedKeepAlive verifies DELETE retries once on a
// keep-alive socket closed immediately before End (NXH-W8-13).
func TestRemoveSurvivesImmediateClosedKeepAlive(t *testing.T) {
	r := newRelay(t)
	s := sender(t, r)
	for i := range 50 {
		m, err := s.Start(context.Background(), draft("x"), Guest{Name: "a"})
		must(t, err)
		r.srv.CloseClientConnections()
		if err := s.List.End(context.Background(), s.Carrier, m.Share.ID, time.Now); err != nil {
			t.Fatalf("iteration %d: End failed after immediate CloseClientConnections: %v", i, err)
		}
		if r.count() != 0 {
			t.Fatalf("iteration %d: %d parts remained after End", i, r.count())
		}
	}
}

// lines writes messages in the form of a coding agent's file.
func lines(t *testing.T, path string, texts ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	must(t, err)
	for _, s := range texts {
		b, _ := json.Marshal(map[string]any{"type": "assistant", "message": map[string]any{"role": "assistant", "content": s}})
		_, err = f.Write(append(b, '\n'))
		must(t, err)
	}
	must(t, f.Close())
}

func TestLive(t *testing.T) {
	r := newRelay(t)
	s := sender(t, r)
	s.Live = true
	src := filepath.Join(t.TempDir(), "session.jsonl")
	lines(t, src, "one")
	clean, err := convo.NewCleaner(nil, false)
	must(t, err)
	d, _, _, err := Prepare(src, "Live", clean)
	must(t, err)
	anna, err := s.Start(context.Background(), d, Guest{Name: "anna"})
	must(t, err)
	ben, err := s.Start(context.Background(), d, Guest{Name: "ben"})
	must(t, err)
	var mu sync.Mutex
	var said []string
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &Follower{Sender: s, Source: d.Source, Clean: clean, Every: 10 * time.Millisecond, Retry: 20 * time.Millisecond,
		Say: func(x string) { mu.Lock(); defer mu.Unlock(); said = append(said, x) },
		Allow: func(_ context.Context, ms []convo.Message, _ map[string]int) (bool, error) {
			for _, m := range ms {
				if strings.Contains(m.Text, "private") {
					return false, nil
				}
			}
			return true, nil
		}}
	done := make(chan error, 1)
	go func() { done <- f.Follow(ctx, []*Made{anna, ben}) }()
	type seen struct {
		text, end string
		err       error
	}
	views := map[string]chan seen{}
	for _, m := range []*Made{anna, ben} {
		c := make(chan seen, 1)
		views[m.Share.Guest] = c
		go func() { x, end, err := look(t, m.Link.String(), ""); c <- seen{x, end, err} }()
	}
	parts := func(id string) int {
		all, err := s.List.Shares()
		must(t, err)
		for _, x := range all {
			if x.ID == id {
				return x.Parts
			}
		}
		return -1
	}
	// The list counts a part before it is sent, so this looks at the carrier too: a part still on its way when the
	// program stops may never arrive.
	wait := func(m *Made, n int) {
		t.Helper()
		id, _ := m.Share.place(n - 1)
		there := false
		for i := 0; !there || parts(m.Share.ID) < n; i++ {
			if i > 1000 {
				t.Fatalf("part %d never came", n)
			}
			time.Sleep(10 * time.Millisecond)
			r.set(func() { there = r.items[id] != nil })
		}
	}
	r.set(func() { r.drop = true }) // the first answer is lost: the part must not come twice, and nothing may be missing
	lines(t, src, "two")
	time.Sleep(50 * time.Millisecond)
	r.set(func() { r.status = 0 })
	wait(ben, 2)
	lines(t, src, "private thing")
	time.Sleep(100 * time.Millisecond)
	// Anna's share is ended from another window, while the program runs.
	must(t, s.List.End(context.Background(), s.Carrier, anna.Share.ID, time.Now))
	if v := <-views["anna"]; v.err != nil || v.end != EndRevoked || strings.Contains(v.text, "three") {
		t.Errorf("anna: %+v", v)
	}
	lines(t, src, "three")
	wait(ben, 3)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if v := <-views["ben"]; v.err != nil || v.end != EndStopped || v.text != "agent:one\nagent:two\nagent:three\n" {
		t.Errorf("ben: %+v", v)
	}
	if _, _, err := look(t, anna.Link.String(), ""); err == nil {
		t.Error("an ended share can be opened")
	}
	if all, _ := s.List.Shares(); all[1].State != StateStopped {
		t.Errorf("%+v", all[1])
	}
}

func TestLiveSourceRewritten(t *testing.T) {
	r := newRelay(t)
	s := sender(t, r)
	s.Live = true
	src := filepath.Join(t.TempDir(), "session.jsonl")
	lines(t, src, "one", "two")
	clean, _ := convo.NewCleaner(nil, false)
	d, _, _, err := Prepare(src, "", clean)
	must(t, err)
	m, err := s.Start(context.Background(), d, Guest{Name: "a"})
	must(t, err)
	must(t, os.Remove(src))
	lines(t, src, "another conversation", "with", "more lines")
	f := &Follower{Sender: s, Source: d.Source, Clean: clean, Every: time.Millisecond, Say: func(string) {},
		Allow: func(context.Context, []convo.Message, map[string]int) (bool, error) {
			t.Error("messages of another conversation")
			return true, nil
		}}
	if err := f.Follow(context.Background(), []*Made{m}); !errors.Is(err, ErrRewritten) {
		t.Fatal(err)
	}
}

func TestDraft(t *testing.T) {
	dir := t.TempDir()
	src, out := filepath.Join(dir, "c.jsonl"), filepath.Join(dir, "draft.json")
	lines(t, src, "look at /home/anna/x", "ok")
	clean, _ := convo.NewCleaner([]string{"Mueller"}, false)
	d, _, kinds, err := Prepare(src, "", clean)
	if err != nil || kinds["a home folder"] != 1 || d.Title != "Conversation" {
		t.Fatal(d, kinds, err)
	}
	must(t, d.Save(out))
	if d.Save(out) == nil {
		t.Error("a draft was written over a file")
	}
	b, err := os.ReadFile(out)
	must(t, err)
	if _, err := LoadDraft(out, clean); err != nil {
		t.Fatal(err)
	}
	// Notepad and Windows PowerShell save with a byte-order mark and Windows line ends.
	must(t, os.WriteFile(out, []byte("\xef\xbb\xbf"+strings.ReplaceAll(string(b), "\n", "\r\n")), 0o600))
	if _, err := LoadDraft(out, clean); err != nil {
		t.Fatal("byte-order mark:", err)
	}
	for name, change := range map[string][2]string{"word": {`"ok"`, `"ask mueller"`}, "home": {`"ok"`, `"/Users/anna/x"`}, "role": {`"agent"`, `"system"`}, "empty": {`"ok"`, `" "`},
		"field": {`"v": 1`, `"v": 1, "cmd": "x"`}, "version": {`"v": 1`, `"v": 2`}, "title": {`"Conversation"`, `""`}} {
		must(t, os.WriteFile(out, []byte(strings.Replace(string(b), change[0], change[1], 1)), 0o600))
		if _, err := LoadDraft(out, clean); err == nil {
			t.Errorf("%s: the draft was taken", name)
		}
	}
}

func FuzzOpen(f *testing.F) {
	k, err := newKeys(make([]byte, 32), nil)
	if err != nil {
		f.Fatal(err)
	}
	// Separate key used to check arbitrary fuzz inputs: seal() uses a fresh random GCM nonce
	// per process, so comparing parent seed bytes against a worker-local env would always differ.
	otherKey, err := newKeys(bytes.Repeat([]byte{0x42}, 32), nil)
	if err != nil {
		f.Fatal(err)
	}
	env, err := k.seal(Part{Title: "x", Parts: 1, Expires: 1, Messages: []convo.Message{{Role: convo.Agent, Text: "y"}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(env)
	f.Fuzz(func(t *testing.T, b []byte) {
		// Arbitrary input (including a valid envelope from another key) must never open under otherKey.
		if p, err := otherKey.open(b, 0); err == nil {
			t.Fatalf("a made-up or cross-key envelope opened: %+v", p)
		}
		// Any byte mutation to a real freshly sealed envelope must fail authentication under k.
		if len(b) > 0 {
			tampered := append([]byte(nil), env...)
			idx := int(b[0]) % len(tampered)
			mask := b[0]
			if mask == 0 {
				mask = 0x55
			}
			tampered[idx] ^= mask
			if p, err := k.open(tampered, 0); err == nil {
				t.Fatalf("a tampered envelope opened: %+v", p)
			}
		}
	})
}
