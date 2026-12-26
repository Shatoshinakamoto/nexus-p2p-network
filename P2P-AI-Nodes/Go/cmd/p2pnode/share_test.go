package main

// share_test.go -- `p2pnode --share-op` as a person and a guest use it (SHP-N13): arguments, the question, the links, the
// view and the end of a share. Hostile carriers and live shares are tested in internal/convshare.

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func shareCtx(t *testing.T, ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args ...string) int {
	t.Helper()
	fs := flag.NewFlagSet("p2pnode", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var a shareFlags
	a.register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	if err := noStrayWords(fs); err != nil || !a.given(fs) {
		t.Fatalf("%q: %v", args, err)
	}
	return shareRunCtx(ctx, a, stdin, stdout, stderr)
}

func share(t *testing.T, stdin string, args ...string) (code int, out, text string) {
	t.Helper()
	var o, e bytes.Buffer
	code = shareCtx(t, context.Background(), strings.NewReader(stdin), &o, &e, args...)
	return code, o.String(), e.String()
}

// shareStore keeps parts as the gateway's relay does; reads are not counted here (internal/convshare tests that).
func shareStore(t *testing.T) string {
	t.Helper()
	var mu sync.Mutex
	items := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, ok := items[r.URL.Path]
		switch {
		case r.Method == http.MethodPut:
			items[r.URL.Path], _ = io.ReadAll(r.Body)
			w.WriteHeader(201)
		case !ok:
			w.WriteHeader(404)
		case r.Method == http.MethodDelete:
			delete(items, r.URL.Path)
			w.WriteHeader(204)
		default:
			_, _ = w.Write(b)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestShareArguments(t *testing.T) {
	for args, want := range map[string]string{
		"--share-title x":             "--share-op must be",
		"--share-op send":             "--share-op must be",
		"--share-op prepare":          "needs --share-from",
		"--share-op list --share-yes": "takes no --share-yes",
		"--share-op start --share-draft d --share-gateway https://a":                                                     "needs --share-guest",
		"--share-op start --share-draft d --share-gateway https://a --share-guest a --share-expires 1s":                  "between 5m",
		"--share-op start --share-draft d --share-gateway https://a --share-guest a --share-expires 1000h":               "between 5m",
		"--share-op start --share-draft d --share-gateway https://a --share-guest a --share-views 0":                     "between 1 and 1000",
		"--share-op start --share-draft d --share-gateway https://a --share-guest a --share-auto":                        "needs --share-live",
		"--share-op start --share-draft d --share-gateway https://a --share-guest a --share-live --share-yes":            "add --share-auto",
		"--share-op start --share-draft d --share-gateway https://a --share-guest a --share-guest b --share-guest-key k": "exactly one",
		"--share-op revoke --share-id x": "at least 4 characters",
	} {
		if code, out, text := share(t, "", strings.Split(args, " ")...); code != 2 || out != "" || !strings.Contains(text, want) {
			t.Errorf("%s: %d %s %s", args, code, out, text)
		}
	}
}

func TestShareForAGuest(t *testing.T) {
	gw, dir := shareStore(t), t.TempDir()
	in := func(n string) string { return filepath.Join(dir, n) }
	if err := os.WriteFile(in("chat.json"), []byte(`{"title":"Login","messages":[{"role":"user","content":"Fix /home/anna/shop"},{"role":"assistant","content":"Fixed"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, text := share(t, "", "--share-op", "prepare", "--share-from", in("chat.json"), "--share-out", in("draft.json")); code != 0 || !strings.Contains(text, "READ IT NOW") || !strings.Contains(out, "a home folder") {
		t.Fatalf("%d %s %s", code, out, text)
	}
	start := []string{"--share-op", "start", "--share-draft", in("draft.json"), "--share-gateway", gw, "--share-state", in("shares.json")}
	for _, no := range []string{"", "no\n", "y\n"} { // SECURITY: only the word itself shares anything
		if code, out, _ := share(t, no, append(start, "--share-guest", "Anna")...); code != 1 || strings.Contains(out, "nxc1") {
			t.Errorf("%q: %d %s", no, code, out)
		}
	}
	code, out, text := share(t, "", "--share-op", "guest-key", "--share-out", in("guest.key"))
	var made struct{ Card, Mark string }
	if json.Unmarshal([]byte(out), &made) != nil || code != 0 || !strings.Contains(text, made.Mark) {
		t.Fatalf("%d %s %s", code, out, text)
	}
	if err := os.WriteFile(in("card"), []byte(made.Card+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, text = share(t, "yes\n", append(start, "--share-guest", "Anna", "--share-guest-key", in("card"), "--share-key-apart")...)
	var res struct {
		Shares []struct{ ID, Guest, Link, Key string }
	}
	if json.Unmarshal([]byte(out), &res) != nil || code != 0 || len(res.Shares) != 1 || !strings.Contains(text, "Person: Fix ~/shop") || !strings.Contains(text, made.Mark) {
		t.Fatalf("%d %s %s", code, out, text)
	}
	s := res.Shares[0]
	if strings.Contains(s.Link, s.Key) {
		t.Error("the key is in the link")
	}
	both := s.Link + "\n" + s.Key + "\n"
	if code, out, text := share(t, both, "--share-op", "view", "--share-key", in("guest.key")); code != 0 || !strings.Contains(out, "Login\n(read-only") || !strings.Contains(out, "Agent: Fixed") {
		t.Fatalf("%d %s %s", code, out, text)
	}
	for name, x := range map[string][2]string{"no guest key": {both, ""}, "no link key": {s.Link + "\n\n", in("guest.key")}, "no link": {"\n", ""}} {
		args := []string{"--share-op", "view"}
		if x[1] != "" {
			args = append(args, "--share-key", x[1])
		}
		if code, out, _ := share(t, x[0], args...); code != 1 || strings.Contains(out, "Fixed") {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	code, out, text = share(t, "", "--share-op", "list", "--share-state", in("shares.json"))
	if code != 0 || !strings.Contains(text, "open") || strings.Contains(out+text, s.Key) || strings.Contains(out, `"revoke"`) || strings.Contains(out, `"ids"`) {
		t.Errorf("%d %s %s", code, out, text)
	}
	if code, out, text := share(t, "", "--share-op", "revoke", "--share-id", s.ID[:6], "--share-state", in("shares.json")); code != 0 {
		t.Fatalf("%d %s %s", code, out, text)
	}
	if code, out, _ := share(t, both, "--share-op", "view", "--share-key", in("guest.key")); code != 1 || strings.Contains(out, "Fixed") {
		t.Errorf("an ended share: %d %s", code, out)
	}
	if code, _, _ := share(t, "", "--share-op", "revoke", "--share-id", "all", "--share-state", in("shares.json")); code != 1 {
		t.Error("there was nothing left to end")
	}
}

func TestShareLiveAsks(t *testing.T) {
	gw, dir := shareStore(t), t.TempDir()
	chat, draft := filepath.Join(dir, "chat.jsonl"), filepath.Join(dir, "draft.json")
	say := func(s string) {
		f, err := os.OpenFile(chat, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(`{"role":"user","content":"` + s + `"}` + "\n")
		_ = f.Close()
	}
	say("one")
	if code, _, text := share(t, "", "--share-op", "prepare", "--share-from", chat, "--share-out", draft); code != 0 {
		t.Fatal(text)
	}
	r, w := io.Pipe()
	var out, text syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- shareCtx(t, context.Background(), r, &out, &text, "--share-op", "start", "--share-draft", draft, "--share-gateway", gw, "--share-guest", "Ben",
			"--share-live", "--share-state", filepath.Join(dir, "s.json"))
	}()
	wait := func(want string) {
		t.Helper()
		for i := 0; !strings.Contains(text.String(), want); i++ {
			if i > 2000 {
				t.Fatalf("%q never came: %s", want, text.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait("Share all of this?")
	_, _ = io.WriteString(w, "yes\n")
	wait("until you press")
	var res struct{ Shares []struct{ Link string } }
	if err := json.Unmarshal([]byte(out.String()), &res); err != nil {
		t.Fatal(err)
	}
	say("not this")
	wait("Person: not this")
	_, _ = io.WriteString(w, "no\n")
	time.Sleep(50 * time.Millisecond)
	say("three")
	wait("Person: three")
	_, _ = io.WriteString(w, "yes\n")
	time.Sleep(50 * time.Millisecond)
	say("four")
	wait("Person: four")
	_, _ = io.WriteString(w, "stop\n")
	if code := <-done; code != 1 {
		t.Errorf("exit %d", code)
	}
	code, got, words := share(t, res.Shares[0].Link+"\n", "--share-op", "view")
	if code != 0 || !strings.Contains(got, "Person: one\n\nPerson: three") || strings.Contains(got, "not this") || strings.Contains(got, "four") || !strings.Contains(words, "nothing more is shared") {
		t.Errorf("%d %s %s", code, got, words)
	}
}
