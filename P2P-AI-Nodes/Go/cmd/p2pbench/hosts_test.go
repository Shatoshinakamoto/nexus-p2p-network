// hosts_test.go: `p2pbench hosts push|pull|keys` and `own --source` (hosts.go, own.go) against a stand-in for a
// server that keeps host scores. The rules for what a source sends are tested in internal/benchprov/hosts_test.go.
package main

import (
	"bytes"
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
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// hostsFixture is a folder with one signed result and a server that knows it. mode changes what the server does.
type hostsFixture struct {
	dir, record, cid, url string
	mode                  string
	posts                 int
}

func newHostsFixture(t *testing.T) *hostsFixture {
	t.Helper()
	b, err := os.ReadFile("../../sharepkg/testdata/bench-result-ed25519.json")
	if err != nil {
		t.Fatal(err)
	}
	f := &hostsFixture{dir: t.TempDir(), record: string(b), cid: sharepkg.CIDOf(b)}
	op := ed25519.NewKeyFromSeed(bytes.Repeat([]byte("O"), 32))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := func(code int, v any) { w.WriteHeader(code); _ = json.NewEncoder(w).Encode(v) }
		switch {
		case f.mode == "refuse":
			reply(http.StatusForbidden, map[string]string{"error": "not_admitted"})
		case r.Method == http.MethodPost:
			f.posts++
			_, _ = io.Copy(io.Discard, r.Body)
			reply(http.StatusCreated, map[string]int{"kept": 1})
		case strings.HasSuffix(r.URL.Path, "/keys"):
			list := fmt.Sprintf(`{"v":1,"issued_at":%d,"keys":[%q,%q]}`, time.Now().UnixMilli(), strings.Repeat("1", 64), strings.Repeat("2", 64))
			reply(http.StatusOK, map[string]string{"list": list, "sig": hex.EncodeToString(ed25519.Sign(op, []byte("NEXUS-BENCH-HOST-KEYS-V1\n"+list)))})
		case f.mode == "altered":
			reply(http.StatusOK, map[string]any{"results": []string{f.record, f.record + " "}})
		default:
			reply(http.StatusOK, map[string]any{"results": []string{f.record}})
		}
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// call runs `p2pbench hosts ...` and returns the exit code and both outputs.
func (f *hostsFixture) call(args ...string) (int, string, string) {
	var so, se bytes.Buffer
	code := hostsCmd(args, &so, &se)
	return code, so.String(), se.String()
}

func TestHostsCommandFlags(t *testing.T) {
	f := newHostsFixture(t)
	model, out := "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku", filepath.Join(f.dir, "out")
	pin := strings.Repeat("0", 64)
	many := []string{"push"}
	for i := range 17 {
		many = append(many, "--source", fmt.Sprintf("https://s%d.example", i))
	}
	for name, a := range map[string][]string{
		"nothing": {}, "other word": {"list"}, "no source": {"push", "x.json"}, "other flag": {"push", "--source", f.url, "--model", model, "x"},
		"plain http": {"push", "--source", "http://scores.example", "x.json"}, "too many sources": append(many, "x.json"),
		"no time": {"push", "--source", f.url, "--timeout", "0s", "x"}, "too long": {"push", "--source", f.url, "--timeout", "2h", "x"},
		"push nothing": {"push", "--source", f.url}, "pull without a folder": {"pull", "--source", f.url},
		"pull with a word too many": {"pull", "--source", f.url, "--out", out, "x"}, "bad model": {"pull", "--source", f.url, "--out", out, "--model", "../x"},
		"bad benchmark": {"pull", "--source", f.url, "--out", out, "--benchmark", "A&b=c"}, "keys without a pin": {"keys", "--source", f.url},
		"short pin": {"keys", "--source", f.url, "--pin", pin[2:]}, "keys of two": {"keys", "--source", f.url, "--source", "https://b.example", "--pin", pin},
	} {
		if code, so, se := f.call(a...); code != 2 || so != "" || se == "" {
			t.Errorf("%s: exit %d, %q, %q", name, code, so, se)
		}
	}
	if _, err := os.Stat(out); err == nil || f.posts != 0 {
		t.Fatal("a refused call did something")
	}
}

func TestHostsCommands(t *testing.T) {
	f := newHostsFixture(t)
	file := filepath.Join(f.dir, "r.json")
	if err := os.WriteFile(file, []byte(f.record), 0o600); err != nil {
		t.Fatal(err)
	}
	// The same address twice is one source.
	code, so, se := f.call("push", "--source", f.url, "--source", f.url+"/", file)
	if want := `{"skipped_files":0,"sources":[{"source":"` + f.url + `","kept":1,"known":0}]}` + "\n"; code != 0 || so != want || f.posts != 1 {
		t.Fatalf("push: exit %d, %q, %q", code, so, se)
	}
	f.mode = "refuse"
	if code, so, _ = f.call("push", "--source", f.url, file); code != 1 || !strings.Contains(so, `"refused":{"not_admitted":1}`) {
		t.Fatalf("refused push: exit %d, %q", code, so)
	}

	f.mode = ""
	out := filepath.Join(f.dir, "new", "scores")
	kept := filepath.Join(out, f.cid+".json")
	pull := func(wantNew int) {
		t.Helper()
		code, so, se := f.call("pull", "--source", f.url, "--out", out, "--model", modelOf(t, f.record))
		if code != 0 || !strings.Contains(so, fmt.Sprintf(`"new":%d,"records":1`, wantNew)) {
			t.Fatalf("pull: exit %d, %q, %q", code, so, se)
		}
		if b, err := os.ReadFile(kept); err != nil || string(b) != f.record { // the exact signed text, by its content id
			t.Fatalf("the record is not there: %v", err)
		}
	}
	pull(1)
	mine := filepath.Join(out, "mine.txt")
	if err := os.WriteFile(mine, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	pull(0)
	// A damaged file of the same length is written again.
	if err := os.WriteFile(kept, []byte(strings.Repeat("x", len(f.record))), 0o600); err != nil {
		t.Fatal(err)
	}
	pull(1)
	if _, err := os.Stat(mine); err != nil {
		t.Fatal("another file of the folder is gone")
	}
	// What does not verify is counted, dropped and shown by the exit code.
	f.mode = "altered"
	if code, so, _ = f.call("pull", "--source", f.url, "--out", out, "--model", modelOf(t, f.record)); code != 1 || !strings.Contains(so, `"bad":1`) || !strings.Contains(so, `"records":1`) {
		t.Fatalf("altered: exit %d, %q", code, so)
	}
	f.mode = ""
	if code, so, _ = f.call("pull", "--source", f.url, "--out", out, "--model", modelOf(t, f.record), "--require-pq"); code != 1 || !strings.Contains(so, `"records":0`) {
		t.Fatalf("require-pq: exit %d, %q", code, so)
	}
	if runtime.GOOS != "windows" { // SECURITY: records are not written through a link (CWE-59)
		link := filepath.Join(f.dir, "link")
		if err := os.Symlink(out, link); err != nil {
			t.Fatal(err)
		}
		if code, _, _ = f.call("pull", "--source", f.url, "--out", link); code != 1 {
			t.Fatalf("link: exit %d", code)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(out, ".p2pbench-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}

	pin := hex.EncodeToString(ed25519.NewKeyFromSeed(bytes.Repeat([]byte("O"), 32)).Public().(ed25519.PublicKey))
	if code, so, se = f.call("keys", "--source", f.url, "--pin", pin); code != 0 || so != strings.Repeat("1", 64)+"\n"+strings.Repeat("2", 64)+"\n" {
		t.Fatalf("keys: exit %d, %q, %q", code, so, se)
	}
	if code, so, _ = f.call("keys", "--source", f.url, "--pin", strings.Repeat("0", 64)); code != 1 || so != "" {
		t.Fatalf("wrong pin: exit %d, %q", code, so)
	}
}

func modelOf(t *testing.T, record string) string {
	t.Helper()
	r, err := sharepkg.VerifyHostResult([]byte(record), sharepkg.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	return r.ModelCID
}

// TestOwnSources: each change goes to every source once; one that refuses is asked again after an hour, not before.
func TestOwnSources(t *testing.T) {
	a, b := newHostsFixture(t), newHostsFixture(t)
	file := filepath.Join(a.dir, "r.json")
	if err := os.WriteFile(file, []byte(a.record), 0o600); err != nil {
		t.Fatal(err)
	}
	all, err := hostSources([]string{a.url, b.url})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	s := ownSources{all: all, left: all, log: func(f string, v ...any) { lines = append(lines, fmt.Sprintf(f, v...)) }}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	b.mode = "refuse"
	for _, at := range []time.Duration{0, time.Minute, 59 * time.Minute} {
		s.send(context.Background(), file, now.Add(at))
	}
	if a.posts != 1 || b.posts != 0 || len(lines) != 2 || !strings.HasSuffix(lines[1], "did not take the scores: not_admitted") {
		t.Fatalf("%d and %d requests, %q", a.posts, b.posts, lines)
	}
	b.mode = ""
	s.send(context.Background(), file, now.Add(time.Hour))
	s.send(context.Background(), file, now.Add(9*time.Hour))
	if a.posts != 1 || b.posts != 1 || len(s.left) != 0 {
		t.Fatalf("%d and %d requests after an hour", a.posts, b.posts)
	}
	s.left, s.next, lines = s.all, time.Time{}, nil // a new bundle
	s.send(context.Background(), filepath.Join(a.dir, "missing.json"), now)
	if len(s.left) != 2 || len(lines) != 1 {
		t.Fatalf("a missing bundle: %q", lines)
	}
	var none ownSources
	none.send(context.Background(), file, now) // nothing named, nothing done
	if _, err := hostSources(append(make([]string, 16), "https://x.example")); err == nil {
		t.Fatal("17 sources accepted")
	}
}
