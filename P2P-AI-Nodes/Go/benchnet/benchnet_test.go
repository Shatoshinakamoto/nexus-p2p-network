// benchnet_test.go — tests for benchnet.go against a stand-in for the runtime's routes.
//
// SECURITY cases: only a literal loopback address (CWE-918), errors without address or token (CWE-209), bytes that do
// not hash to the listed id are not used (CWE-345), and every record is fetched once (CWE-400).
package benchnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const testToken = "test-token-0123456789abcdef"

func TestLoopbackOK(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:11520", "https://127.0.0.1:1/", "http://[::1]:9"} {
		if c, err := New(u, testToken); err != nil {
			t.Errorf("%s refused", u)
		} else {
			c.Close()
		}
	}
	for _, u := range []string{"", "http://localhost:11520", "http://192.0.2.1:1", "http://example.org", "ftp://127.0.0.1",
		"http://a:b@127.0.0.1:1", "http://127.0.0.1:1/x", "http://127.0.0.1:1?a=b", "http://127.0.0.1.example.org"} {
		if _, err := New(u, testToken); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func testClient(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/", testToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, srv
}

// The errors say what to do, and never hold the address or the token (CWE-209).
func TestErrors(t *testing.T) {
	code, body := 0, ""
	c, srv := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	})
	ctx := context.Background()
	for _, x := range []struct {
		code       int
		body, want string
	}{{401, "", "token"}, {403, "", "token"}, {409, "", "share_bench on"}, {500, "", "could not list"}, {302, "", "could not list"},
		{200, "{", "malformed"}, {200, strings.Repeat("x", 1<<20+1), "too long"}} {
		code, body = x.code, x.body
		if _, err := c.List(ctx, "job"); err == nil || !strings.Contains(err.Error(), x.want) ||
			strings.Contains(err.Error(), srv.URL) || strings.Contains(err.Error(), testToken) {
			t.Errorf("list, HTTP %d: %v", x.code, err)
		}
	}
	code, body = 422, ""
	if _, err := c.List(ctx, "part"); !errors.Is(err, ErrKind) {
		t.Errorf("an unknown kind is not recognized: %v", err)
	}
	for x, want := range map[int]error{422: ErrRefused, 413: ErrRefused, 409: ErrOff, 401: ErrToken, 507: nil, 500: nil} {
		code = x
		left, err := c.Send(ctx, []byte("a"), []byte("b"))
		if err == nil || len(left) != 2 || (want != nil && !errors.Is(err, want)) || errors.Is(err, ErrRefused) != (want == ErrRefused) {
			t.Errorf("send, HTTP %d: %d left, %v", x, len(left), err)
		}
	}
	srv.Close()
	if _, err := c.List(ctx, "job"); !errors.Is(err, ErrUnreachable) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("a runtime that does not run: %v", err)
	}
}

func TestSendStopsAtTheFirstFailure(t *testing.T) {
	var got []string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 10)
		n, _ := r.Body.Read(b)
		if got = append(got, string(b[:n])); string(b[:n]) == "2" {
			w.WriteHeader(507)
		}
	})
	left, err := c.Send(context.Background(), []byte("1"), []byte("2"), []byte("3"))
	if err == nil || len(left) != 2 || string(left[0]) != "2" || strings.Join(got, "") != "12" {
		t.Fatalf("left %q, sent %q, %v", left, got, err)
	}
}

func TestManifest(t *testing.T) {
	const doc = `{"a package":1}`
	cid := sharepkg.CIDOf([]byte(doc))
	code, text := 200, doc
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != ManifestPath || r.URL.Query().Get("cid") != cid || r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "manifest": text, "preview": map[string]any{"readme": "x"}})
	})
	ctx := context.Background()
	if b, err := c.Manifest(ctx, cid); err != nil || string(b) != doc {
		t.Fatalf("%q, %v", b, err)
	}
	text = doc + " " // SECURITY: other bytes than the id says (CWE-345)
	if b, err := c.Manifest(ctx, cid); err != nil || b != nil {
		t.Fatalf("other bytes were accepted: %q, %v", b, err)
	}
	code, text = 404, doc
	if b, err := c.Manifest(ctx, cid); err != nil || b != nil {
		t.Fatalf("not listed: %q, %v", b, err)
	}
	code = 401
	if _, err := c.Manifest(ctx, cid); !errors.Is(err, ErrToken) {
		t.Fatalf("a refused token: %v", err)
	}
}

func TestSyncHub(t *testing.T) {
	code := 0
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != SyncPath || string(body) != "{}" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(code)
	})
	for status, want := range map[int]bool{202: true, 429: true, 409: false, 404: false, 401: false, 500: false} {
		code = status
		if on, err := c.SyncHub(context.Background()); on != want || err != nil {
			t.Errorf("HTTP %d: %v, %v", status, on, err)
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if on, err := c.SyncHub(ctx); on || !errors.Is(err, ErrUnreachable) {
		t.Errorf("no answer: %v, %v", on, err)
	}
}

// Kept fetches every record once, whatever became of it, and forgets what the runtime no longer lists.
func TestKept(t *testing.T) {
	good, bad, unused, strange := []byte("good"), []byte("bad"), []byte("unused"), []byte("strange")
	type rec struct {
		raw    []byte
		signer string
	}
	recs := []rec{{good, "a"}, {bad, "a"}, {unused, "a"}, {strange, "z"}}
	gets := map[string]int{}
	altered := true
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RecordsPath {
			var l []Listed
			for _, x := range recs {
				l = append(l, Listed{sharepkg.CIDOf(x.raw), x.signer})
			}
			l = append(l, Listed{"no content id", "a"})
			_ = json.NewEncoder(w).Encode(map[string]any{"epoch": "e", "next": len(l), "records": l})
			return
		}
		for _, x := range recs {
			if sharepkg.CIDOf(x.raw) == r.URL.Query().Get("cid") {
				gets[string(x.raw)]++
				if altered && string(x.raw) == "good" {
					fmt.Fprint(w, "g00d")
					return
				}
				_, _ = w.Write(x.raw)
			}
		}
	})
	var k Kept[string]
	read := func() {
		t.Helper()
		if err := k.Read(context.Background(), c, "job", func(l Listed) bool { return l.Signer == "a" }, func(raw []byte) (*string, error) {
			switch s := string(raw); s {
			case "bad":
				return nil, errors.New("bad")
			case "unused":
				return nil, nil
			default:
				return &s, nil
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
	read()
	// SECURITY: bytes that do not hash to the listed id are not used, and asked for again (CWE-345).
	if x, ok := k.Recs[sharepkg.CIDOf(good)]; ok || k.Refused() != 1 {
		t.Fatalf("altered bytes were kept: %v; %d refused", x, k.Refused())
	}
	altered = false
	read()
	read()
	x, ok := k.Recs[sharepkg.CIDOf(unused)]
	if g := k.Recs[sharepkg.CIDOf(good)]; g == nil || *g != "good" || !ok || x != nil || len(k.Recs) != 2 || k.Refused() != 1 {
		t.Fatalf("kept %v, %d refused", k.Recs, k.Refused())
	}
	if gets["good"] != 2 || gets["bad"] != 1 || gets["unused"] != 1 || gets["strange"] != 0 {
		t.Fatalf("fetched %v", gets)
	}
	k.Again() // only what was of no use is looked at once more
	read()
	if gets["good"] != 2 || gets["bad"] != 1 || gets["unused"] != 2 || len(k.Recs) != 2 {
		t.Fatalf("after Again: fetched %v, kept %v", gets, k.Recs)
	}
	recs = recs[1:]
	read()
	if len(k.Recs) != 1 {
		t.Fatalf("a record that is gone is still kept: %v", k.Recs)
	}
}

// A read that is stopped keeps what it has, so a long list is worked off over several calls.
func TestKeptGoesOn(t *testing.T) {
	var recs [][]byte
	for i := range 5 {
		recs = append(recs, []byte{'0' + byte(i)})
	}
	ctx, stop := context.WithCancel(context.Background())
	gets := 0
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RecordsPath {
			var l []Listed
			for _, x := range recs {
				l = append(l, Listed{CID: sharepkg.CIDOf(x)})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"records": l})
			return
		}
		if gets++; gets == 3 {
			stop()
		}
		for _, x := range recs {
			if sharepkg.CIDOf(x) == r.URL.Query().Get("cid") {
				_, _ = w.Write(x)
			}
		}
	})
	var k Kept[string]
	parse := func(raw []byte) (*string, error) { s := string(raw); return &s, nil }
	if err := k.Read(ctx, c, "job", nil, parse); !errors.Is(err, context.Canceled) || len(k.Recs) < 2 || len(k.Recs) > 3 {
		t.Fatalf("%d kept, %v", len(k.Recs), err)
	}
	have := len(k.Recs)
	if err := k.Read(context.Background(), c, "job", nil, parse); err != nil || len(k.Recs) != 5 || gets != 3+5-have {
		t.Fatalf("%d kept, %d fetched, %v", len(k.Recs), gets, err)
	}
}
