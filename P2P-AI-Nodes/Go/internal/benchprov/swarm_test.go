// Tests of swarm.go (NBS-36 first part) against a stand-in for the runtime's record route.
//
// SECURITY: they assert the loopback rule (CWE-918), the token file rules (CWE-522), that only verified records
// leave (CWE-347) and that symlinks are not followed (CWE-59).
package benchprov

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestSwarmRuntimeOK(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:11520", "https://127.0.0.1:1/", "http://[::1]:9"} {
		if !SwarmRuntimeOK(u) {
			t.Errorf("%s refused", u)
		}
	}
	for _, u := range []string{"", "http://localhost:11520", "http://192.0.2.1:1", "http://example.org", "ftp://127.0.0.1",
		"http://a:b@127.0.0.1:1", "http://127.0.0.1:1/x", "http://127.0.0.1:1?a=b", "http://127.0.0.1.example.org"} {
		if SwarmRuntimeOK(u) {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestSwarmPublish(t *testing.T) {
	const token = "runtime-token-0123456789"
	var mu sync.Mutex
	var got [][]byte
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != swarmPath || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got = append(got, b)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recs := filepath.Join(dir, "records")
	if err := os.Mkdir(recs, 0o700); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile("../../sharepkg/testdata/bench-result-ed25519.json")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(recs, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a-good.json", good)
	write("b-altered.json", []byte(strings.Replace(string(good), `"n_items":`, `"n_items": `, 1)))
	write("c-other.json", []byte(`{"format":"something else"}`))
	write("d-notes.txt", good) // not *.json: not looked at
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(recs, "a-good.json"), filepath.Join(recs, "e-link.json")); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := SwarmPublish(context.Background(), srv.URL, tok, []string{recs})
	if err != nil || rep.Sent != 1 || rep.Skipped != 2 {
		t.Fatalf("report %+v, error %v; want 1 sent, 2 skipped", rep, err)
	}
	if len(got) != 1 || string(got[0]) != string(good) {
		t.Fatalf("the runtime got %d records, want the one verified record byte for byte", len(got))
	}
	// failures are told apart, and nothing is sent to another host
	mu.Lock()
	status = http.StatusConflict
	mu.Unlock()
	if _, err := SwarmPublish(context.Background(), srv.URL, tok, []string{recs}); err == nil || !strings.Contains(err.Error(), "share_bench") {
		t.Fatalf("409: %v", err)
	}
	bad := filepath.Join(dir, "bad-token")
	_ = os.WriteFile(bad, []byte("another-token-0123456789"), 0o600)
	if _, err := SwarmPublish(context.Background(), srv.URL, bad, []string{recs}); err == nil || !strings.Contains(err.Error(), "refused the token") {
		t.Fatalf("wrong token: %v", err)
	}
	if runtime.GOOS != "windows" {
		open := filepath.Join(dir, "open-token")
		_ = os.WriteFile(open, []byte(token), 0o644)
		if _, err := SwarmPublish(context.Background(), srv.URL, open, []string{recs}); err == nil {
			t.Fatal("a token file readable by others was accepted")
		}
	}
	before := len(got)
	if _, err := SwarmPublish(context.Background(), "http://192.0.2.1:9", tok, []string{recs}); err == nil {
		t.Fatal("a non-loopback runtime was accepted")
	}
	if _, err := SwarmPublish(context.Background(), srv.URL, tok, []string{filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("a missing path was accepted")
	}
	srv.Close()
	if _, err := SwarmPublish(context.Background(), srv.URL, tok, []string{recs}); err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("unreachable runtime: %v", err)
	}
	if len(got) != before {
		t.Fatal("records were sent after a failure")
	}
}
