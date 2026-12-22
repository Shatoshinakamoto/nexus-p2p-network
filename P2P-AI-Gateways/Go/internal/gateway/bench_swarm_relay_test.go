// Tests of NBS-35 (bench_swarm_relay.go) against a stand-in for the runtime's benchmark record routes.
//
// SECURITY: they assert the fail-closed settings check (CWE-918), the token rules (CWE-522), that only records
// that hash to their id and verify are stored (CWE-345, CWE-347), and that a refused record is not fetched again.
package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// fakeBenchRuntime answers like nexus-runtime's /v1/nexus/swarm/bench routes.
type fakeBenchRuntime struct {
	mu      sync.Mutex
	token   string
	off     bool              // answer 409 as with share_bench off
	list    []Map             // records of the list answer, in order
	records map[string][]byte // id -> bytes served
	posted  [][]byte
	gets    map[string]int
	srv     *httptest.Server
}

func newFakeBenchRuntime(t *testing.T) *fakeBenchRuntime {
	t.Helper()
	f := &fakeBenchRuntime{token: "test-token-0123456789abcdef", records: map[string][]byte{}, gets: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.off {
			w.WriteHeader(http.StatusConflict)
			return
		}
		switch {
		case r.URL.Path == benchSwarmBasePath+"/records" && r.Method == http.MethodPost:
			raw := make([]byte, r.ContentLength)
			_, _ = r.Body.Read(raw)
			f.posted = append(f.posted, raw)
			_, _ = w.Write([]byte(`{"ok":true,"cid":"x","new":true}`))
		case r.URL.Path == benchSwarmBasePath+"/records":
			after := r.URL.Query().Get("after")
			out := f.list
			if after != "" && after != "0" {
				out = nil // everything was in the first page
			}
			if out == nil {
				out = []Map{}
			}
			_ = json.NewEncoder(w).Encode(Map{"ok": true, "epoch": "00000000000000aa", "next": len(f.list), "records": out})
		case r.URL.Path == benchSwarmBasePath+"/record":
			cid := r.URL.Query().Get("cid")
			f.gets[cid]++
			raw, has := f.records[cid]
			if !has {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(raw)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// offer lists raw under its true id; with as != "" it is listed under that id instead (a lying peer).
func (f *fakeBenchRuntime) offer(raw []byte, as string) string {
	cid := sharepkg.CIDOf(raw)
	if as != "" {
		cid = as
	}
	f.mu.Lock()
	f.list = append(f.list, Map{"cid": cid, "kind": "result", "bytes": len(raw)})
	f.records[cid] = raw
	f.mu.Unlock()
	return cid
}

func benchSwarmEnv(t *testing.T, rt *fakeBenchRuntime, mode string) *env {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "runtime-token")
	if err := os.WriteFile(tok, []byte(rt.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return setup(t, func(c *Config) {
		benchOnCfg(c)
		c.Fabric.BenchResultsDir = filepath.Join(dir, "results")
		c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL, c.Fabric.BenchSwarmTokenFile = mode, rt.srv.URL, tok
		c.Fabric.BenchSwarmPollSec = 3600 // the tests call the round themselves
	})
}

func TestBenchSwarmConfig(t *testing.T) {
	base := func() FabricConfig {
		f := defaultFabric()
		f.Bench, f.BenchResultsDir = "on", "/tmp/r"
		f.BenchSwarm, f.BenchSwarmURL, f.BenchSwarmTokenFile, f.BenchSwarmPollSec = "both", "http://127.0.0.1:11520", "/tmp/t", 60
		return f
	}
	if err := base().validateBenchSwarm(); err != nil {
		t.Fatalf("good settings refused: %v", err)
	}
	if err := defaultFabric().validateBenchSwarm(); err != nil {
		t.Fatalf("off must need nothing: %v", err)
	}
	bad := map[string]func(*FabricConfig){
		"word":       func(f *FabricConfig) { f.BenchSwarm = "yes" },
		"bench off":  func(f *FabricConfig) { f.Bench = "off" },
		"no results": func(f *FabricConfig) { f.BenchResultsDir = "" },
		"other host": func(f *FabricConfig) { f.BenchSwarmURL = "http://192.0.2.7:11520" },
		"name":       func(f *FabricConfig) { f.BenchSwarmURL = "http://runtime.example:11520" },
		"userinfo":   func(f *FabricConfig) { f.BenchSwarmURL = "http://a:b@127.0.0.1:11520" },
		"path":       func(f *FabricConfig) { f.BenchSwarmURL = "http://127.0.0.1:11520/x" },
		"no url":     func(f *FabricConfig) { f.BenchSwarmURL = "" },
		"no token":   func(f *FabricConfig) { f.BenchSwarmTokenFile = "" },
		"poll low":   func(f *FabricConfig) { f.BenchSwarmPollSec = 5 },
		"poll high":  func(f *FabricConfig) { f.BenchSwarmPollSec = 3601 },
	}
	for name, change := range bad {
		f := base()
		change(&f)
		if f.validateBenchSwarm() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// import alone needs no results folder
	f := base()
	f.BenchSwarm, f.BenchResultsDir = "import", ""
	if err := f.validateBenchSwarm(); err != nil {
		t.Errorf("import without a results folder refused: %v", err)
	}
}

func TestBenchSwarmToken(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if tok, err := benchSwarmToken(write("good", "  abcdefghijklmnop\n", 0o600)); err != nil || tok != "abcdefghijklmnop" {
		t.Fatalf("good token: %q %v", tok, err)
	}
	for name, p := range map[string]string{
		"open to others": write("open", "abcdefghijklmnop", 0o644),
		"short":          write("short", "abc", 0o600),
		"line break":     write("crlf", "abcdefgh\r\nX-Evil: 1ijklmnop", 0o600),
		"missing":        filepath.Join(dir, "none"),
		"folder":         dir,
	} {
		if _, err := benchSwarmToken(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBenchSwarmExportAndImport(t *testing.T) {
	rt := newFakeBenchRuntime(t)
	e := benchSwarmEnv(t, rt, "both")
	g := e.gw
	raw := benchFedVector(t)
	// export: one record the queue stands by, one it does not
	mg := &memberGW{env: e}
	good := benchFedOwn(t, mg, "bj-own-1", raw, "")
	_ = benchFedOwn(t, mg, "bj-own-2", []byte(`{"not":"a record"}`), "")
	// import: a valid record of someone else, the same one listed under another id, an altered one, and this
	// gateway's own record coming back
	other, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/sharepkg/testdata/bench-result-hybrid.json")
	if err != nil {
		t.Fatal(err)
	}
	trueID := rt.offer(other, "")
	lie := "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	rt.offer(other, lie)
	altered := []byte(strings.Replace(string(other), `"n_items":`, `"n_items": `, 1))
	alteredID := rt.offer(altered, "")
	rt.offer(raw, "")

	now := time.Now()
	if err := g.benchSwarmRound(context.Background(), now); err != nil {
		t.Fatalf("round: %v", err)
	}
	rt.mu.Lock()
	if len(rt.posted) != 1 || sha256Hex(rt.posted[0]) != good {
		t.Fatalf("exported %d records, want only the verified one", len(rt.posted))
	}
	rt.mu.Unlock()
	f := g.benchFed
	f.mu.Lock()
	x := f.learned[sha256Hex(other)]
	n := len(f.learned)
	f.mu.Unlock()
	if n != 1 || x == nil || x.from != benchSwarmOrigin {
		t.Fatalf("learned %d records (%v), want the one valid record with origin swarm", n, x)
	}
	s := g.benchSwarm
	s.mu.Lock()
	sent, learned, refused := s.sent, s.learned, s.refused
	s.mu.Unlock()
	if sent != 1 || learned != 2 || refused != 2 { // learned counts the own record that came back; it is not stored twice
		t.Fatalf("sent %d learned %d refused %d, want 1 2 2", sent, learned, refused)
	}
	// a second round asks for nothing again
	if err := g.benchSwarmRound(context.Background(), now); err != nil {
		t.Fatalf("second round: %v", err)
	}
	rt.mu.Lock()
	for _, id := range []string{trueID, lie, alteredID} {
		if rt.gets[id] != 1 {
			t.Errorf("record %s fetched %d times, want once", id, rt.gets[id])
		}
	}
	rt.mu.Unlock()
	// the learned record is readable on the federated routes, and the status route counts it
	key := e.userKey(0)
	if code, body := benchSwarmGet(e, "/v1/bench/federated", key); code != 200 || !strings.Contains(body, `"from":"swarm"`) {
		t.Fatalf("federated list: %d %s", code, body)
	}
	if code, body := benchSwarmGet(e, "/v1/bench/swarm", key); code != 200 || !strings.Contains(body, `"learned":2`) ||
		!strings.Contains(body, `"mode":"both"`) || strings.Contains(body, rt.token) {
		t.Fatalf("status: %d %s", code, body)
	}
}

func TestBenchSwarmFailures(t *testing.T) {
	rt := newFakeBenchRuntime(t)
	e := benchSwarmEnv(t, rt, "import")
	g := e.gw
	rt.offer(benchFedVector(t), "")
	want := func(code string) {
		t.Helper()
		err := g.benchSwarmRound(context.Background(), time.Now())
		if err == nil || err.Error() != code {
			t.Fatalf("got %v, want %s", err, code)
		}
	}
	rt.mu.Lock()
	rt.off = true
	rt.mu.Unlock()
	want("runtime_sharing_off")
	rt.mu.Lock()
	rt.off, rt.token = false, "another-token-0123456789"
	rt.mu.Unlock()
	want("token_refused")
	if err := os.Chmod(g.Cfg.Fabric.BenchSwarmTokenFile, 0o644); err != nil {
		t.Fatal(err)
	}
	want("token_file_mode")
	rt.srv.Close()
	_ = os.Chmod(g.Cfg.Fabric.BenchSwarmTokenFile, 0o600)
	want("unreachable")
	f := g.benchFed
	f.mu.Lock()
	n := len(f.learned)
	f.mu.Unlock()
	if n != 0 {
		t.Fatalf("learned %d records from failed rounds", n)
	}
	// with the relay off the route does not exist
	off := setup(t, benchOnCfg)
	if code, _ := benchSwarmGet(off, "/v1/bench/swarm", off.userKey(0)); code != 404 {
		t.Fatalf("status with the relay off: %d", code)
	}
}

// benchSwarmGet is a GET with a key that returns the status and the body text.
func benchSwarmGet(e *env, path, key string) (int, string) {
	r := e.call(http.MethodGet, path, key, nil)
	return r.status, strings.ReplaceAll(r.text, " ", "")
}

// TestBenchSwarmRealRuntime runs the relay against a real nexus-runtime with `share_bench` on. It is driven by
// scripts/real/nbs_swarm_relay_e2e.sh, which starts the runtime, stores the hybrid record there and sets
// NBS_SWARM_RUNTIME_URL, NBS_SWARM_TOKEN_FILE and NBS_SWARM_IMPORT_RECORD. Skipped otherwise.
func TestBenchSwarmRealRuntime(t *testing.T) {
	base, tokFile, other := os.Getenv("NBS_SWARM_RUNTIME_URL"), os.Getenv("NBS_SWARM_TOKEN_FILE"), os.Getenv("NBS_SWARM_IMPORT_RECORD")
	if base == "" || tokFile == "" || other == "" {
		t.Skip("needs a real nexus-runtime (scripts/real/nbs_swarm_relay_e2e.sh)")
	}
	dir := t.TempDir()
	e := setup(t, func(c *Config) {
		benchOnCfg(c)
		c.Fabric.BenchResultsDir = filepath.Join(dir, "results")
		c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL, c.Fabric.BenchSwarmTokenFile = "both", base, tokFile
		c.Fabric.BenchSwarmPollSec = 3600
	})
	if err := e.gw.Cfg.Fabric.validateBenchSwarm(); err != nil {
		t.Fatal(err)
	}
	own := benchFedVector(t)
	benchFedOwn(t, &memberGW{env: e}, "bj-real-1", own, "")
	theirs, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.gw.benchSwarmRound(context.Background(), time.Now()); err != nil {
		t.Fatalf("round against the real runtime: %v", err)
	}
	// export: the runtime now serves this gateway's record, byte for byte
	s := e.gw.benchSwarm
	tok, err := benchSwarmToken(tokFile)
	if err != nil {
		t.Fatal(err)
	}
	code, got, err := s.call(context.Background(), http.MethodGet,
		strings.TrimRight(base, "/")+benchSwarmBasePath+"/record?cid="+sharepkg.CIDOf(own), tok, nil, benchFedMaxRecord)
	if err != nil || code != 200 || string(got) != string(own) {
		t.Fatalf("the runtime does not hold the exported record: %d %v", code, err)
	}
	// import: the record the runtime held is now here, verified, with origin swarm
	f := e.gw.benchFed
	f.mu.Lock()
	x := f.learned[sha256Hex(theirs)]
	n := len(f.learned)
	f.mu.Unlock()
	if x == nil || x.from != benchSwarmOrigin || !x.sum.Hybrid || n != 1 {
		t.Fatalf("want only the runtime's record learned (the gateway's own one is not stored twice): %v, %d", x, n)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t.Logf("real runtime: sent %d, learned %d, refused %d", s.sent, s.learned, s.refused)
	if s.sent != 1 || s.learned < 1 {
		t.Fatalf("sent %d learned %d", s.sent, s.learned)
	}
}
