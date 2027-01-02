// Tests of NBS-35 (bench_swarm_relay.go) against a stand-in for the runtime's benchmark record routes.
//
// SECURITY: they assert the fail-closed settings check (CWE-918), the token rules (CWE-522), that only records
// that hash to their id and verify are stored (CWE-345, CWE-347), and that a refused record is not fetched again.
package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// fakeBenchRuntime answers like nexus-runtime's /v1/nexus/swarm/bench routes.
type fakeBenchRuntime struct {
	mu      sync.Mutex
	token   string
	off     bool              // answer 409 as with share_bench off
	keep    bool              // list the records that are posted, as the real one does
	unknown string            // a kind of record that this runtime does not know, so it neither lists nor takes it
	onGet   func(cid string)  // called before a record is served, with mu held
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
			raw, _ := io.ReadAll(r.Body)
			if f.unknown != "" && recordKind(raw) == f.unknown {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			f.posted = append(f.posted, raw)
			if f.keep {
				f.holdLocked(raw)
			}
			_, _ = w.Write([]byte(`{"ok":true,"cid":"x","new":true}`))
		case r.URL.Path == benchSwarmBasePath+"/records":
			kind := r.URL.Query().Get("kind")
			next, _ := strconv.Atoi(r.URL.Query().Get("after"))
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			if kind == f.unknown && kind != "" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			out := []Map{}
			for ; next < len(f.list) && len(out) < limit; next++ {
				if f.list[next]["kind"] == kind {
					out = append(out, f.list[next])
				}
			}
			_ = json.NewEncoder(w).Encode(Map{"ok": true, "epoch": "00000000000000aa", "next": next, "records": out})
		case r.URL.Path == benchSwarmBasePath+"/record":
			cid := r.URL.Query().Get("cid")
			f.gets[cid]++
			if f.onGet != nil {
				f.onGet(cid)
			}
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

// holdLocked lists raw with its kind and signer, as the real runtime lists what it was given. Caller holds f.mu.
func (f *fakeBenchRuntime) holdLocked(raw []byte) string {
	var v struct {
		Sig struct {
			PublicKey string `json:"public_key"`
		} `json:"sig"`
	}
	_ = json.Unmarshal(raw, &v)
	cid := sharepkg.CIDOf(raw)
	if f.records[cid] == nil {
		f.list = append(f.list, Map{"cid": cid, "bytes": len(raw), "signer": v.Sig.PublicKey, "kind": recordKind(raw)})
		f.records[cid] = raw
	}
	return cid
}

// recordKind is what the runtime calls a record: "result" for the format "nexus-bench-result-v1".
func recordKind(raw []byte) string {
	var v struct {
		Format string `json:"format"`
	}
	_ = json.Unmarshal(raw, &v)
	return strings.TrimSuffix(strings.TrimPrefix(v.Format, "nexus-bench-"), "-v1")
}

// hold is holdLocked for records that peers wrote.
func (f *fakeBenchRuntime) hold(raw []byte) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.holdLocked(raw)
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

// offerJob lists raw as a job record under its true id.
func (f *fakeBenchRuntime) offerJob(raw []byte) string {
	cid := sharepkg.CIDOf(raw)
	f.mu.Lock()
	f.list = append(f.list, Map{"cid": cid, "kind": "job", "bytes": len(raw)})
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
	good := write("good", "  abcdefghijklmnop\n", 0o600)
	if err := benchSwarmTokenTestSetPrivate(good); err != nil {
		t.Fatalf("secure good token ACL: %v", err)
	}
	if tok, err := benchSwarmToken(good); err != nil || tok != "abcdefghijklmnop" {
		t.Fatalf("good token: %q %v", tok, err)
	}
	open := write("open", "abcdefghijklmnop", 0o644)
	if err := benchSwarmTokenTestSetPublic(open); err != nil {
		t.Fatalf("make token ACL public: %v", err)
	}
	for name, p := range map[string]string{
		"open to others": open,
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
	if err := benchSwarmTokenTestSetPrivate(g.Cfg.Fabric.BenchSwarmTokenFile); err != nil {
		t.Fatalf("secure token test fixture: %v", err)
	}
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
	if err := benchSwarmTokenTestSetPublic(g.Cfg.Fabric.BenchSwarmTokenFile); err != nil {
		t.Fatal(err)
	}
	want("token_file_mode")
	if err := benchSwarmTokenTestSetPrivate(g.Cfg.Fabric.BenchSwarmTokenFile); err != nil {
		t.Fatal(err)
	}
	rt.srv.Close()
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

// benchSwarmJobVectors returns the two job records the real `nexus-bench queue sign-job` wrote, with their keys.
func benchSwarmJobVectors(t *testing.T) (records, keys []string) {
	t.Helper()
	var v struct {
		Jobs []struct{ Record, Key string }
	}
	if err := json.Unmarshal([]byte(shareVector(t, "bench-queue-vectors.json")), &v); err != nil || len(v.Jobs) != 2 {
		t.Fatalf("job vectors: %v", err)
	}
	for _, j := range v.Jobs {
		records, keys = append(records, j.Record), append(keys, j.Key)
	}
	return records, keys
}

// benchSwarmJobsEnv is a gateway with the relay, a lasting benchmark key, the hub, and the given job mode.
func benchSwarmJobsEnv(t *testing.T, rt *fakeBenchRuntime, jobs, keys string) *env {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "runtime-token")
	if err := os.WriteFile(tok, []byte(rt.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return setup(t, func(c *Config) {
		benchOnCfg(c)
		c.Fabric.Hub, c.Fabric.HubDir = "on", filepath.Join(dir, "hub")
		c.Fabric.BenchKeyFile = filepath.Join(dir, "bench-key.hex")
		c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL, c.Fabric.BenchSwarmTokenFile = "import", rt.srv.URL, tok
		c.Fabric.BenchSwarmPollSec = 3600
		c.Fabric.BenchSwarmJobs, c.Fabric.BenchSwarmJobKeys = jobs, keys
	})
}

var benchSwarmJobNow = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC) // one hour after the first vector was posted

func TestBenchSwarmJobsConfig(t *testing.T) {
	key := strings.Repeat("ab", 32)
	base := func() FabricConfig {
		f := defaultFabric()
		f.Bench, f.Hub, f.BenchKeyFile = "on", "on", "/tmp/k"
		f.BenchSwarm, f.BenchSwarmURL, f.BenchSwarmTokenFile, f.BenchSwarmPollSec = "import", "http://127.0.0.1:11436", "/tmp/t", 60
		f.BenchSwarmJobs, f.BenchSwarmJobKeys = "accept", key
		return f
	}
	if err := base().validateBenchSwarm(); err != nil {
		t.Fatalf("good settings refused: %v", err)
	}
	for name, change := range map[string]func(*FabricConfig){
		"word":            func(f *FabricConfig) { f.BenchSwarmJobs = "all" },
		"relay off":       func(f *FabricConfig) { f.BenchSwarm = "off" },
		"no lasting key":  func(f *FabricConfig) { f.BenchKeyFile = "" },
		"accept, no keys": func(f *FabricConfig) { f.BenchSwarmJobKeys = "" },
		"accept, no hub":  func(f *FabricConfig) { f.Hub = "off" },
		"bad key":         func(f *FabricConfig) { f.BenchSwarmJobKeys = "xyz" },
		"too many keys": func(f *FabricConfig) {
			var l []string
			for i := 0; i < 257; i++ {
				l = append(l, fmt.Sprintf("%064x", i))
			}
			f.BenchSwarmJobKeys = strings.Join(l, ",")
		},
	} {
		f := base()
		change(&f)
		if f.validateBenchSwarm() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f := base()
	f.BenchSwarmJobs, f.BenchSwarmJobKeys, f.Hub = "witness", "", "off"
	if err := f.validateBenchSwarm(); err != nil {
		t.Errorf("witness needs neither keys nor the hub: %v", err)
	}
}

func TestBenchSwarmWitness(t *testing.T) {
	rt := newFakeBenchRuntime(t)
	recs, _ := benchSwarmJobVectors(t)
	e := benchSwarmJobsEnv(t, rt, "witness", "")
	g := e.gw
	job := rt.offerJob([]byte(recs[0]))
	rt.offerJob([]byte(strings.Replace(recs[0], `"shards":2`, `"shards":3`, 1))) // altered: no witness
	rt.offerJob([]byte(recs[1]))                                                 // posted in 2028: no witness
	for i := 0; i < 2; i++ {
		if err := g.benchSwarmRound(context.Background(), benchSwarmJobNow); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	rt.mu.Lock()
	posted := rt.posted
	rt.mu.Unlock()
	if len(posted) != 1 {
		t.Fatalf("%d witness records posted, want one (the valid job, once)", len(posted))
	}
	w, err := sharepkg.VerifyBenchWitness(posted[0], sharepkg.Policy{})
	b := g.benchBook()
	if err != nil || w.JobCID != job || w.SeenAt != benchSwarmJobNow.Unix() || w.Key != hex.EncodeToString(b.pub) {
		t.Fatalf("witness: %+v %v", w, err)
	}
	b.mu.Lock()
	n := len(b.order)
	b.mu.Unlock()
	if n != 0 {
		t.Fatalf("witness mode queued %d jobs", n)
	}
	s := g.benchSwarm
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.witnessed != 1 || s.jobsRefused != 2 || s.jobsQueued != 0 {
		t.Fatalf("witnessed %d refused %d queued %d", s.witnessed, s.jobsRefused, s.jobsQueued)
	}
}

func TestBenchSwarmAcceptJobs(t *testing.T) {
	recs, keys := benchSwarmJobVectors(t)
	model := "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	list := func(g *Gateway, kind string) {
		g.share.mu.Lock()
		l := &hubListing{}
		l.CID, l.Kind = model, kind
		g.share.listings[model] = l
		g.share.mu.Unlock()
	}
	queued := func(g *Gateway) []*benchJob {
		b := g.benchBook()
		b.mu.Lock()
		defer b.mu.Unlock()
		return append([]*benchJob(nil), b.order...)
	}
	// allowed key, model listed here: queued once, with this gateway's own order time
	rt := newFakeBenchRuntime(t)
	e := benchSwarmJobsEnv(t, rt, "accept", keys[0])
	list(e.gw, "model")
	cid := rt.offerJob([]byte(recs[0]))
	for i := 0; i < 2; i++ {
		if err := e.gw.benchSwarmRound(context.Background(), benchSwarmJobNow); err != nil {
			t.Fatal(err)
		}
	}
	// a relay that forgot what it saw (restart) still does not queue the job twice
	e.gw.benchSwarm.mu.Lock()
	e.gw.benchSwarm.seen, e.gw.benchSwarm.jobEpoch = map[string]bool{}, ""
	e.gw.benchSwarm.mu.Unlock()
	if err := e.gw.benchSwarmRound(context.Background(), benchSwarmJobNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	js := queued(e.gw)
	if len(js) != 1 {
		t.Fatalf("%d jobs queued, want 1", len(js))
	}
	j := js[0]
	if j.KeyID != "swarm:"+keys[0][:32] || j.ModelCID != model || j.Suite != "gsm8k" || j.Tier != "quick" ||
		len(j.Shards) != 2 || j.OrderAt != benchSwarmJobNow.UnixMilli() || j.RequestID != "sw-"+cid {
		t.Fatalf("queued job: %+v", j)
	}
	// a key that is not on the list, a model that is not listed, a listing that is not a model: witnessed, not queued
	for name, c := range map[string]struct{ keys, kind string }{
		"other key":   {keys[1], "model"},
		"not listed":  {keys[0], ""},
		"not a model": {keys[0], "skill"},
	} {
		rt := newFakeBenchRuntime(t)
		e := benchSwarmJobsEnv(t, rt, "accept", c.keys)
		if c.kind != "" {
			list(e.gw, c.kind)
		}
		rt.offerJob([]byte(recs[0]))
		if err := e.gw.benchSwarmRound(context.Background(), benchSwarmJobNow); err != nil {
			t.Fatal(err)
		}
		rt.mu.Lock()
		w := len(rt.posted)
		rt.mu.Unlock()
		if n := len(queued(e.gw)); n != 0 || w != 1 {
			t.Errorf("%s: %d jobs queued, %d witnesses; want 0 and 1", name, n, w)
		}
	}
}

// TestBenchSwarmRealWitness runs the job side against a real nexus-runtime that holds one fresh job signed by the
// real `nexus-bench` (scripts/real/nbs_swarm_relay_e2e.sh sets NBS_SWARM_RUNTIME_URL, NBS_SWARM_TOKEN_FILE and
// NBS_SWARM_JOB). The script then lets the Rust tools check the witness this gateway signed. Skipped otherwise.
func TestBenchSwarmRealWitness(t *testing.T) {
	base, tokFile, jobFile := os.Getenv("NBS_SWARM_RUNTIME_URL"), os.Getenv("NBS_SWARM_TOKEN_FILE"), os.Getenv("NBS_SWARM_JOB")
	if base == "" || tokFile == "" || jobFile == "" {
		t.Skip("needs a real nexus-runtime (scripts/real/nbs_swarm_relay_e2e.sh)")
	}
	raw, err := os.ReadFile(jobFile)
	if err != nil {
		t.Fatal(err)
	}
	job, err := sharepkg.VerifyBenchJob(raw, sharepkg.Policy{})
	if err != nil {
		t.Fatalf("Go refuses the job the Rust tool signed: %v", err)
	}
	dir := t.TempDir()
	e := setup(t, func(c *Config) {
		benchOnCfg(c)
		c.Fabric.Hub, c.Fabric.HubDir = "on", filepath.Join(dir, "hub")
		c.Fabric.BenchKeyFile = filepath.Join(dir, "bench-key.hex")
		c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL, c.Fabric.BenchSwarmTokenFile = "import", base, tokFile
		c.Fabric.BenchSwarmPollSec = 3600
		c.Fabric.BenchSwarmJobs, c.Fabric.BenchSwarmJobKeys = "accept", job.Key
	})
	if err := e.gw.Cfg.Fabric.validateBenchSwarm(); err != nil {
		t.Fatal(err)
	}
	e.gw.share.mu.Lock()
	l := &hubListing{}
	l.CID, l.Kind = job.ModelCID, "model"
	e.gw.share.listings[job.ModelCID] = l
	e.gw.share.mu.Unlock()
	now := time.Now()
	if err := e.gw.benchSwarmRound(context.Background(), now); err != nil {
		t.Fatalf("round against the real runtime: %v", err)
	}
	s := e.gw.benchSwarm
	s.mu.Lock()
	w, q := s.witnessed, s.jobsQueued
	s.mu.Unlock()
	if w != 1 || q != 1 {
		t.Fatalf("witnessed %d, queued %d; want 1 and 1 (the runtime must accept the witness this gateway signed)", w, q)
	}
	b := e.gw.benchBook()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.order) != 1 || b.order[0].ModelCID != job.ModelCID || b.order[0].OrderAt != now.UnixMilli() {
		t.Fatalf("queue: %+v", b.order)
	}
	t.Logf("real runtime: job %s witnessed at %d by key %s and queued", job.CID, now.Unix(), hex.EncodeToString(b.pub))
}
