package gateway

// bench_hf_test.go — tests for NBS-39 (bench_hf.go), the developer benchmark API for Hugging Face models. A fake
// Hugging Face server (httptest) stands in for huggingface.co through the unexported base field, so no test reaches
// the network. Covered: off by default (404) and config validation; revision resolve to a pinned commit; the
// deterministic model CID and idempotent job (same commit by branch or by SHA gives the same job); derived needs;
// pickle files kept out of the manifest; the nexus-bench-api-v1 view shape before and after a provider submits;
// other keys get 404 (CWE-639); refusals for gated, private, pickle-only, no-weights, digest-less, oversized,
// mismatched and redirected answers; a renamed model's new name is told but never followed (CWE-601); a lookup that
// Hugging Face refuses for now stops all lookups until then (CWE-770); which file of a repo is run; strict body and
// repo-name validation (CWE-20, CWE-22, CWE-918). Reuse and published scores have their own files.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const hfCommit = "12fd25f77366fa6b3b4b768ec3050bf629380bac"

// hfModel is a fake answer in the shape of GET /api/models/{repo}/revision/{rev}?blobs=true (checked against the live
// API on 2026-12-22: siblings[] {rfilename, blobId, size, lfs {sha256, size, pointerSize}}, gated false|"auto"|"manual").
func hfModel(id string, gated any, siblings ...Map) Map {
	return Map{"id": id, "sha": hfCommit, "private": false, "disabled": false, "gated": gated, "siblings": siblings,
		"cardData": Map{"license": "apache-2.0"}}
}

func hfLFS(name string, size int64, digestByte string) Map {
	return Map{"rfilename": name, "blobId": strings.Repeat("1", 40), "size": size,
		"lfs": Map{"sha256": strings.Repeat(digestByte, 64), "size": size, "pointerSize": 134}}
}

// fakeHF serves fixed answers per repo path; hits counts calls. A test adds its own repos with put (at the revision
// "main") and, with answer, whole answers of another kind.
type fakeHF struct {
	srv   *httptest.Server
	hits  atomic.Int64
	extra sync.Map // "owner/name" -> http.HandlerFunc
}

func (f *fakeHF) answer(repo string, h http.HandlerFunc) { f.extra.Store(repo, h) }

func (f *fakeHF) put(model Map) {
	f.answer(model["id"].(string), func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(model) })
}

func newFakeHF(t *testing.T) *fakeHF {
	f := &fakeHF{}
	good := hfModel("org/good", false, Map{"rfilename": "config.json", "size": 800},
		hfLFS("model-00002-of-00002.safetensors", 3<<20, "b"), hfLFS("model-00001-of-00002.safetensors", 5<<20, "a"),
		hfLFS("pytorch_model.bin", 8<<20, "c"))
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		q := r.URL.Query()
		if q.Get("blobs") != "true" || r.Header.Get("Authorization") != "" || !slices.Contains(q["expand[]"], "siblings") ||
			!slices.Contains(q["expand[]"], "evalResults") {
			http.Error(w, "bad", 400)
			return
		}
		if h, has := f.extra.Load(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/models/"), "/revision/main")); has {
			h.(http.HandlerFunc)(w, r)
			return
		}
		var body any
		switch r.URL.Path {
		case "/api/models/org/good/revision/main", "/api/models/org/good/revision/" + hfCommit:
			body = good
		case "/api/models/org/gated/revision/main":
			body = hfModel("org/gated", "manual", hfLFS("m.safetensors", 10, "a"))
		case "/api/models/org/pickle/revision/main":
			body = hfModel("org/pickle", false, hfLFS("pytorch_model.bin", 10, "a"), hfLFS("x.ckpt", 10, "b"))
		case "/api/models/org/empty/revision/main":
			body = hfModel("org/empty", false, Map{"rfilename": "README.md", "size": 10})
		case "/api/models/org/nolicence/revision/main":
			m := hfModel("org/nolicence", false, hfLFS("m.safetensors", 10, "a"))
			delete(m, "cardData")
			body = m
		case "/api/models/org/nodigest/revision/main":
			body = hfModel("org/nodigest", false, Map{"rfilename": "m.gguf", "size": 10})
		case "/api/models/org/huge/revision/main":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"org/huge","pad":"` + strings.Repeat("x", benchHFMaxBody) + `"}`))
			return
		case "/api/models/org/other/revision/main":
			body = hfModel("org/notother", false, hfLFS("m.safetensors", 10, "a"))
		case "/api/models/org/moved/revision/main":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		case "/api/models/org/gguf/revision/v1.0":
			body = hfModel("org/gguf", false, hfLFS("q4/model-Q4_K_M.gguf", 2<<20, "d"))
		default:
			w.WriteHeader(401) // Hugging Face answers 401 for private and missing repos
			_, _ = w.Write([]byte(`{"error":"Invalid username or password."}`))
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func setupHF(t *testing.T) (*env, *fakeHF) {
	dir := t.TempDir()
	e := setup(t, func(c *Config) {
		benchFileCfg(dir)(c)
		c.Fabric.BenchHF, c.Fabric.BenchResultsDir = "on", filepath.Join(dir, "results")
	})
	f := newFakeHF(t)
	e.gw.benchHFState().base = f.srv.URL
	return e, f
}

func TestBenchHFOffByDefault(t *testing.T) {
	if defaultFabric().BenchHF != "off" {
		t.Fatal("GATEWAY_BENCH_HF must default to off")
	}
	e := setup(t, benchOnCfg) // queue on, API off
	f := newFakeHF(t)
	e.gw.benchHFState().base = f.srv.URL
	key := e.userKey(-1)
	if r := e.call("POST", "/v1/bench/hf", key, Map{"repo": "org/good", "suite": "gsm8k"}); r.status != 404 {
		t.Fatalf("off: %d %s", r.status, r.text)
	}
	if r := e.call("GET", "/v1/bench/hf/bj_"+strings.Repeat("0", 32), key, nil); r.status != 404 {
		t.Fatalf("off get: %d", r.status)
	}
	if f.hits.Load() != 0 {
		t.Fatal("an off API called Hugging Face")
	}
	// Config: on needs the queue; unknown values are refused.
	fc := defaultFabric()
	fc.BenchHF = "on"
	if fc.validate() == nil {
		t.Fatal("GATEWAY_BENCH_HF=on without GATEWAY_BENCH=on accepted")
	}
	fc.Bench, fc.BenchHF = "on", "yes"
	if fc.validate() == nil {
		t.Fatal("GATEWAY_BENCH_HF=yes accepted")
	}
	fc.BenchHF = "on"
	if fc.validate() == nil {
		t.Fatal("GATEWAY_BENCH_HF=on without GATEWAY_BENCH_RESULTS_DIR accepted")
	}
	fc.BenchResultsDir = t.TempDir()
	if err := fc.validate(); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
}

func TestBenchHFResolveIdempotentAndView(t *testing.T) {
	e, f := setupHF(t)
	dev, other, prov := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	r := e.call("POST", "/v1/bench/hf", dev, Map{"repo": "org/good", "suite": "gsm8k"})
	if r.status != 201 {
		t.Fatalf("submit: %d %s", r.status, r.text)
	}
	v := r.json
	cid, _ := v["model_cid"].(string)
	if v["format"] != benchHFFormat || v["repo"] != "org/good" || v["revision"] != hfCommit || v["tier"] != "quick" ||
		v["status"] != "queued" || !strings.HasPrefix(cid, "bafkrei") || len(cid) != 59 || !benchCIDRe.MatchString(cid) {
		t.Fatalf("view: %v", v)
	}
	// The manifest: weights only, sorted by path, pickle left out (CWE-502); the CID is that manifest's CID.
	files, _ := v["files"].([]any)
	if len(files) != 2 || files[0].(map[string]any)["path"] != "model-00001-of-00002.safetensors" {
		t.Fatalf("files: %v", files)
	}
	canon := fmt.Sprintf(`{"repo":"org/good","revision":"%s","files":[{"path":"model-00001-of-00002.safetensors",`+
		`"sha256":"%s","size":%d},{"path":"model-00002-of-00002.safetensors","sha256":"%s","size":%d}]}`,
		hfCommit, strings.Repeat("a", 64), 5<<20, strings.Repeat("b", 64), 3<<20)
	if cid != benchHFCID([]byte(canon)) {
		t.Fatalf("CID is not the canonical manifest's CID: %s", cid)
	}
	q, _ := v["queue"].(map[string]any)
	if _, has := q["position"]; !has || len(v["results"].([]any)) != 0 || len(v["imported"].([]any)) != 0 {
		t.Fatalf("queue/results: %v", v)
	}
	job := v["job"].(string)
	if v["records_url"] != "/v1/bench/jobs/"+job {
		t.Fatalf("records_url: %v", v["records_url"])
	}
	// Needs derived from 8 MiB of weights: disk 8*2+1024, RAM ceil(8*1.2)=10, text.
	jv := e.call("GET", "/v1/bench/jobs/"+job, dev, nil).json
	n, _ := jv["needs"].(map[string]any)
	if fmt.Sprint(n["disk_mb"]) != "1040" || fmt.Sprint(n["ram_mb"]) != "10" || n["modality"] != "text" {
		t.Fatalf("needs: %v", n)
	}
	// Idempotent: the same request, and the same commit named by its SHA, give the same job (200).
	for _, body := range []Map{{"repo": "org/good", "suite": "gsm8k"},
		{"repo": "org/good", "suite": "gsm8k", "revision": hfCommit, "tier": "quick"}} {
		r2 := e.call("POST", "/v1/bench/hf", dev, body)
		if r2.status != 200 || r2.json["job"] != job || r2.json["model_cid"] != cid {
			t.Fatalf("not idempotent: %d %v", r2.status, r2.json)
		}
	}
	// Another suite is another job for the same model.
	if r3 := e.call("POST", "/v1/bench/hf", dev, Map{"repo": "org/good", "suite": "bbh"}); r3.status != 201 ||
		r3.json["job"] == job || r3.json["model_cid"] != cid {
		t.Fatalf("second suite: %d %v", r3.status, r3.json)
	}
	// Owner and admin read; other keys see 404 like a missing job (CWE-639).
	if g := e.call("GET", "/v1/bench/hf/"+job, dev, nil); g.status != 200 || g.json["job"] != job {
		t.Fatalf("owner get: %d %s", g.status, g.text)
	}
	if g := e.call("GET", "/v1/bench/hf/"+job, adminKey, nil); g.status != 200 {
		t.Fatalf("admin get: %d", g.status)
	}
	for _, p := range []string{"/v1/bench/hf/" + job, "/v1/bench/hf/bj_" + strings.Repeat("0", 32), "/v1/bench/hf/x"} {
		if g := e.call("GET", p, other, nil); g.status != 404 {
			t.Fatalf("other key %s: %d", p, g.status)
		}
	}
	// A job not made by this API is not shown here.
	plain := benchSubmit(t, e, dev, "mmlu-pro", 1)
	if g := e.call("GET", "/v1/bench/hf/"+plain["id"].(string), dev, nil); g.status != 404 {
		t.Fatalf("plain job via hf view: %d", g.status)
	}
	// A provider runs the shard; the result then appears in the answer.
	l := benchClaim(t, e, prov)
	if l["job"] != job { // the oldest fitting shard first: the gsm8k job was queued first
		t.Fatalf("claimed %v, want %s", l["job"], job)
	}
	rec := hfRecord(t, cid, "gsm8k", 1, []int64{1e6, 0, 1e6, 1e6})
	if s := e.call("POST", "/v1/bench/leases/submit", prov, leaseBody(l, hfUpload(rec))); s.status != 200 {
		t.Fatalf("lease submit: %d %s", s.status, s.text)
	}
	g := e.call("GET", "/v1/bench/hf/"+job, dev, nil).json
	res, _ := g["results"].([]any)
	if g["status"] != "submitted" || len(res) != 1 {
		t.Fatalf("after submit: %v", g)
	}
	r0 := res[0].(map[string]any)
	if r0["benchmark"] != "gsm8k" || r0["result_sha256"] != sha256Hex(rec) || r0["verified"] != "unverified" ||
		r0["record_url"] != "/v1/bench/jobs/"+job+"/shards/0/result" {
		t.Fatalf("result entry: %v", r0)
	}
	if strings.Contains(e.call("GET", "/v1/bench/hf/"+job, dev, nil).text, dev) {
		t.Fatal("the answer echoes the API key")
	}
	// Branch and tag names resolve too (other path shape on the fake).
	if r4 := e.call("POST", "/v1/bench/hf", dev, Map{"repo": "org/gguf", "revision": "v1.0", "suite": "gsm8k",
		"tier": "standard"}); r4.status != 201 || r4.json["tier"] != "standard" {
		t.Fatalf("gguf: %d %s", r4.status, r4.text)
	}
	if f.hits.Load() < 4 {
		t.Fatalf("fake HF hits: %d", f.hits.Load())
	}
}

func TestBenchHFRefusals(t *testing.T) {
	e, _ := setupHF(t)
	dev := e.userKey(-1)
	for _, c := range []struct {
		repo, code string
		status     int
	}{
		{"org/gated", "gated", 403},
		{"org/private", "not_found", 404},
		{"org/pickle", "pickle_only", 422},
		{"org/empty", "unsupported_model", 422},
		{"org/nolicence", "licence", 422},
		{"org/nodigest", "unsupported_model", 422},
		{"org/huge", "upstream_error", 502},
		{"org/other", "upstream_error", 502},
		{"org/moved", "upstream_error", 502},
	} {
		r := e.call("POST", "/v1/bench/hf", dev, Map{"repo": c.repo, "suite": "gsm8k"})
		if r.status != c.status || !strings.Contains(r.text, c.code) {
			t.Fatalf("%s: %d %s", c.repo, r.status, r.text)
		}
	}
	// A pinned commit that Hugging Face answers with another commit is refused.
	if r := e.call("POST", "/v1/bench/hf", dev, Map{"repo": "org/good", "suite": "gsm8k",
		"revision": strings.Repeat("f", 40)}); r.status != 404 {
		t.Fatalf("unknown commit: %d %s", r.status, r.text)
	}
	b := e.gw.benchBook()
	b.mu.Lock()
	jobs := len(b.jobs)
	b.mu.Unlock()
	if jobs != 0 {
		t.Fatalf("a refused model was queued (%d jobs)", jobs)
	}
}

// TestBenchHFMoved: Hugging Face answers a renamed model, and a name in other letter case, with a redirect to the right
// name. The developer is told that name; nothing is followed.
func TestBenchHFMoved(t *testing.T) {
	e, f := setupHF(t)
	dev := e.userKey(-1)
	for i, c := range []struct {
		to, told string
		status   int
	}{
		{"/api/models/New-Org/New_Name.v2/revision/main?blobs=true", "New-Org/New_Name.v2", 404},
		{"https://huggingface.co/api/models/org/Other/revision/main", "org/Other", 404},
		{"https://evil.example/api/models/org/evil/revision/main", "", 502},
		{"//evil.example/api/models/org/evil/revision/main", "", 502},
		{"/api/models/org/..%2f..%2fevil/revision/main", "", 502},
		{"/api/models/org/ev..il/revision/main", "", 502},
		{"/api/models/org/evil", "", 502},
		{"", "", 502},
	} {
		repo := fmt.Sprintf("org/moved%d", i)
		f.answer(repo, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", c.to)
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
		hits := f.hits.Load()
		r := e.call("POST", "/v1/bench/hf", dev, Map{"repo": repo, "suite": "gsm8k"})
		if r.status != c.status || (c.told != "") != strings.Contains(r.text, "lists this model as "+c.told+";") ||
			strings.Contains(r.text, "evil") || strings.Contains(r.text, "ev..il") || f.hits.Load() != hits+1 {
			t.Errorf("%q: %d %s (%d lookups)", c.to, r.status, r.text, f.hits.Load()-hits)
		}
	}
}

// TestBenchHFLimited: when Hugging Face refuses a lookup because there were too many, the answer says how long to wait and
// nobody's request goes there before that.
func TestBenchHFLimited(t *testing.T) {
	e, f := setupHF(t)
	dev, h := e.userKey(-1), e.gw.benchHFState()
	head := http.Header{}
	f.answer("org/busy", func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range head {
			w.Header()[k] = v
		}
		w.WriteHeader(http.StatusTooManyRequests)
	})
	for _, c := range []struct{ name, value, want string }{
		{"Retry-After", "17", "17"},
		{"Ratelimit", `"api";r=0;t=133`, "133"}, // what the live API sends (2026-12-26)
		{"Ratelimit", `"api";r=0`, "60"},
		{"Retry-After", "86400", "300"},
		{"Retry-After", "-5", "60"},
		{"Retry-After", "0", "1"},
	} {
		head = http.Header{c.name: {c.value}}
		h.pause.Store(0)
		r := e.call("POST", "/v1/bench/hf", dev, Map{"repo": "org/busy", "suite": "gsm8k"})
		if r.status != 503 || r.h.Get("Retry-After") != c.want {
			t.Errorf("%s: %s: %d, wait %q, want %s", c.name, c.value, r.status, r.h.Get("Retry-After"), c.want)
		}
	}
	h.pause.Store(time.Now().Add(90 * time.Second).UnixMilli())
	hits := f.hits.Load()
	if r := e.call("POST", "/v1/bench/hf", e.userKey(-1), Map{"repo": "org/good", "suite": "gsm8k"}); r.status != 503 ||
		r.h.Get("Retry-After") != "90" || f.hits.Load() != hits {
		t.Fatalf("while it waits: %d %q, %d lookups", r.status, r.h.Get("Retry-After"), f.hits.Load()-hits)
	}
	h.pause.Store(time.Now().Add(-time.Second).UnixMilli())
	hfPost(t, e, dev, "gsm8k", "quick")
}

// TestBenchHFPick: which weight files make up the model that is run.
func TestBenchHFPick(t *testing.T) {
	split := func(name string, have ...int) (out []string) {
		for _, n := range have {
			out = append(out, fmt.Sprintf("%s-%05d-of-00003.gguf", name, n))
		}
		return out
	}
	whole := split("big/m-Q4_K_M", 1, 2, 3)
	for name, c := range map[string]struct {
		files []string
		file  string
		want  []string
		code  string
	}{
		"safetensors: all":          {files: []string{"a.safetensors", "b.safetensors"}, want: []string{"a.safetensors", "b.safetensors"}},
		"both kinds: all":           {files: []string{"a.safetensors", "m-Q8_0.gguf"}, want: []string{"a.safetensors", "m-Q8_0.gguf"}},
		"both kinds: named":         {files: []string{"a.safetensors", "m-Q8_0.gguf"}, file: "m-Q8_0.gguf", want: []string{"m-Q8_0.gguf"}},
		"only one":                  {files: []string{"odd.gguf"}, want: []string{"odd.gguf"}},
		"beside a picture reader":   {files: []string{"m.gguf", "mmproj-m-f16.gguf"}, want: []string{"m.gguf"}},
		"beside statistics":         {files: []string{"m.imatrix.gguf", "m.gguf"}, want: []string{"m.gguf"}},
		"the best of several":       {files: []string{"m-F16.gguf", "m-Q4_K_M.gguf", "m-Q8_0.gguf", "m-UD-IQ1_S.gguf"}, want: []string{"m-Q8_0.gguf"}},
		"small letters and dots":    {files: []string{"m.q2_k.gguf", "m.q4_0.gguf", "m.q5_k_m.gguf"}, want: []string{"m.q5_k_m.gguf"}},
		"a kind with a prefix":      {files: []string{"m-UD-Q4_K_XL.gguf", "m-UD-Q4_K_M.gguf"}, want: []string{"m-UD-Q4_K_M.gguf"}},
		"not part of another word":  {files: []string{"m-IQ4_0.gguf", "m-XQ8_0.gguf"}, code: "file_needed"},
		"nothing says which":        {files: []string{"a.gguf", "b.gguf"}, code: "file_needed"},
		"named":                     {files: []string{"m-Q8_0.gguf", "m-Q2_K.gguf"}, file: "m-Q2_K.gguf", want: []string{"m-Q2_K.gguf"}},
		"named, but missing":        {files: []string{"m-Q8_0.gguf"}, file: "m-Q2_K.gguf", code: "not_found"},
		"named: safetensors":        {files: []string{"a.safetensors"}, file: "a.safetensors", code: "unsupported_model"},
		"named: picture reader":     {files: []string{"m.gguf", "mmproj-m.gguf"}, file: "mmproj-m.gguf", code: "unsupported_model"},
		"split model":               {files: whole, want: whole},
		"split model, named":        {files: append([]string{"a-Q8_0.gguf"}, whole...), file: whole[1], want: whole},
		"split, one missing":        {files: split("m-Q8_0", 1, 3), code: "unsupported_model"},
		"split, one missing, named": {files: split("m-Q8_0", 2, 3), file: split("m-Q8_0", 3)[0], code: "unsupported_model"},
		"split, last one missing":   {files: split("m-Q8_0", 1, 2), code: "unsupported_model"},
		"a whole one beside half":   {files: append(split("a-Q8_0", 1, 2), "b-Q4_0.gguf"), want: []string{"b-Q4_0.gguf"}},
		"two split models":          {files: append(split("m-Q4_0", 1, 2, 3), split("m-Q6_K", 1, 2, 3)...), want: split("m-Q6_K", 1, 2, 3)},
		"part 0":                    {files: split("m-Q8_0", 0, 1, 2), code: "unsupported_model"},
		"only picture readers":      {files: []string{"mmproj-m.gguf"}, code: "unsupported_model"},
	} {
		var in []benchHFFile
		for _, p := range c.files {
			in = append(in, benchHFFile{Path: p, Size: 1})
		}
		slices.SortFunc(in, func(a, b benchHFFile) int { return strings.Compare(a.Path, b.Path) })
		slices.Sort(c.want)
		out, e := benchHFPick(in, c.file)
		var got []string
		for _, f := range out {
			got = append(got, f.Path)
		}
		if code := ""; e != nil {
			if code = e.code; code != c.code {
				t.Errorf("%s: %s", name, code)
			}
		} else if c.code != "" || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestBenchHFFile: another file of a repo is another model, with its own job.
func TestBenchHFFile(t *testing.T) {
	e, f := setupHF(t)
	f.put(hfModel("org/quants", false, hfLFS("m-Q4_K_M.gguf", 2<<20, "a"), hfLFS("m-Q8_0.gguf", 4<<20, "b"),
		hfLFS("m-Q2_K.gguf", 1<<20, "c")))
	dev := e.userKey(-1)
	post := func(more Map) Map {
		t.Helper()
		body := Map{"repo": "org/quants", "suite": "gsm8k"}
		for k, v := range more {
			body[k] = v
		}
		r := e.call("POST", "/v1/bench/hf", dev, body)
		if r.status != 201 && r.status != 200 {
			t.Fatalf("%v: %d %s", more, r.status, r.text)
		}
		return r.json
	}
	path := func(v Map) string {
		t.Helper()
		files := v["files"].([]any)
		if len(files) != 1 {
			t.Fatalf("files: %v", files)
		}
		return files[0].(map[string]any)["path"].(string)
	}
	best, small := post(nil), post(Map{"file": "m-Q2_K.gguf"})
	if path(best) != "m-Q8_0.gguf" || path(small) != "m-Q2_K.gguf" || best["model_cid"] == small["model_cid"] ||
		best["job"] == small["job"] || post(Map{"file": "m-Q8_0.gguf"})["job"] != best["job"] {
		t.Fatalf("best %v, small %v", best, small)
	}
	if r := e.call("POST", "/v1/bench/hf", dev, Map{"repo": "org/quants", "suite": "gsm8k", "file": "m-Q3_K.gguf"}); r.status != 404 {
		t.Fatalf("missing file: %d %s", r.status, r.text)
	}
	f.put(hfModel("org/unclear", false, hfLFS("a.gguf", 10, "a"), hfLFS("b.gguf", 10, "b")))
	if r := e.call("POST", "/v1/bench/hf", dev, Map{"repo": "org/unclear", "suite": "gsm8k"}); r.status != 422 ||
		!strings.Contains(r.text, "file_needed") || !strings.Contains(r.text, "a.gguf b.gguf") {
		t.Fatalf("unclear: %d %s", r.status, r.text)
	}
}

func TestBenchHFBadBodies(t *testing.T) {
	e, f := setupHF(t)
	dev := e.userKey(-1)
	bad := []Map{
		{"repo": "good", "suite": "gsm8k"},
		{"repo": "org/good/extra", "suite": "gsm8k"},
		{"repo": "../org", "suite": "gsm8k"},
		{"repo": "org/..", "suite": "gsm8k"},
		{"repo": "org/a..b", "suite": "gsm8k"},
		{"repo": "-org/good", "suite": "gsm8k"},
		{"repo": "org/go od", "suite": "gsm8k"},
		{"repo": "org/good?x=1", "suite": "gsm8k"},
		{"repo": "https://evil.example/x", "suite": "gsm8k"},
		{"repo": "org/" + strings.Repeat("a", 97), "suite": "gsm8k"},
		{"repo": 5, "suite": "gsm8k"},
		{"repo": "org/good", "suite": "GSM8K"},
		{"repo": "org/good"},
		{"repo": "org/good", "suite": "gsm8k", "tier": "huge"},
		{"repo": "org/good", "suite": "gsm8k", "revision": "refs/pr/1"},
		{"repo": "org/good", "suite": "gsm8k", "revision": ".."},
		{"repo": "org/good", "suite": "gsm8k", "revision": 1},
		{"repo": "org/good", "suite": "gsm8k", "file": "../m.gguf"},
		{"repo": "org/good", "suite": "gsm8k", "file": "/m.gguf"},
		{"repo": "org/good", "suite": "gsm8k", "file": "a b.gguf"},
		{"repo": "org/good", "suite": "gsm8k", "file": ""},
		{"repo": "org/good", "suite": "gsm8k", "file": 1},
		{"repo": "org/good", "suite": "gsm8k", "fresh": "true"},
		{"repo": "org/good", "suite": "gsm8k", "fresh": nil},
		{"repo": "org/good", "suite": "gsm8k", "url": "http://127.0.0.1/"},
		{"repo": "org/good", "suite": "gsm8k", "model_cid": benchCID},
	}
	for _, body := range bad {
		if r := e.call("POST", "/v1/bench/hf", dev, body); r.status != 400 {
			t.Fatalf("%v: %d %s", body, r.status, r.text)
		}
	}
	if f.hits.Load() != 0 {
		t.Fatal("a refused body reached Hugging Face")
	}
	if r := e.call("POST", "/v1/bench/hf", "", Map{"repo": "org/good", "suite": "gsm8k"}); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	if r := e.call("DELETE", "/v1/bench/hf/bj_"+strings.Repeat("0", 32), dev, nil); r.status != 405 {
		t.Fatalf("delete: %d", r.status)
	}
	if r := e.call("GET", "/v1/bench/hf", dev, nil); r.status != 405 {
		t.Fatalf("get list: %d", r.status)
	}
}

func TestBenchHFFixedBase(t *testing.T) {
	e := setup(t, func(c *Config) {
		benchOnCfg(c)
		c.Fabric.BenchHF, c.Fabric.BenchResultsDir = "on", t.TempDir()
	})
	if h := e.gw.benchHFState(); h.base != "https://huggingface.co" || h.client.CheckRedirect == nil {
		t.Fatalf("base %q", h.base)
	}
}
