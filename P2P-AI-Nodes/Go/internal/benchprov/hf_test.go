package benchprov

// hf_test.go -- tests for NBS-41 (hf.go): a fake gateway hands out Hugging Face leases and a local https server plays
// huggingface.co and its CDN. Hostile cases: wrong hash, short and oversize bodies, redirects to other hosts, to http
// and to another path, unsafe paths, pickle and code files, swapped or incomplete manifests, missing and refused
// licences, gated repos, no disk, a stall, a cancel, a lost lease and SIGTERM in the middle of a download. A lease may
// name one GGUF model of a repo with several, with all its parts. After every case the scratch folder must be empty.
// TestHFLive talks to the real huggingface.co and runs only when asked.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	tRepo   = "acme/tiny"
	tCommit = "0123456789abcdef0123456789abcdef01234567"
)

func hexSum(b string) string {
	s := sha256.Sum256([]byte(b))
	return hex.EncodeToString(s[:])
}

// fakeHF is huggingface.co (srv) plus its CDN (cdn). Tests change its fields before the job starts.
type fakeHF struct {
	mu       sync.Mutex
	srv, cdn *httptest.Server
	files    map[string]string // repo files at tCommit
	noLFS    map[string]bool   // files listed without an LFS digest
	card     map[string]any    // cardData
	extra    map[string]any    // other listing fields to overwrite
	redirect map[string]string // path -> redirect target instead of the default
	cdnBody  func(w http.ResponseWriter, r *http.Request, name, body string)
	asked    []string // every request path, in order
	headers  []http.Header
	pauses   []time.Duration // waits after HTTP 429
}

func newFakeHF(t *testing.T) *fakeHF {
	f := &fakeHF{noLFS: map[string]bool{}, extra: map[string]any{}, redirect: map[string]string{},
		card: map[string]any{"license": "apache-2.0"},
		files: map[string]string{"model.safetensors": strings.Repeat("weights!", 4096), "sub/b.gguf": "GGUF-bytes",
			"config.json": `{"model_type":"llama"}`, "tokenizer.json": `{"big":"tokenizer"}`, "README.md": "# card",
			"pytorch_model.bin": "pickle", "modeling_evil.py": "import os", "logo.png": "png"}}
	for _, n := range []string{"config.json", "README.md", "modeling_evil.py"} {
		f.noLFS[n] = true
	}
	note := func(r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.asked = append(f.asked, r.URL.Path)
		f.headers = append(f.headers, r.Header.Clone())
	}
	f.cdn = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note(r)
		name := strings.TrimPrefix(r.URL.Path, "/cdn/")
		if f.cdnBody != nil {
			f.cdnBody(w, r, name, f.files[name])
			return
		}
		fmt.Fprint(w, f.files[name])
	}))
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note(r)
		resolve, cache := "/"+tRepo+"/resolve/"+tCommit+"/", "/api/resolve-cache/models/"+tRepo+"/"+tCommit+"/"
		switch p := r.URL.Path; {
		case p == "/api/models/"+tRepo+"/revision/"+tCommit:
			json.NewEncoder(w).Encode(f.listing())
		case strings.HasPrefix(p, resolve):
			name := strings.TrimPrefix(p, resolve)
			to := f.cdn.URL + "/cdn/" + name + "?Signature=very-secret"
			if f.noLFS[name] {
				to = cache + name
			}
			if v, has := f.redirect[name]; has {
				to = v
			}
			http.Redirect(w, r, to, http.StatusFound)
		case strings.HasPrefix(p, cache):
			fmt.Fprint(w, f.files[strings.TrimPrefix(p, cache)])
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() { f.srv.Close(); f.cdn.Close() })
	return f
}

func (f *fakeHF) listing() map[string]any {
	sib := []map[string]any{}
	for n, b := range f.files {
		s := map[string]any{"rfilename": n, "size": len(b)}
		if !f.noLFS[n] {
			s["lfs"] = map[string]any{"sha256": hexSum(b), "size": len(b)}
		}
		sib = append(sib, s)
	}
	m := map[string]any{"id": tRepo, "sha": tCommit, "private": false, "disabled": false, "gated": false,
		"cardData": f.card, "siblings": sib}
	for k, v := range f.extra {
		m[k] = v
	}
	return m
}

func (f *fakeHF) client() *hfClient {
	host := func(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "https://") }
	return &hfClient{base: f.srv.URL, hosts: map[string]bool{host(f.srv): true, host(f.cdn): true},
		tr: f.srv.Client().Transport, stall: 10 * time.Second, pause: f.pause}
}

// pause records how long the client would have waited after HTTP 429 and lets it go on at once.
func (f *fakeHF) pause(d time.Duration) <-chan time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pauses = append(f.pauses, d)
	return time.After(0)
}

// Hugging Face counts requests per address, so 429 is normal behind a shared one: the provider waits as long as the
// answer says, within bounds, and gives the shard back only when that did not help.
func TestHFTooManyRequests(t *testing.T) {
	model := func(f *fakeHF, busy int32, header, value string) {
		var n atomic.Int32
		f.cdnBody = func(w http.ResponseWriter, _ *http.Request, name, body string) {
			if name == "model.safetensors" && n.Add(1) <= busy {
				w.Header().Set(header, value)
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			fmt.Fprint(w, body)
		}
	}
	for name, c := range map[string]struct {
		busy          int32
		header, value string
		pauses        []time.Duration
		done          bool
	}{
		"reset time":       {1, "RateLimit", `"resolvers";r=0;t=55`, []time.Duration{56 * time.Second}, true},
		"retry after":      {2, "Retry-After", "7", []time.Duration{8 * time.Second, 8 * time.Second}, true},
		"never ends":       {3, "Retry-After", "7", []time.Duration{8 * time.Second, 8 * time.Second}, false},
		"a day is cut":     {1, "Retry-After", "86400", []time.Duration{hfMaxWait}, true},
		"no usable figure": {1, "Retry-After", "-5", []time.Duration{time.Minute}, true},
		"a date":           {1, "Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT", []time.Duration{time.Minute}, true},
		"overflow":         {1, "RateLimit", `"api";r=0;t=99999999999999999999`, []time.Duration{time.Minute}, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHF(t)
			model(f, c.busy, c.header, c.value)
			out, g := f.job(t, context.Background(), hfLease(f.model()), `echo '{}' > "$NEXUS_BENCH_WORKSPACE/result.json"`, nil)
			if out.Submitted != c.done || !slices.Equal(f.pauses, c.pauses) {
				t.Fatalf("outcome %+v, pauses %v", out, f.pauses)
			}
			if !c.done && (g.released != 1 || !strings.Contains(fmt.Sprint(out.Err), "HTTP 429")) {
				t.Fatalf("released %d, error %v", g.released, out.Err)
			}
		})
	}
	// A stop ends the pause at once.
	f := newFakeHF(t)
	model(f, 9, "Retry-After", "200")
	ctx, cancel := context.WithCancel(context.Background())
	out, _ := f.job(t, ctx, hfLease(f.model()), "exit 1", func(c *Config) {
		c.hf.pause = func(time.Duration) <-chan time.Time { cancel(); return nil }
	})
	if out.Submitted || !strings.Contains(fmt.Sprint(out.Err), "stopped") {
		t.Fatalf("outcome %+v", out)
	}
}

func (f *fakeHF) model(names ...string) *HFModel {
	m := &HFModel{Repo: tRepo, Revision: tCommit}
	if names == nil {
		names = []string{"model.safetensors", "sub/b.gguf"}
	}
	for _, n := range names {
		m.Files = append(m.Files, HFFile{Path: n, SHA256: hexSum(f.files[n]), Size: int64(len(f.files[n]))})
	}
	return m
}

func cidOf(m *HFModel) string {
	b, _ := json.Marshal(m)
	return sharepkg.CIDOf(b)
}

// hfLease is the gateway's lease for m with a CID that matches it (a consistent, possibly lying gateway).
func hfLease(m *HFModel) map[string]any {
	l := lease(1, 1)
	l["hf"], l["model_cid"] = m, cidOf(m)
	return l
}

// job runs one lease against f and checks that nothing is left behind and no secret URL reached a log or an error.
func (f *fakeHF) job(t *testing.T, ctx context.Context, l map[string]any, runner string, mod func(*Config)) (Outcome, *fakeGW) {
	t.Helper()
	g := &fakeGW{lease: l}
	srv := httptest.NewServer(g)
	defer srv.Close()
	c, scratch := newCfg(t, srv.URL, script(t, runner))
	c.hf = f.client()
	var log strings.Builder
	c.Log = func(s string, a ...any) { fmt.Fprintf(&log, s+"\n", a...) }
	if mod != nil {
		mod(c)
	}
	out := c.RunOnce(ctx)
	if left := leftovers(t, scratch); len(left) != 0 {
		t.Fatalf("files kept: %v", left) // owner rule: keep nothing
	}
	if s := log.String() + fmt.Sprint(out.Err); strings.Contains(s, "secret") || strings.Contains(s, "https://") {
		t.Fatalf("a URL was logged: %s", s)
	}
	return out, g
}

func TestHFJobDownloadsVerifiesAndKeepsNothing(t *testing.T) {
	f := newFakeHF(t)
	t.Setenv("HF_TOKEN", "hf_should_never_be_sent")
	out, g := f.job(t, context.Background(), hfLease(f.model()), `cd "$NEXUS_BENCH_MODEL_DIR"
test "$NEXUS_BENCH_MODEL_DIR" = "$NEXUS_BENCH_WORKSPACE/model"
test "$NEXUS_BENCH_HF_REPO" = acme/tiny
test "$NEXUS_BENCH_HF_REVISION" = `+tCommit+`
test "$(sha256sum < model.safetensors | cut -c1-64)" = `+hexSum(f.files["model.safetensors"])+`
test "$(cat sub/b.gguf)" = GGUF-bytes
test "$(find . -type f | sort | tr '\n' ' ')" = "./config.json ./model.safetensors ./sub/b.gguf ./tokenizer.json "
echo '{}' > "$NEXUS_BENCH_WORKSPACE/result.json"`, nil)
	if !out.Submitted || out.Err != nil || g.released != 0 {
		t.Fatalf("outcome %+v", out)
	}
	for i, p := range f.asked {
		if strings.HasSuffix(p, ".bin") || strings.HasSuffix(p, ".py") || strings.HasSuffix(p, ".png") {
			t.Fatalf("asked for %s", p) // CWE-502, CWE-829
		}
		if f.headers[i].Get("Authorization") != "" || f.headers[i].Get("Cookie") != "" {
			t.Fatal("a credential was sent to Hugging Face")
		}
	}
}

// The cases are the gateway's (TestBenchHFPick): what it picks out of a repo, a provider must take.
func TestHFTakesWhatTheGatewayPicks(t *testing.T) {
	raw, err := os.ReadFile("testdata/hf-pick.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name        string
		Files, Want []string
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) < 20 {
		t.Fatalf("%d cases: %v", len(cases), err)
	}
	picked := 0
	for _, c := range cases {
		if len(c.Want) == 0 || len(c.Want) == len(c.Files) {
			continue // refused there, or all of the repo
		}
		var m []HFFile
		for _, p := range c.Want {
			m = append(m, HFFile{Path: p})
		}
		if picked++; !hfOneGGUF(m) {
			t.Errorf("%s: %q refused", c.Name, c.Want)
		}
	}
	if picked < 8 {
		t.Fatalf("only %d cases", picked)
	}
	for name, files := range map[string][]string{
		"a safetensors file": {"a.safetensors"}, "two models": {"a.gguf", "b.gguf"}, "both kinds": {"a.gguf", "a.safetensors"},
		"a picture reader": {"mmproj-a.gguf"}, "statistics": {"a.imatrix.gguf"},
		"one part of two":    {"a-00001-of-00002.gguf"},
		"a part twice":       {"a-00001-of-00002.gguf", "a-00001-of-00002.gguf"},
		"parts of two":       {"a-00001-of-00002.gguf", "b-00002-of-00002.gguf"},
		"parts and a file":   {"a-00001-of-00002.gguf", "b.gguf"},
		"parts of two sizes": {"a-00001-of-00002.gguf", "a-00002-of-00003.gguf"},
		"parts 0 and 1":      {"a-00000-of-00002.gguf", "a-00001-of-00002.gguf"},
		"parts 2 and 3":      {"a-00002-of-00002.gguf", "a-00003-of-00002.gguf"},
		"no part at all":     {"a-00000-of-00000.gguf"},
	} {
		var m []HFFile
		for _, p := range files {
			m = append(m, HFFile{Path: p})
		}
		if hfOneGGUF(m) {
			t.Errorf("%s: taken", name)
		}
	}
}

// Repos hold the same model in many sizes. A lease for one of them costs only that one; a lease that leaves out a part of
// a model is refused.
func TestHFOneModelOfARepo(t *testing.T) {
	more := map[string]string{"m-Q8_0.gguf": "GGUF-q8", "m-Q4_0.gguf": "GGUF-q4", "mmproj-m.gguf": "GGUF-pictures",
		"big/m-00001-of-00002.gguf": "GGUF-part-1", "big/m-00002-of-00002.gguf": "GGUF-part-2"}
	const ok = `cd "$NEXUS_BENCH_MODEL_DIR"; find . -name '*.gguf' -o -name '*.safetensors' | sort > "$NEXUS_BENCH_WORKSPACE/seen"
test "$(tr '\n' ' ' < "$NEXUS_BENCH_WORKSPACE/seen")" = "$WANT"; test -f config.json
echo '{}' > "$NEXUS_BENCH_WORKSPACE/result.json"`
	for name, c := range map[string]struct {
		files []string
		want  string // "" = refused
		mod   func(*fakeHF)
	}{
		"one file":    {[]string{"m-Q8_0.gguf"}, "./m-Q8_0.gguf ", nil},
		"split model": {[]string{"big/m-00001-of-00002.gguf", "big/m-00002-of-00002.gguf"}, "./big/m-00001-of-00002.gguf ./big/m-00002-of-00002.gguf ", nil},
		"one part":    {[]string{"big/m-00002-of-00002.gguf"}, "", nil},
		"safetensors": {[]string{"model.safetensors"}, "", nil}, // these belong together, and names don't say which
		"two files":   {[]string{"m-Q4_0.gguf", "m-Q8_0.gguf"}, "", nil},
		"pictures":    {[]string{"mmproj-m.gguf"}, "", nil},
		"not there":   {[]string{"m-Q8_0.gguf"}, "", func(f *fakeHF) { delete(f.files, "m-Q8_0.gguf") }},
		"other bytes": {[]string{"m-Q8_0.gguf"}, "", func(f *fakeHF) { f.files["m-Q8_0.gguf"] = "GGUF-xx" }},
		"no digest":   {[]string{"m-Q8_0.gguf"}, "", func(f *fakeHF) { f.noLFS["m-Q8_0.gguf"] = true }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHF(t)
			for n, b := range more {
				f.files[n] = b
			}
			l := hfLease(f.model(c.files...))
			if c.mod != nil {
				c.mod(f)
			}
			out, g := f.job(t, context.Background(), l, strings.Replace(ok, "$WANT", c.want, 1), nil)
			if c.want == "" {
				if out.Err == nil || !strings.Contains(out.Err.Error(), "differ from the ones") || g.refused != 1 {
					t.Fatalf("%v, refused %d", out.Err, g.refused)
				}
				return
			}
			if !out.Submitted || out.Err != nil {
				t.Fatalf("outcome %+v", out)
			}
			for _, p := range f.asked {
				if n := strings.TrimPrefix(p, "/cdn/"); n != p && hfIsWeight(n) && !slices.Contains(c.files, n) {
					t.Fatalf("downloaded %s", n)
				}
			}
		})
	}
}

// Every hostile answer from Hugging Face or its CDN refuses the job, releases the shard and leaves nothing.
func TestHFHostileDownloadsRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "x") }))
	defer plain.Close()
	otherHit := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherHit = true }))
	defer other.Close()
	const w = "model.safetensors"
	body := func(fn func(http.ResponseWriter, string)) func(*fakeHF) {
		return func(f *fakeHF) {
			f.cdnBody = func(rw http.ResponseWriter, _ *http.Request, _, b string) { fn(rw, b) }
		}
	}
	chunked := func(rw http.ResponseWriter, b string) { // no Content-Length, so only the byte count can catch it
		rw.(http.Flusher).Flush()
		fmt.Fprint(rw, b)
	}
	for name, tc := range map[string]struct {
		mod  func(*fakeHF)
		want string
	}{
		"wrong hash":        {body(func(rw http.ResponseWriter, b string) { fmt.Fprint(rw, "X"+b[1:]) }), "SHA-256 differs"},
		"oversize":          {body(func(rw http.ResponseWriter, b string) { chunked(rw, b+"more") }), "size differs"},
		"oversize declared": {body(func(rw http.ResponseWriter, b string) { fmt.Fprint(rw, b+"m") }), "size differs"},
		"short":             {body(func(rw http.ResponseWriter, b string) { chunked(rw, b[:3]) }), "size differs"},
		"encoded": {body(func(rw http.ResponseWriter, b string) {
			rw.Header().Set("Content-Encoding", "gzip")
			fmt.Fprint(rw, b)
		}), "encoded body"},
		"server error":    {body(func(rw http.ResponseWriter, _ string) { rw.WriteHeader(500) }), "HTTP 500"},
		"other host":      {func(f *fakeHF) { f.redirect[w] = other.URL + "/secret" }, "not on the reviewed list"},
		"http":            {func(f *fakeHF) { f.redirect[w] = plain.URL + "/x" }, "non-https"},
		"user info":       {func(f *fakeHF) { f.redirect[w] = strings.Replace(f.cdn.URL, "//", "//u:p@", 1) }, "non-https"},
		"file scheme":     {func(f *fakeHF) { f.redirect[w] = "file:///etc/passwd" }, "non-https"},
		"branch":          {func(f *fakeHF) { f.redirect[w] = "/" + tRepo + "/resolve/main/" + w }, "another path"},
		"redirect loop":   {func(f *fakeHF) { f.redirect[w] = "/" + tRepo + "/resolve/" + tCommit + "/" + w }, "another path"},
		"small file, CDN": {func(f *fakeHF) { f.redirect["config.json"] = f.cdn.URL + "/cdn/config.json" }, "without a digest"},
		"pickle only in listing": {func(f *fakeHF) {
			delete(f.files, w)
			delete(f.files, "sub/b.gguf")
		}, "differ from the ones"},
		"other digest listed": {func(f *fakeHF) { f.files[w] += "new" }, "differ from the ones"},
		"extra weight listed": {func(f *fakeHF) { f.files["z.gguf"] = "z" }, "differ from the ones"},
		"weight without LFS":  {func(f *fakeHF) { f.noLFS[w] = true }, "differ from the ones"},
		"traversal listed":    {func(f *fakeHF) { f.files["../config.json"] = "{}" }, "unsafe"},
		"case collision":      {func(f *fakeHF) { f.files["Sub/config.json"], f.files["sub/config.json"] = "{}", "{}" }, "unsafe or repeated"},
		"other commit":        {func(f *fakeHF) { f.extra["sha"] = strings.Repeat("f", 40) }, "does not match"},
		"other repo":          {func(f *fakeHF) { f.extra["id"] = "evil/tiny" }, "does not match"},
		"gated":               {func(f *fakeHF) { f.extra["gated"] = "auto" }, "gated"},
		"private":             {func(f *fakeHF) { f.extra["private"] = true }, "gated, private"},
		"no card":             {func(f *fakeHF) { f.extra["cardData"] = nil }, "no licence"},
		"no licence":          {func(f *fakeHF) { f.card = map[string]any{"language": "en"} }, "no licence"},
		"licence list":        {func(f *fakeHF) { f.card["license"] = []string{"mit", "x"} }, "no licence"},
		"licence other":       {func(f *fakeHF) { f.card["license"] = "other" }, "no licence"},
		"licence unlisted":    {func(f *fakeHF) { f.card["license"] = "my-own" }, "not on the accepted"},
		"licence no-host": {func(f *fakeHF) {
			f.card["license"], f.card["license_name"] = "other", "MNPL-0.1"
		}, "not on the accepted"},
		"huge listing": {func(f *fakeHF) { f.extra["pad"] = strings.Repeat("x", hfMaxListing) }, "too large"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHF(t)
			m := f.model() // the lease is made before the server turns hostile
			tc.mod(f)
			out, g := f.job(t, context.Background(), hfLease(m), "echo '{}' > result.json", nil)
			if out.Err == nil || !strings.Contains(out.Err.Error(), tc.want) || g.submitted != nil || g.released != 1 {
				t.Fatalf("err %v, want %q; submitted %v released %d", out.Err, tc.want, g.submitted, g.released)
			}
		})
	}
	if otherHit {
		t.Fatal("the unlisted host was contacted")
	}
}

// A lying gateway is refused before any connection to Hugging Face and before a workspace exists.
func TestHFHostileLeaseRefusedWithoutNetwork(t *testing.T) {
	file := func(p string) func(*HFModel) { return func(m *HFModel) { m.Files[0].Path = p } }
	for name, mod := range map[string]func(*HFModel){
		"traversal": file("../model.safetensors"), "inner traversal": file("a/../../m.gguf"), "absolute": file("/etc/m.gguf"),
		"backslash": file(`..\m.gguf`), "drive": file("C:m.gguf"), "trailing dot": file("a./m.gguf"),
		"pickle": file("a.bin"), "code": file("a.py"), "config": file("config.json"),
		"branch": func(m *HFModel) { m.Revision = "main" }, "short commit": func(m *HFModel) { m.Revision = "0123456" },
		"host in repo": func(m *HFModel) { m.Repo = "https://evil.example/x" }, "dots": func(m *HFModel) { m.Repo = "a/b..c" },
		"no files": func(m *HFModel) { m.Files = nil }, "bad digest": func(m *HFModel) { m.Files[0].SHA256 = "zz" },
		"zero size": func(m *HFModel) { m.Files[0].Size = 0 }, "huge": func(m *HFModel) { m.Files[0].Size = hfMaxWeight + 1 },
		"unsorted":  func(m *HFModel) { m.Files[0], m.Files[1] = m.Files[1], m.Files[0] },
		"duplicate": func(m *HFModel) { m.Files[1] = m.Files[0] },
		"case twins": func(m *HFModel) {
			m.Files[0].Path, m.Files[1].Path = "M.gguf", "m.gguf"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHF(t)
			m := f.model()
			mod(m)
			out, g := f.job(t, context.Background(), hfLease(m), "echo '{}' > result.json", nil)
			if out.Err == nil || strings.Contains(out.Err.Error(), "model CID") || g.released != 1 || len(f.asked) != 0 {
				t.Fatalf("%v released %d asked %v", out.Err, g.released, f.asked)
			}
		})
	}
	// CID mismatch: each field of a well-formed manifest is covered by the CID.
	for name, mod := range map[string]func(*HFModel){
		"repo": func(m *HFModel) { m.Repo = "acme/other" }, "commit": func(m *HFModel) { m.Revision = strings.Repeat("a", 40) },
		"digest": func(m *HFModel) { m.Files[0].SHA256 = strings.Repeat("a", 64) }, "size": func(m *HFModel) { m.Files[0].Size++ },
		"path": func(m *HFModel) { m.Files[0].Path = "a.gguf" }, "fewer": func(m *HFModel) { m.Files = m.Files[:1] },
	} {
		t.Run("cid "+name, func(t *testing.T) {
			f := newFakeHF(t)
			m := f.model()
			cid := cidOf(m)
			mod(m)
			l := hfLease(m)
			l["model_cid"] = cid
			out, g := f.job(t, context.Background(), l, "echo '{}' > result.json", nil)
			if out.Err == nil || !strings.Contains(out.Err.Error(), "model CID") || g.released != 1 || len(f.asked) != 0 {
				t.Fatalf("%v released %d asked %v", out.Err, g.released, f.asked)
			}
		})
	}
	f := newFakeHF(t)
	out, _ := f.job(t, context.Background(), hfLease(f.model()), "echo '{}' > result.json", func(c *Config) { c.NoHF = true })
	if out.Err == nil || len(f.asked) != 0 {
		t.Fatalf("--hf=false still downloads: %v %v", out.Err, f.asked)
	}
}

func TestHFDiskFloor(t *testing.T) {
	f := newFakeHF(t)
	f.files["model.safetensors"] = strings.Repeat("w", 3<<20)
	// The lease claims to need 1 MiB; the real files need 3, and only 2 are free above the floor of 1000.
	out, _ := f.job(t, context.Background(), hfLease(f.model()), "echo '{}' > result.json",
		func(c *Config) { c.FreeDisk = func(string) int64 { return 1002 * mib } })
	if out.Err == nil || !strings.Contains(out.Err.Error(), "free disk") || len(f.asked) != 1 {
		t.Fatalf("%v asked %v", out.Err, f.asked)
	}
}

// half sends the first half of a weight file, signals started and then hangs until the client goes away.
func half(started chan<- struct{}) func(http.ResponseWriter, *http.Request, string, string) {
	var once sync.Once
	return func(w http.ResponseWriter, r *http.Request, name, body string) {
		if !hfIsWeight(name) {
			fmt.Fprint(w, body)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		fmt.Fprint(w, body[:len(body)/2])
		w.(http.Flusher).Flush()
		once.Do(func() { close(started) })
		<-r.Context().Done()
	}
}

func TestHFStopMidDownloadLeavesNothing(t *testing.T) {
	const never = "touch ran; echo '{}' > result.json"
	t.Run("cancelled", func(t *testing.T) {
		f, started := newFakeHF(t), make(chan struct{})
		f.cdnBody = half(started)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		partial := false
		out, g := f.job(t, ctx, hfLease(f.model()), never, func(c *Config) {
			go func() {
				<-started
				for range 200 { // wait until the partial file is really on disk, then cancel
					if m, _ := filepath.Glob(filepath.Join(c.ScratchRoot, "*", "model", "model.safetensors")); len(m) == 1 {
						partial = true
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				cancel()
			}()
		})
		if out.Err == nil || !strings.Contains(out.Err.Error(), "download stopped") || g.released != 1 || !partial {
			t.Fatalf("%v released %d partial %v", out.Err, g.released, partial)
		}
	})
	t.Run("stalled", func(t *testing.T) {
		f := newFakeHF(t)
		f.cdnBody = half(make(chan struct{}))
		out, g := f.job(t, context.Background(), hfLease(f.model()), never, func(c *Config) { c.hf.stall = 300 * time.Millisecond })
		if out.Err == nil || !strings.Contains(out.Err.Error(), "stalled") || g.released != 1 {
			t.Fatalf("%v released %d", out.Err, g.released)
		}
	})
	t.Run("lease lost", func(t *testing.T) {
		f := newFakeHF(t)
		f.cdnBody = half(make(chan struct{}))
		g := &fakeGW{lease: hfLease(f.model()), lostAfter: 2}
		srv := httptest.NewServer(g)
		defer srv.Close()
		c, scratch := newCfg(t, srv.URL, script(t, never))
		c.hf = f.client()
		out := c.RunOnce(context.Background())
		if out.Err == nil || !strings.Contains(out.Err.Error(), "lease lost") || g.submitted != nil || len(leftovers(t, scratch)) != 0 {
			t.Fatalf("%v left %v", out.Err, leftovers(t, scratch))
		}
	})
}

// A runner that fails after a good download leaves nothing either.
func TestHFRunnerFailureLeavesNothing(t *testing.T) {
	f := newFakeHF(t)
	out, g := f.job(t, context.Background(), hfLease(f.model()), "test -f model/config.json; exit 3", nil)
	if out.Err == nil || !strings.Contains(out.Err.Error(), "runner failed") || g.released != 1 {
		t.Fatalf("%v released %d", out.Err, g.released)
	}
}

// What can never change on this host is refused for good; trouble that may pass is only released. A gateway that does
// not know the field still gets its shard back.
func TestHFRefuseOrRelease(t *testing.T) {
	ok := "echo '{}' > result.json"
	for name, tc := range map[string]struct {
		mod     func(*fakeHF)
		runner  string
		cfg     func(*Config)
		refused int
	}{
		"licence":         {func(f *fakeHF) { f.card["license"] = "my-own" }, ok, nil, 1},
		"gated":           {func(f *fakeHF) { f.extra["gated"] = "auto" }, ok, nil, 1},
		"switched off":    {nil, ok, func(c *Config) { c.NoHF = true }, 1},
		"runner declines": {nil, "exit 3", nil, 1},
		"runner crashes":  {nil, "exit 1", nil, 0},
		"network":         {func(f *fakeHF) { f.cdn.Close() }, ok, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHF(t)
			l := hfLease(f.model())
			if tc.mod != nil {
				tc.mod(f)
			}
			out, g := f.job(t, context.Background(), l, tc.runner, tc.cfg)
			if out.Err == nil || g.released != 1 || g.refused != tc.refused || g.submitted != nil {
				t.Fatalf("%v: released %d refused %d", out.Err, g.released, g.refused)
			}
		})
	}
	f := newFakeHF(t)
	g := &fakeGW{lease: hfLease(f.model()), old: true}
	srv := httptest.NewServer(g)
	defer srv.Close()
	c, _ := newCfg(t, srv.URL, script(t, ok))
	c.hf, c.NoHF = f.client(), true
	if out := c.RunOnce(context.Background()); out.Err == nil || g.released != 1 || g.refused != 0 {
		t.Fatalf("older gateway: %v released %d", out.Err, g.released)
	}
}

// The licence list is nexus-engine's own file, and the rule is the one of nexus-share licence.rs.
func TestHFLicenceList(t *testing.T) {
	// nexus-engine registry/unx-license-flags.json at e78ca219. When it changes there: copy it, update this digest and
	// docs/files/hf-provider-lists.md in the same reviewed change. Normalize CRLF for Windows checkouts.
	normLicences := strings.ReplaceAll(string(hfLicences), "\r\n", "\n")
	if hexSum(normLicences) != "fb47b5b2815ae60e905481570f97c14e264246f9e3f0b62804fa01119e885d8e" {
		t.Fatal("data/unx-license-flags.json is not the reviewed copy")
	}
	for id, want := range map[string]bool{"apache-2.0": true, "Apache-2.0": true, "MIT": true, "cc0-1.0": true,
		"llama3.2": true, "gemma": true, "LicenseRef-MNPL-0.1": false, "mnpl-0.1": false, "unknown": false,
		"NOASSERTION": false, "": false, " ": false, "other": false, "openrail": false, "apache": false} {
		if hfLicenceOK(id) != want {
			t.Errorf("%q: want %v", id, want)
		}
	}
}

// The manifest encoding must stay byte-identical to the gateway's: this CID was computed by the gateway's own code
// (benchHFCID, bench_hf.go at 948f2aeb) for the example manifest in docs/files/nexus-bench-api-v1.md.
func TestHFManifestVector(t *testing.T) {
	m := &HFModel{Repo: "HuggingFaceTB/SmolLM2-135M-Instruct", Revision: "12fd25f77366fa6b3b4b768ec3050bf629380bac",
		Files: []HFFile{{Path: "model.safetensors", SHA256: "5af571cbf074e6d21a03528d2330792e532ca608f24ac70a143f6b369968ab8c",
			Size: 269060552}}}
	if err := m.check("bafkreif5brd76kx2p5zbqb7gsxz2ljlcl23vzcmwgudjipnvqbopp46cyy"); err != nil {
		t.Fatal(err, cidOf(m))
	}
}

// The production client: the fixed base and only the reviewed hosts.
func TestHFProductionHosts(t *testing.T) {
	h := newHFClient()
	if h.base != "https://huggingface.co" || len(h.hosts) != 16 || !h.hosts["huggingface.co"] {
		t.Fatalf("%s %v: update docs/files/hf-provider-lists.md too", h.base, h.hosts)
	}
	doc, err := os.ReadFile("../../../../docs/files/hf-provider-lists.md")
	if err != nil {
		t.Fatal(err)
	}
	for n := range h.hosts {
		if (n != "huggingface.co" && !strings.HasSuffix(n, ".hf.co")) || !strings.Contains(string(doc), "`"+n+"`") {
			t.Errorf("%s: not a host of Hugging Face, or not explained on the page", n)
		}
	}
	m := &HFModel{Repo: tRepo, Revision: tCommit}
	rule := h.redirectRule(m, &hfWant{path: "m.gguf", sha256: strings.Repeat("a", 64)})
	for u, ok := range map[string]bool{
		"https://us.aws.cdn.hf.co/xet-bridge-us/a/b?X=1": true,
		"https://eu-west-3.aws.cdn.hf.co/a":              true,
		"https://cdn-lfs-eu-1.hf.co/a":                   true,
		"https://cdn.hf.co/a":                            false,
		"https://s3.us-east-1.amazonaws.com/a":           false,
		"https://huggingface.co/api/resolve-cache/models/acme/tiny/" + tCommit + "/m.gguf?x": true,
		"http://us.aws.cdn.hf.co/a":                            false,
		"https://us.aws.cdn.hf.co:8443/a":                      false,
		"https://us.aws.cdn.hf.co.evil.example/a":              false,
		"https://evil.hf.co/a":                                 false,
		"https://127.0.0.1/a":                                  false,
		"https://169.254.169.254/latest/meta-data":             false,
		"https://huggingface.co/login":                         false,
		"https://us.aws.cdn.hf.co@evil.example/a":              false,
		"https://huggingface.co/acme/tiny/resolve/main/m.gguf": false,
	} {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := rule(req, []*http.Request{req}); (err == nil) != ok {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// SIGTERM in the middle of a download, in a real process: the child runs RunOnce with the same signal set as p2pbench.
func TestHFSigtermMidDownload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX signals")
	}
	if scratch := os.Getenv("NBS41_CHILD_SCRATCH"); scratch != "" {
		sigtermChild(t, scratch)
		return
	}
	scratch := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHFSigtermMidDownload$", "-test.v")
	cmd.Env = append(os.Environ(), "NBS41_CHILD_SCRATCH="+scratch)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	sent, clean := false, false
	for sc := bufio.NewScanner(pipe); sc.Scan(); {
		switch {
		case strings.Contains(sc.Text(), "CHILD-DOWNLOADING"):
			if len(leftovers(t, scratch)) != 2 { // the folder and its lock file
				t.Fatal("no workspace while downloading")
			}
			sent = cmd.Process.Signal(syscall.SIGTERM) == nil
		case strings.Contains(sc.Text(), "CHILD-STOPPED"):
			clean = true
		}
	}
	if err := cmd.Wait(); err != nil || !sent || !clean || len(leftovers(t, scratch)) != 0 {
		t.Fatalf("err %v sent %v clean %v left %v", err, sent, clean, leftovers(t, scratch))
	}
}

func sigtermChild(t *testing.T, scratch string) {
	f, started := newFakeHF(t), make(chan struct{})
	f.cdnBody = half(started)
	srv := httptest.NewServer(&fakeGW{lease: hfLease(f.model())})
	defer srv.Close()
	c, _ := newCfg(t, srv.URL, script(t, "true"))
	c.ScratchRoot, c.hf = scratch, f.client()
	ctx, stop := SignalContext()
	defer stop()
	go func() { <-started; fmt.Println("CHILD-DOWNLOADING") }()
	if out := c.RunOnce(ctx); out.Err != nil && strings.Contains(out.Err.Error(), "download stopped") {
		fmt.Println("CHILD-STOPPED")
	}
}

// TestHFLive downloads one very small public model (stas/tiny-random-llama-2, Apache-2.0, 211 KB of weights) from the
// real huggingface.co. Opt-in: NEXUS_BENCH_HF_LIVE=1. The repo also holds a .py file and a tokenizer.model, which must
// not be fetched.
func TestHFLive(t *testing.T) {
	if os.Getenv("NEXUS_BENCH_HF_LIVE") != "1" {
		t.Skip("set NEXUS_BENCH_HF_LIVE=1 to download a small model from huggingface.co")
	}
	m := &HFModel{Repo: "stas/tiny-random-llama-2", Revision: "3579d71fd57e04f5a364d824d3a2ec3e913dbb67",
		Files: []HFFile{{Path: "model.safetensors", SHA256: "852db1b39acb2336abc997440c6f6d6e4ab640f91e5e2aa9e2488d5794159d30", Size: 210712}}}
	g := &fakeGW{lease: hfLease(m)}
	srv := httptest.NewServer(g)
	defer srv.Close()
	c, scratch := newCfg(t, srv.URL, script(t, `cd "$NEXUS_BENCH_MODEL_DIR"
printf '{"files":"%s","sha256":"%s"}' "$(find . -type f | sort | tr '\n' ' ')" "$(sha256sum < model.safetensors | cut -c1-64)" \
  > "$NEXUS_BENCH_WORKSPACE/result.json"`))
	c.Log = t.Logf
	c.KeepDir = t.TempDir()
	out := c.RunOnce(context.Background())
	if out.Err != nil || !out.Submitted {
		t.Fatalf("%+v", out)
	}
	raw, err := os.ReadFile(filepath.Join(c.KeepDir, out.Digest+".json"))
	want := `{"files":"./config.json ./generation_config.json ./model.safetensors ./special_tokens_map.json ` +
		`./tokenizer.json ./tokenizer_config.json ","sha256":"` + m.Files[0].SHA256 + `"}`
	if err != nil || string(raw) != want || len(leftovers(t, scratch)) != 0 {
		t.Fatalf("%v runner saw %s, left %v", err, raw, leftovers(t, scratch))
	}
	t.Logf("runner saw %s; scratch folder empty afterwards", raw)
}
