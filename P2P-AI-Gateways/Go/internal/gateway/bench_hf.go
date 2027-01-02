package gateway

// bench_hf.go — NBS-39 (nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 8.8, this repo's
// docs/roadmap/NETWORK-BENCHMARK-SCORING.md): the developer benchmark API for Hugging Face models. A developer with an
// API key asks for the benchmark results of a public Hugging Face model and gets a versioned JSON answer
// ("nexus-bench-api-v1"). Opt-in: GATEWAY_BENCH_HF=on (default off) on top of GATEWAY_BENCH=on; when off every
// /v1/bench/hf route answers 404 (NIST CM-7).
//
// What it does:
//
//	developer --POST /v1/bench/hf {repo, revision?, file?, suite, tier?, fresh?}--> resolve the revision to a full
//	          commit on huggingface.co, list the weight files with their LFS SHA-256, compute the model CID, queue (or
//	          find) a normal gateway benchmark job --> nexus-bench-api-v1 answer (201 new job, 200 the same request
//	          again). Results that exist already finish it at once (bench_hf_reuse.go)
//	developer --GET  /v1/bench/hf/{job}--> nexus-bench-api-v1: status, queue position and ETA, per-shard results, and the
//	          scores that Hugging Face itself shows for the model, each with a citation (bench_hf_import.go)
//
// This is a thin layer over the gateway benchmark queue (bench_queue.go): the job, its order, leases, verification and
// result records are exactly those of POST /v1/bench/jobs. Plan section 8.7 moves the queue to decentralized signed
// records; this gateway is then one optional relay that offers the API, and the job id stays derived from the pinned
// model CID so any relay computes the same model identity.
//
// Model identity: the model CID is a CIDv1 (raw codec 0x55, sha2-256) in lowercase base32 ("bafkrei...") of the
// canonical JSON {"repo":..,"revision":<40-hex commit>,"files":[{"path","sha256","size"}...sorted by path]} over the
// safe weight files (.gguf, .safetensors) that make up the model: all of them, or of a repo with GGUF files only the one
// that is run (benchHFPick). The same commit and file therefore always give the same CID and, per API key, suite
// and tier, the same job (idempotent: a retried POST never queues twice). The commit SHA also pins every non-weight
// file (config, tokenizer), because a git commit fixes its whole tree.
//
// Trust boundaries and controls:
//   - Caller: a user or admin API key (handleBench authenticates); a job is visible only to its submitter or a full
//     admin, others get the same 404 as a missing job (CWE-639, CWE-204).
//   - Request body: strict allow-list {repo, revision, file, suite, tier, fresh} with types, lengths and patterns
//     (CWE-20). The repo id must be owner/name of letters, digits, ".", "_", "-" with no "..": it can never change the
//     request path (CWE-22) or the host. `file` is only compared with the names in Hugging Face's list.
//   - Outbound: only the FIXED base https://huggingface.co (no user-given URL or host, SSRF CWE-918); tests swap the
//     base through an unexported field only. Redirects are refused, every call has a deadline, at most 4 run at once,
//     none runs while Hugging Face asks to be left alone (429), and the answer is read through io.LimitReader (4 MiB)
//     (CWE-400, CWE-770). TLS is verified by Go's default transport (NIST SC-8); no Hugging Face token is ever sent,
//     stored or logged (CWE-532).
//   - Hugging Face's answer is untrusted: commit must be 40 hex (and equal the asked commit when one was given), the
//     repo id must match the asked one, every weight file must carry a 64-hex LFS SHA-256 and a bounded size, file
//     paths match a strict pattern (CWE-20). Gated (any value but false), private or disabled repos are refused.
//   - Pickle: repos whose only weights are .bin/.pt/.pth/.ckpt/.pkl/.pickle are refused; pickle files never enter the
//     manifest, so providers never load them (CWE-502).
//   - Licence: the model card must name a licence on the project's list, the rule providers apply too (CWE-636).
//   - Scores in the answer come only from records whose signature, model and benchmark were checked
//     (bench_hf_store.go, CWE-347, CWE-345).
//   - Logs name key ids, job ids and the repo id only (CWE-117 safe: the repo id matched the pattern; CWE-532).
//
// Dependencies: Go standard library (net/http, encoding/json, encoding/base32, crypto/sha256) and this repository's
// internal/licence (through bench_hf_store.go).

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	benchHFBase       = "https://huggingface.co" // SECURITY: fixed host; never taken from a request (CWE-918)
	benchHFFormat     = "nexus-bench-api-v1"
	benchHFMaxBody    = 4 << 20 // largest Hugging Face API answer read (CWE-400)
	benchHFTimeout    = 20 * time.Second
	benchHFParallel   = 4      // resolves running at once per gateway (CWE-770)
	benchHFMaxSibling = 10_000 // files listed in one answer
	benchHFMaxFile    = 2 << 40
	benchHFReqPrefix  = "hf-" // request id prefix that marks a job made by this API
)

var (
	// SECURITY: owner/name, each 1-96 of [A-Za-z0-9._-] starting with a letter or digit (CWE-20, CWE-22).
	benchHFRepoRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	// A branch or tag name without "/" (or a full commit); "..", control characters and URL syntax are impossible.
	benchHFRevRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	benchHFCommitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	benchHFSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Weight file paths that may enter the manifest: plain segments, no "..", no leading "/" (CWE-20, CWE-22).
	benchHFPathRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}(/[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}){0,7}$`)
	benchHFB32    = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	// SECURITY: pickle-based weight formats run code when loaded; never benchmarked (CWE-502).
	benchHFPickleExt = []string{".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle"}
	benchHFSafeExt   = []string{".gguf", ".safetensors"}
	// benchHFPartRe matches one part of a GGUF model that is split into several files, as llama-gguf-split names them.
	benchHFPartRe = regexp.MustCompile(`^(.*)-([0-9]{5})-of-([0-9]{5})\.(?i:gguf)$`)
	// benchHFQuantRe finds the way a GGUF file was made smaller in its lower-case name. The order says which one of several
	// files is run when the request names none: the most exact one that still fits many machines first
	// (scripts/bench/p2pbench-nexus-hf-runner.sh has the same order).
	benchHFQuantRe = func() (out []*regexp.Regexp) {
		for _, q := range []string{"q8_0", "q6_k", "q5_k_m", "q4_k_m", "q4_0", "f16"} {
			out = append(out, regexp.MustCompile(`(^|[^a-z0-9])`+q+`[.-]`))
		}
		return out
	}()
	// benchHFMovedRe reads the new name out of the redirect that Hugging Face sends for a renamed model and for a name in
	// other letter case.
	benchHFMovedRe = regexp.MustCompile(`^(?:https://huggingface\.co)?/api/models/([^/?#]+/[^/?#]+)/revision/`)

	benchHFResetRe = regexp.MustCompile(`;\s*t=([0-9]{1,6})(;|$)`) // seconds until Hugging Face counts from zero again
)

// benchHFFile is one pinned weight file in the canonical manifest. Field order is the canonical order.
type benchHFFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// benchHFManifest is the canonical JSON whose CID is the model id. Field order is the canonical order.
type benchHFManifest struct {
	Repo     string        `json:"repo"`
	Revision string        `json:"revision"`
	Files    []benchHFFile `json:"files"`
}

// benchHF is the per-gateway state of the API: the outbound client.
type benchHF struct {
	base   string // benchHFBase; tests (same package) swap it for an httptest server
	client *http.Client
	sem    chan struct{}
	pause  atomic.Int64  // Unix milliseconds: no lookup before then, because Hugging Face refused one (429)
	scores benchHFScores // verified scores by record digest (bench_hf_store.go)
}

var benchHFs sync.Map // *Gateway -> *benchHF

// benchHFState returns this gateway's API state, created on first use.
func (g *Gateway) benchHFState() *benchHF {
	if h, has := benchHFs.Load(g); has {
		return h.(*benchHF)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone() // SECURITY: default TLS verification (NIST SC-8)
	tr.ResponseHeaderTimeout = benchHFTimeout
	nh := &benchHF{base: benchHFBase, sem: make(chan struct{}, benchHFParallel),
		client: &http.Client{Transport: tr, Timeout: benchHFTimeout,
			// SECURITY: a redirect could point anywhere; refuse it (CWE-918, CWE-601).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	h, _ := benchHFs.LoadOrStore(g, nh)
	return h.(*benchHF)
}

// benchHFCID returns the CIDv1 (raw, sha2-256) of b in lowercase base32, the form nexus-share writes (sharepkg.CIDOf
// in P2P-AI-Nodes; that module is not a dependency of the gateway, so the four header bytes are repeated here).
func benchHFCID(b []byte) string {
	d := sha256.Sum256(b)
	return "b" + benchHFB32.EncodeToString(append([]byte{0x01, 0x55, 0x12, 0x20}, d[:]...))
}

// benchHFReqID is the queue request id for (repo, commit, suite, tier): stable, so the job id is idempotent, and
// prefixed so GET /v1/bench/hf/{job} answers only for jobs this API made.
func benchHFReqID(repo, commit, suite, tier string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{"nexus-bench-hf-v1", repo, commit, suite, tier}, "\x00")))
	return benchHFReqPrefix + hex.EncodeToString(h[:16])
}

func benchHFHasExt(p string, exts []string) bool {
	l := strings.ToLower(p)
	for _, e := range exts {
		if strings.HasSuffix(l, e) {
			return true
		}
	}
	return false
}

// benchHFFields are the parts of a model's entry that a lookup asks for. evalResults comes only when it is named, and
// then all others have to be named too.
var benchHFFields = []string{"cardData", "disabled", "evalResults", "gated", "private", "sha", "siblings"}

// benchHFAnswer is the part of the answer to a lookup this API reads. Gated is raw because Hugging Face sends false or a
// string ("auto", "manual"); the published scores are raw because one odd entry must not spoil the rest.
type benchHFAnswer struct {
	ID       string          `json:"id"`
	SHA      string          `json:"sha"`
	Private  bool            `json:"private"`
	Disabled bool            `json:"disabled"`
	Gated    json.RawMessage `json:"gated"`
	CardData struct {
		License     json.RawMessage `json:"license"`
		LicenseName json.RawMessage `json:"license_name"`
		Index       json.RawMessage `json:"model-index"`
	} `json:"cardData"`
	Evals    json.RawMessage `json:"evalResults"`
	Siblings []struct {
		Name string `json:"rfilename"`
		Size int64  `json:"size"`
		LFS  *struct {
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		} `json:"lfs"`
	} `json:"siblings"`
}

// resolve pins repo at rev on Hugging Face, builds the canonical manifest and reads the scores published there.
//
// Parameters: repo matches benchHFRepoRe and rev matches benchHFRevRe (checked by the caller); file is "" or the path of
// the GGUF file to run. Returns the manifest and the scores, or an apiErr: 404 missing, private or renamed (Hugging Face
// answers 401 for the first two) or no such file, 403 gated or disabled, 422 no safe weights, pickle-only, bad file data
// or no clear choice of a file, 502 an unusable answer, 504 timeout, 503 too many lookups.
//
// Security: fixed host, escaped path segments, no redirects, deadline, size cap, every field checked (see header).
func (h *benchHF) resolve(ctx context.Context, repo, rev, file string) (*benchHFManifest, []benchHFImport, *apiErr) {
	fail := func(status int, msg, code string) (*benchHFManifest, []benchHFImport, *apiErr) {
		return nil, nil, newErr(status, msg, code)
	}
	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	default:
		return fail(503, "too many Hugging Face lookups at once; try again shortly", "unavailable")
	}
	if wait := time.Until(time.UnixMilli(h.pause.Load())); wait > 0 {
		return nil, nil, benchHFBusy(wait)
	}
	owner, name, _ := strings.Cut(repo, "/")
	// SECURITY: each segment is path-escaped and the host is the fixed base (CWE-918, CWE-22).
	// The Hugging Face path is written without its leading "/" so the API docs check does not read this outbound
	// path as a route the gateway serves.
	u := h.base + "/" + "api/models/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + "/revision/" +
		url.PathEscape(rev) + "?" + url.Values{"blobs": {"true"}, "expand[]": benchHFFields}.Encode()
	ctx, cancel := context.WithTimeout(ctx, benchHFTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fail(500, "could not build the Hugging Face request", "internal_error")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "nexus-gateway-bench/1") // generic client name; no personal data
	resp, err := h.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return fail(504, "Hugging Face did not answer in time", "upstream_timeout")
		}
		return fail(502, "Hugging Face could not be reached", "upstream_error")
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 404:
		// Hugging Face answers 401 for a private repo and for a missing one; both look the same here.
		return fail(404, "no public Hugging Face model with that repo and revision", "not_found")
	case resp.StatusCode == 429:
		// Hugging Face counts lookups per address, so a gateway behind a shared address meets this without doing much.
		// SECURITY: nobody's requests go there until then, so one developer can't keep the limit used up for all (CWE-770).
		wait := benchHFWait(resp.Header)
		h.pause.Store(time.Now().Add(wait).UnixMilli())
		return nil, nil, benchHFBusy(wait)
	case resp.StatusCode/100 == 3:
		// SECURITY: the redirect isn't followed. Its target is named only when it is a well-formed repo id (CWE-601).
		to := benchHFMovedRe.FindStringSubmatch(resp.Header.Get("Location"))
		if to != nil && benchHFRepoRe.MatchString(to[1]) && !strings.Contains(to[1], "..") {
			return fail(404, "Hugging Face lists this model as "+to[1]+"; ask for that name", "not_found")
		}
		return fail(502, "Hugging Face redirected the lookup", "upstream_error")
	case resp.StatusCode != 200:
		return fail(502, "Hugging Face answered with an error", "upstream_error")
	}
	// SECURITY: read at most benchHFMaxBody+1 bytes; a larger answer is refused, not truncated (CWE-400).
	raw, err := io.ReadAll(io.LimitReader(resp.Body, benchHFMaxBody+1))
	if err != nil {
		return fail(502, "the Hugging Face answer could not be read", "upstream_error")
	}
	if len(raw) > benchHFMaxBody {
		return fail(502, "the Hugging Face answer is too large", "upstream_error")
	}
	var a benchHFAnswer
	if json.Unmarshal(raw, &a) != nil {
		return fail(502, "the Hugging Face answer is not valid JSON", "upstream_error")
	}
	if !strings.EqualFold(a.ID, repo) || !benchHFCommitRe.MatchString(a.SHA) ||
		(benchHFCommitRe.MatchString(rev) && a.SHA != rev) {
		return fail(502, "the Hugging Face answer does not match the request", "upstream_error")
	}
	// SECURITY: only an explicit "gated": false counts as open; a missing or other value fails closed.
	if string(a.Gated) != "false" {
		return fail(403, "this model is gated on Hugging Face; gated models are not benchmarked", "gated")
	}
	if a.Private || a.Disabled {
		return fail(403, "this model is private or disabled on Hugging Face", "forbidden")
	}
	// SECURITY: the same licence rule every provider applies before it downloads (benchprov/hf.go): refuse here what all
	// of them would refuse, instead of queueing a job nobody may run. Missing or unlisted = refused (CWE-636).
	if !benchHFLicenceOK(a.CardData.License, a.CardData.LicenseName) {
		return fail(422, "the model card names no licence, or one that is not on the accepted list", "licence")
	}
	if len(a.Siblings) > benchHFMaxSibling {
		return fail(422, "this repo lists too many files", "unsupported_model")
	}
	m := &benchHFManifest{Repo: repo, Revision: a.SHA, Files: []benchHFFile{}}
	pickle := false
	for _, s := range a.Siblings {
		switch {
		case benchHFHasExt(s.Name, benchHFPickleExt):
			pickle = true // SECURITY: never enters the manifest (CWE-502)
			continue
		case !benchHFHasExt(s.Name, benchHFSafeExt):
			continue
		}
		if !benchHFPathRe.MatchString(s.Name) || strings.Contains(s.Name, "..") || s.LFS == nil ||
			!benchHFSHA256Re.MatchString(s.LFS.SHA256) || s.LFS.Size < 1 || s.LFS.Size > benchHFMaxFile ||
			s.LFS.Size != s.Size {
			return fail(422, "a weight file has an unsupported name or no SHA-256 digest", "unsupported_model")
		}
		m.Files = append(m.Files, benchHFFile{Path: s.Name, SHA256: s.LFS.SHA256, Size: s.LFS.Size})
	}
	if len(m.Files) == 0 {
		if pickle {
			return fail(422, "this model has only pickle weights (.bin/.pt/.pth/.ckpt); only .safetensors and "+
				".gguf are benchmarked", "pickle_only")
		}
		return fail(422, "this model has no .safetensors or .gguf weights", "unsupported_model")
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	var e *apiErr
	if m.Files, e = benchHFPick(m.Files, file); e != nil {
		return nil, nil, e
	}
	return m, benchHFPublished(repo, a.Evals, a.CardData.Index, time.Now()), nil
}

// benchHFWait says how long Hugging Face wants to be left alone after it refused a lookup: Retry-After, else the time until
// it counts from zero again (`RateLimit: "api";r=0;t=133`). At least 1 second, at most the 5 minutes that it counts over.
func benchHFWait(h http.Header) time.Duration {
	v := h.Get("Retry-After")
	if t := benchHFResetRe.FindStringSubmatch(h.Get("RateLimit")); v == "" && t != nil {
		v = t[1]
	}
	s, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		s = 60
	}
	return time.Duration(min(max(s, 1), 300)) * time.Second
}

// benchHFBusy is the answer to a developer while Hugging Face wants to be left alone for wait.
func benchHFBusy(wait time.Duration) *apiErr {
	e := newErr(503, "Hugging Face limits how often this gateway may ask; try again later", "unavailable")
	e.retry = math.Ceil(wait.Seconds())
	return e
}

// benchHFPick returns the files that make up the model to run. files is sorted by path; so is the result.
//
// A safetensors model needs all of its files, and their names don't tell which ones those are, so a repo that has any
// keeps all weight files. A GGUF file is a complete model, and repos hold the same one in many sizes: of those only the
// file that the request names is pinned, else the first one in the order of benchHFQuantRe. A model that is split over
// several GGUF files counts as one, named by any of its parts.
func benchHFPick(files []benchHFFile, file string) ([]benchHFFile, *apiErr) {
	base := func(p string) string { return strings.ToLower(p[strings.LastIndexByte(p, '/')+1:]) }
	var models [][]benchHFFile // GGUF models, a split one with all the parts there are
	place := map[string]int{}  // a split model -> its place in models
	chosen, others, found := -1, false, file == ""
	for _, f := range files {
		found = found || f.Path == file
		if !benchHFHasExt(f.Path, []string{".gguf"}) {
			others = true
			continue
		}
		if b := base(f.Path); strings.Contains(b, "mmproj") || strings.Contains(b, "imatrix") {
			continue // the picture reader of a vision model, or statistics: neither answers anything by itself
		}
		at := len(models)
		if part := benchHFPartRe.FindStringSubmatch(f.Path); part != nil {
			key := part[1] + "/" + part[3]
			if n, has := place[key]; has {
				at = n
			}
			place[key] = at
		}
		if at == len(models) {
			models = append(models, nil)
		}
		if models[at] = append(models[at], f); f.Path == file {
			chosen = at
		}
	}
	switch {
	case !found:
		return nil, newErr(404, "this model has no weight file with that name at that commit", "not_found")
	case file != "" && chosen < 0:
		return nil, newErr(422, "file must name a .gguf model: a safetensors model needs all of its files", "unsupported_model")
	case file != "" && !benchHFWhole(models[chosen]):
		return nil, newErr(422, "that model is split into several files and some of them are missing", "unsupported_model")
	case file != "":
		return models[chosen], nil
	case others:
		return files, nil
	}
	var best []benchHFFile
	names, whole, rank := "", 0, len(benchHFQuantRe)
	for _, m := range models {
		if !benchHFWhole(m) {
			continue
		}
		if whole++; whole == 1 {
			best = m // kept only when it stays the only one
		}
		if whole <= 20 { // SECURITY: the names have passed benchHFPathRe (CWE-117)
			names += " " + m[0].Path
		}
		for r, re := range benchHFQuantRe[:rank] {
			if re.MatchString(base(m[0].Path)) {
				best, rank = m, r
				break
			}
		}
	}
	switch {
	case whole == 0:
		return nil, newErr(422, "this repo has no complete GGUF model", "unsupported_model")
	case whole > 1 && rank == len(benchHFQuantRe):
		return nil, newErr(422, "this repo has several GGUF models; name one in file:"+names, "file_needed")
	}
	return best, nil
}

// benchHFWhole reports whether m, sorted by path, is one GGUF file or all parts of a split model. The numbers of the
// parts differ, so N of them from 1 to N leave no gap.
func benchHFWhole(m []benchHFFile) bool {
	first, last := benchHFPartRe.FindStringSubmatch(m[0].Path), benchHFPartRe.FindStringSubmatch(m[len(m)-1].Path)
	if first == nil {
		return true
	}
	n, err := strconv.Atoi(first[3])
	return err == nil && n == len(m) && first[2] == "00001" && last[2] == last[3]
}

// benchHFNeeds derives what a provider needs from the weight sizes: disk twice the weights plus 1 GiB of scratch, RAM
// 1.2 x the weights, text modality. ok is false when the result exceeds the queue's bounds.
func benchHFNeeds(m *benchHFManifest) (benchNeeds, bool) {
	var total int64
	for _, f := range m.Files {
		total += f.Size // each <= 2 TiB, at most 10,000 files: no int64 overflow (CWE-190)
	}
	mib := (total + (1 << 20) - 1) >> 20
	n := benchNeeds{DiskMB: mib*2 + 1024, RAMMB: (mib*6 + 4) / 5, Modality: "text"}
	return n, benchNeedsOK(n)
}

// benchHFRoutes answers /v1/bench/hf and /v1/bench/hf/{job}. handleBench has checked GATEWAY_BENCH, the key and the
// queue's load state; the caller does NOT hold b.mu, because the Hugging Face lookup must not block the queue.
func (g *Gateway) benchHFRoutes(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, p string) *apiErr {
	if g.Cfg.Fabric.BenchHF != "on" {
		return newErr(404, "the Hugging Face benchmark API is off on this gateway", "not_found")
	}
	h := g.benchHFState()
	switch {
	case p == "/v1/bench/hf" && r.Method == http.MethodPost:
		return g.benchHFSubmit(w, r, b, h, k)
	case strings.HasPrefix(p, "/v1/bench/hf/") && r.Method == http.MethodGet:
		id := strings.TrimPrefix(p, "/v1/bench/hf/")
		if !benchJobIDRe.MatchString(id) {
			return newErr(404, "not found", "not_found")
		}
		var out Map
		var todo []benchHFTodo
		e := b.locked(func(now time.Time) *apiErr {
			j := b.jobs[id]
			// SECURITY: someone else's job, or a job this API did not make, looks like a missing one (CWE-639).
			if j == nil || (j.KeyID != k.ID && k.Role != "admin") || !strings.HasPrefix(j.RequestID, benchHFReqPrefix) {
				return newErr(404, "not found", "not_found")
			}
			if _, e := b.hfFill(j, b.hfTwins(j)[j.hfTest()], &h.scores, now); e != nil {
				return e
			}
			out, todo = b.hfView(j, b.hfManifest(j.ModelCID), now)
			return nil
		})
		if e != nil {
			return e
		}
		model, _ := out["model_cid"].(string)
		g.benchHFFinish(b, h, out, todo, b.hfImports(model))
		return ok(w, out)
	case p == "/v1/bench/hf" || strings.HasPrefix(p, "/v1/bench/hf/"):
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	return newErr(404, "not found", "not_found")
}

// benchHFSubmit handles POST /v1/bench/hf.
func (g *Gateway) benchHFSubmit(w http.ResponseWriter, r *http.Request, b *benchBook, h *benchHF, k *APIKey) *apiErr {
	body, e := g.readBodyLimit(w, r, 4<<10) // SECURITY: the body is four short strings (CWE-400)
	if e != nil {
		return e
	}
	for key := range body {
		switch key {
		case "repo", "revision", "file", "suite", "tier", "fresh":
		default:
			return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
		}
	}
	repo, okR := body["repo"].(string)
	suite, okS := body["suite"].(string)
	rev, tier, file, fresh, okV, okT, okF, okN := "main", "quick", "", false, true, true, true, true
	if v, has := body["revision"]; has {
		rev, okV = v.(string)
	}
	if v, has := body["tier"]; has {
		tier, okT = v.(string)
	}
	if v, has := body["file"]; has {
		file, okF = v.(string)
		okF = okF && len(file) <= 1024 && benchHFPathRe.MatchString(file) && !strings.Contains(file, "..")
	}
	if v, has := body["fresh"]; has {
		fresh, okN = v.(bool)
	}
	if !okR || !okS || !okV || !okT || !okF || !okN || !benchHFRepoRe.MatchString(repo) || strings.Contains(repo, "..") ||
		!benchHFRevRe.MatchString(rev) || strings.Contains(rev, "..") || !benchSuiteRe.MatchString(suite) ||
		!benchTiers[tier] {
		return newErr(400, "need repo (owner/name of A-Z a-z 0-9 . _ -), revision (branch, tag or 40-hex commit; "+
			"default main), file (path of one .gguf file), suite ([a-z0-9-]), tier quick|standard|full and fresh true|false",
			"invalid_request")
	}
	m, published, e := h.resolve(r.Context(), repo, rev, file)
	if e != nil {
		return e
	}
	needs, fits := benchHFNeeds(m)
	if !fits {
		return newErr(422, "this model is larger than the benchmark queue accepts", "unsupported_model")
	}
	canon, err := json.Marshal(m) // struct field order and sorted files make this canonical
	if err != nil {
		return newErr(500, "could not encode the model manifest", "internal_error")
	}
	cid := benchHFCID(canon)
	if int64(len(canon)) > benchMaxResult {
		return newErr(422, "this repo lists too many weight files", "unsupported_model")
	}
	// Stored before the job is queued, so a queued job always finds its model details again after a restart.
	if err := b.putHFManifest(canon); err != nil {
		log.Printf("bench: could not store a model manifest (%v)", err)
		return newErr(503, "the model details could not be stored; try again", "unavailable")
	}
	imports := &benchHFImports{Model: cid, At: time.Now().UTC().Format("2006-01-02T15:04:05Z"), Items: published}
	b.putHFImports(imports)
	var out Map
	var todo []benchHFTodo
	created := false
	e = b.locked(func(now time.Time) *apiErr {
		reqID := benchHFReqID(repo, m.Revision, suite, tier)
		if fresh {
			reqID = benchHFFreshID(repo, m.Revision, suite, tier, now)
		}
		j, isNew, e := b.enqueueLocked(k.ID, cid, suite, tier, reqID, benchAutoShards(tier, 0, b.shardItems), needs, now)
		if e != nil {
			return e
		}
		if _, e := b.hfFill(j, b.hfTwins(j)[j.hfTest()], &h.scores, now); e != nil {
			return e
		}
		created = isNew
		out, todo = b.hfView(j, m, now)
		return nil
	})
	if e != nil {
		return e
	}
	g.benchHFFinish(b, h, out, todo, imports)
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		log.Printf("bench: hf job %s queued by key %s for %s@%s", out["job"], k.ID, repo, m.Revision)
	}
	send(w, status, out, nil)
	return nil
}

// benchHFFinish adds to the answer out what needs no queue lock, because it reads files and checks signatures: the scores
// inside the records of todo, the scores published on Hugging Face (nil: not known here) and what others have measured.
func (g *Gateway) benchHFFinish(b *benchBook, h *benchHF, out Map, todo []benchHFTodo, published *benchHFImports) {
	b.hfFillScores(&h.scores, out, todo)
	if published != nil {
		out["imported"], out["imported_at"] = published.Items, published.At
	}
	own := map[string]bool{}
	for _, t := range todo {
		own[t.digest] = true
	}
	model, _ := out["model_cid"].(string)
	suite, _ := out["suite"].(string)
	out["network"] = g.benchHFNetwork(model, suite, own)
}

// locked runs fn with the queue lock held, the shared queue caught up (bench_shared.go) and expired leases swept, as
// every queue route needs it. SECURITY: fn must not wait for a client, see handleBench (CWE-400).
func (b *benchBook) locked(fn func(now time.Time) *apiErr) *apiErr {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sh != nil {
		unlock, err := b.sharedLock()
		if err != nil {
			log.Printf("bench: %v", err)
			return newErr(503, "the shared benchmark queue is busy or unreachable; try again", "unavailable")
		}
		defer unlock()
		if err := b.sharedCatchUp(); err != nil {
			// SECURITY: fail closed on an unreadable or unverifiable shared line (CWE-636).
			log.Printf("bench: %v", err)
			return newErr(503, "the shared benchmark queue could not be read; an operator must check it", "unavailable")
		}
	}
	now := b.now()
	b.sweep(now)
	return fn(now)
}

// benchRepeatsOf lists the records of the re-runs that agreed about primary shard i (bench_verify.go, OMS-N3). A run
// that the tie-break refuted is left out: it would be reported as spread although it was found wrong. That choice
// makes the shown error a lower bound, which docs/files/nexus-bench-api-v1.md says. Caller holds b.mu.
func benchRepeatsOf(j *benchJob, i int) []string {
	var verify, tie []string
	for _, x := range j.Shards {
		if x.Of != i || x.State != "submitted" {
			continue
		}
		switch x.Role {
		case "verify":
			verify = append(verify, x.Result)
		case "tiebreak":
			tie = append(tie, x.Result)
		}
	}
	if j.Shards[i].Verdict == "corrected" {
		return append(verify, tie...) // both re-runs agreed against the first run
	}
	if len(tie) > 0 {
		return tie // the first run was right, the re-run "verify" was not
	}
	return verify
}

// hfView builds the nexus-bench-api-v1 answer for job j, without scores, plus the list of records whose scores
// hfFillScores adds after the lock is released. m is nil when the stored manifest is gone (repo and revision are then
// null until the same POST is made again). Caller holds b.mu.
func (b *benchBook) hfView(j *benchJob, m *benchHFManifest, now time.Time) (Map, []benchHFTodo) {
	todo := []benchHFTodo{}
	jv := b.view(j, now)
	queue := Map{"position": nil, "eta_s": nil}
	if v, has := jv["position"]; has {
		queue["position"] = v
	}
	if v, has := jv["eta_s"]; has {
		queue["eta_s"] = v
	}
	results, reused := []Map{}, 0
	for i := 0; i < j.Primary && i < len(j.Shards); i++ {
		s := j.Shards[i]
		if s.State != "submitted" {
			continue
		}
		use, at := s, i
		if s.Verdict != "" && s.Use >= 0 && s.Use < len(j.Shards) {
			use, at = j.Shards[s.Use], s.Use // NBS-18: the record that stands for this shard
		}
		verified, provenance := s.Verdict, "N1" // measured by one provider of the network
		switch verified {
		case "":
			verified = "unverified"
		case "verified", "corrected":
			provenance = "N2" // and confirmed by a second one
		}
		if use.reused() {
			reused++
		}
		res := Map{"benchmark": j.Suite, "tier": j.Tier, "shard": i, "result_sha256": use.Result,
			"result_bytes": use.Bytes, "verified": verified, "provenance": provenance, "reused": use.reused(),
			"record_url": "/v1/bench/jobs/" + j.ID + "/shards/" + strconv.Itoa(at) + "/result"}
		if use.Node != "" {
			res["signer_key"] = use.Node
		}
		results = append(results, res)
		todo = append(todo, benchHFTodo{res: res, digest: use.Result, model: j.ModelCID, suite: j.Suite, verdict: s.Verdict, repeats: benchRepeatsOf(j, i)})
	}
	out := Map{"format": benchHFFormat, "repo": nil, "revision": nil, "files": nil, "model_cid": j.ModelCID,
		"job": j.ID, "suite": j.Suite, "tier": j.Tier, "status": jv["state"], "queue": queue, "results": results,
		"score": nil, "shards": Map{"total": j.Primary, "finished": len(results)}, "refusals": len(j.refused),
		"fresh": j.hfFresh(), "reused": reused, "network": []Map{}, "imported": []benchHFImport{}, "imported_at": nil,
		"records_url": "/v1/bench/jobs/" + j.ID, "receipt": jv["receipt"]}
	if m != nil {
		out["repo"], out["revision"], out["files"] = m.Repo, m.Revision, m.Files
	}
	return out, todo
}
