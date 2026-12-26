package benchprov

// hf.go -- NBS-41 (nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 8.8): the provider side of the
// Hugging Face benchmark API. A lease made by POST /v1/bench/hf carries `hf` {repo, revision, files[]}; before the
// runner starts, this file checks that object against the lease's model CID, checks the licence, downloads the pinned
// files into <workspace>/model and verifies them. The workspace (provider.go) is deleted afterwards on every path.
//
// Inputs and trust boundaries:
//   - The gateway is untrusted. The model CID is recomputed from `hf` with the canonical manifest of
//     docs/files/nexus-bench-api-v1.md, so a gateway cannot put another model behind a CID; and every file in it must
//     equal the one Hugging Face itself lists at that commit. It cannot leave out a part of a model either: the
//     manifest names all weight files of the repo, or exactly one complete GGUF model (hfOneGGUF).
//   - Hugging Face's answers are untrusted input too: bounded, pattern-checked, and every weight byte is hashed.
//   - The CDN is untrusted: only files with an LFS SHA-256 may come from it.
//
// Outputs: files under <workspace>/model only. Nothing is written elsewhere.
//
// Security controls:
//   - CWE-918 / CWE-601: fixed https base, no URL from any input, redirects only to https hosts on hfRedirectHosts and,
//     on huggingface.co itself, only to the resolve-cache path of the same repo, commit and file.
//   - CWE-345 / CWE-494 / NIST SI-7: SHA-256 (FIPS 180-4) while streaming; a wrong digest or size deletes the file.
//   - CWE-22 / CWE-59: strict path pattern, filepath.IsLocal, and os.Root, which refuses to leave the model folder
//     even through a link; files are created new (O_EXCL), owner-only.
//   - CWE-502 / CWE-829: only .safetensors and .gguf weights plus an exact-name list of small text files; no pickle
//     and no repo code (.py) is ever requested.
//   - CWE-400 / CWE-770: size caps, free disk above the operator's floor, a stall limit, the job's run timeout.
//   - CWE-522 / CWE-532: no token or cookie is sent; signed CDN URLs never reach an error text or a log.
//   - CWE-636: an unknown or missing licence refuses the job.
//
// Not covered (docs/files/hf-provider-lists.md): small files WITHOUT an LFS digest are pinned only by the commit in the
// URL and TLS to huggingface.co; Hugging Face itself could serve other bytes and this code could not tell.
//
// Dependencies: Go standard library and this module's sharepkg (CID encoding).

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed" // the licence registry copy
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	hfBase        = "https://huggingface.co" // SECURITY: fixed host, never from a lease or a flag (CWE-918)
	hfModelDir    = "model"                  // folder inside the workspace
	hfMaxListing  = 4 << 20                  // Hugging Face listing answer (same cap as the gateway)
	hfMaxFiles    = 10_000                   // weight files in a lease and files in a listing (same as the gateway)
	hfMaxWeight   = int64(2) << 40           // one weight file (same as the gateway)
	hfMaxSmall    = int64(64) << 20          // one config or tokenizer file
	hfMaxSmallAll = int64(256) << 20         // all of them together
	hfMaxHops     = 4                        // redirects per file
	hfStall       = 60 * time.Second         // longest wait without a single new byte
	hfMaxWait     = 5 * time.Minute          // longest pause after "too many requests" (Hugging Face counts per 5 minutes)
	hfWaits       = 2                        // pauses per request
)

// hfRedirectHosts are the only hosts a download may be redirected to. Every entry is explained in
// docs/files/hf-provider-lists.md. Compared with url.URL.Host, so a port is never accepted either.
var hfRedirectHosts = []string{
	"huggingface.co", // same host: small files answer 307 to /api/resolve-cache/...
	// The download servers in Hugging Face's own list, https://huggingface.co/.well-known/meta.json (2026-12-26).
	// SECURITY: only names under hf.co. The list also has two Amazon S3 hosts, where anybody can store files (CWE-918).
	"aws.cdn.hf.co", "us.aws.cdn.hf.co", "us-east-1.aws.cdn.hf.co", "us-west-2.aws.cdn.hf.co",
	"eu-west-3.aws.cdn.hf.co", "ap-southeast-1.aws.cdn.hf.co",
	"us.gcp.cdn.hf.co", "us-east1.us.gcp.cdn.hf.co", "us-central1.us.gcp.cdn.hf.co", "us-west4.us.gcp.cdn.hf.co",
	"europe-west4.us.gcp.cdn.hf.co", "asia-southeast1.us.gcp.cdn.hf.co",
	"cdn-lfs.hf.co", "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co",
}

// hfSmallFiles are the exact base names of non-weight files that are fetched when the repo has them (JSON or text
// only; no code, no binary formats). Reasons per entry: docs/files/hf-provider-lists.md.
var hfSmallFiles = map[string]bool{
	"config.json": true, "generation_config.json": true, "model.safetensors.index.json": true,
	"tokenizer.json": true, "tokenizer_config.json": true, "special_tokens_map.json": true, "added_tokens.json": true,
	"vocab.json": true, "vocab.txt": true, "merges.txt": true, "chat_template.json": true, "chat_template.jinja": true,
	"preprocessor_config.json": true, "processor_config.json": true,
}

var (
	// Same patterns as the gateway (bench_hf.go), so both sides accept exactly the same manifests (CWE-20, CWE-22).
	hfRepoRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	hfCommitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hfPathRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}(/[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}){0,7}$`)
	hfHostRe   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$`)
	hfPartRe   = regexp.MustCompile(`^(.*)-([0-9]{5})-of-([0-9]{5})\.(?i:gguf)$`)
	hfResetRe  = regexp.MustCompile(`;t=([0-9]{1,6})$`) // RateLimit: "api";r=0;t=55
)

// hfLicences is a byte-identical copy of nexus-engine registry/unx-license-flags.json (UNX-DOC-03), the list
// nexus-share licence.rs uses. A unit test pins its SHA-256.
//
//go:embed data/unx-license-flags.json
var hfLicences []byte

// HFFile is one pinned weight file. Field order is the canonical manifest order.
type HFFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// HFModel is the lease's `hf` object and, encoded as JSON, the canonical manifest whose CID is the model id. Field
// order is the canonical order: do not reorder or add fields (docs/files/nexus-bench-api-v1.md).
type HFModel struct {
	Repo     string   `json:"repo"`
	Revision string   `json:"revision"`
	Files    []HFFile `json:"files"`
}

// hfRefusal is a fixed error text that is safe to log: it never holds a URL, a digest from the network or a path.
type hfRefusal string

func (e hfRefusal) Error() string { return string(e) }

// hfNever is an hfRefusal about the model itself (licence, access, file list at a pinned commit): asking this host
// again cannot change it, so the provider tells the gateway not to offer the job to it again (provider.go refuse).
type hfNever string

func (e hfNever) Error() string { return string(e) }

// hfPathOK reports whether p may be created below the model folder on this OS.
func hfPathOK(p string) bool {
	// SECURITY: pattern first, then the OS's own rule (reserved names such as NUL on Windows), then no segment that
	// Windows would silently rename (trailing dot) (CWE-22).
	if !hfPathRe.MatchString(p) || strings.Contains(p, "..") || !filepath.IsLocal(filepath.FromSlash(p)) {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if strings.HasSuffix(s, ".") {
			return false
		}
	}
	return true
}

// hfOneGGUF reports whether files, sorted by path, are one GGUF model and nothing else: a single file, or all parts of a
// model that was split over several (<name>-00001-of-00003.gguf ...). Repos often hold the same model in many sizes; the
// lease then names the one to run, and the others need not be downloaded. The gateway has the same rule (benchHFPick).
func hfOneGGUF(files []HFFile) bool {
	first := path.Base(strings.ToLower(files[0].Path))
	if strings.HasSuffix(first, ".gguf") && (strings.Contains(first, "mmproj") || strings.Contains(first, "imatrix")) {
		return false // the picture reader of a vision model, or statistics: neither answers anything by itself
	}
	split := hfPartRe.FindStringSubmatch(files[0].Path)
	if split == nil {
		return len(files) == 1 && strings.HasSuffix(first, ".gguf")
	}
	if n, err := strconv.Atoi(split[3]); err != nil || n != len(files) {
		return false
	}
	for i, f := range files {
		// SECURITY: number by number, so no part can be missing or stand for another one (CWE-345).
		if p := hfPartRe.FindStringSubmatch(f.Path); p == nil || p[1] != split[1] || p[3] != split[3] ||
			p[2] != fmt.Sprintf("%05d", i+1) {
			return false
		}
	}
	return true
}

func hfIsWeight(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, ".safetensors") || strings.HasSuffix(l, ".gguf")
}

// check validates the manifest and binds it to the lease's model CID. It needs no network.
//
// Errors: hfRefusal; "the model manifest does not match the lease's model CID" is the swapped-model case.
func (m *HFModel) check(modelCID string) error {
	if !hfRepoRe.MatchString(m.Repo) || strings.Contains(m.Repo, "..") || !hfCommitRe.MatchString(m.Revision) {
		return hfRefusal("the lease's Hugging Face repo or commit is malformed") // SECURITY: a branch name fails here
	}
	if len(m.Files) == 0 || len(m.Files) > hfMaxFiles {
		return hfRefusal("the lease lists no weight files, or too many")
	}
	seen := map[string]bool{}
	for i, f := range m.Files {
		switch {
		case !hfPathOK(f.Path):
			return hfRefusal("the lease names an unsafe file path")
		case !hfIsWeight(f.Path): // SECURITY: pickle, code and anything else never reaches the download (CWE-502)
			return hfRefusal("the lease names a file that is not .safetensors or .gguf")
		case !tokenRe.MatchString(f.SHA256) || f.Size < 1 || f.Size > hfMaxWeight:
			return hfRefusal("the lease names a file without a valid SHA-256 or size")
		case i > 0 && m.Files[i-1].Path >= f.Path:
			return hfRefusal("the lease's file list is not sorted or repeats a file")
		case seen[strings.ToLower(f.Path)]: // two names, one file on Windows and macOS
			return hfRefusal("the lease names two files that differ only in letter case")
		}
		seen[strings.ToLower(f.Path)] = true
	}
	canon, err := json.Marshal(m)
	if err != nil {
		return hfRefusal("the model manifest cannot be encoded")
	}
	// SECURITY: the CID is the model's identity in the queue and in the result record; a gateway that lists other
	// files, another commit or another repo for it is refused (CWE-345).
	if sharepkg.CIDOf(canon) != modelCID {
		return hfRefusal("the model manifest does not match the lease's model CID")
	}
	return nil
}

// hfLicenceOK applies the project's existing redistribution rule (nexus-engine crates/nexus-share/src/licence.rs,
// CSH-22): a licence listed in the registry is accepted unless it carries `unknown` or `no-host`. id may be a registry
// id or an SPDX id, in any letter case.
//
// Security: fails closed (CWE-636). The licence is the publisher's claim, not a legal check.
func hfLicenceOK(id string) bool {
	var reg struct {
		Licenses []struct {
			ID    string   `json:"id"`
			SPDX  string   `json:"spdx"`
			Flags []string `json:"flags"`
		} `json:"licenses"`
	}
	id = strings.TrimSpace(id)
	if id == "" || json.Unmarshal(hfLicences, &reg) != nil {
		return false
	}
	for _, l := range reg.Licenses {
		if !strings.EqualFold(id, l.ID) && !strings.EqualFold(id, l.SPDX) {
			continue
		}
		for _, f := range l.Flags {
			if f == "unknown" || f == "no-host" {
				return false
			}
		}
		return true
	}
	return false
}

// hfClient downloads from one base. Production uses newHFClient; tests (same package) point it at httptest servers.
type hfClient struct {
	base  string
	hosts map[string]bool // allowed url.URL.Host values, the base's host included
	tr    http.RoundTripper
	stall time.Duration
	pause func(time.Duration) <-chan time.Time // time.After; tests don't wait
}

func newHFClient() *hfClient {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// SECURITY: normal certificate checks, TLS 1.2 or newer (NIST SC-8, SP 800-52r2).
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.DisableCompression = true // the signed size and digest are those of the plain bytes
	h := &hfClient{base: hfBase, hosts: map[string]bool{}, tr: tr, stall: hfStall, pause: time.After}
	for _, n := range hfRedirectHosts {
		h.hosts[n] = true
	}
	return h
}

// hfWant is one file to fetch.
type hfWant struct {
	path   string
	sha256 string // "" = Hugging Face gives no digest: only huggingface.co itself may serve it
	size   int64
}

// redirectRule returns the CheckRedirect function for one file. want nil refuses every redirect (the listing).
func (h *hfClient) redirectRule(m *HFModel, want *hfWant) func(*http.Request, []*http.Request) error {
	baseHost := strings.TrimPrefix(h.base, "https://")
	return func(req *http.Request, via []*http.Request) error {
		u := req.URL
		switch {
		case want == nil:
			return hfRefusal("Hugging Face redirected the model listing; refused")
		case len(via) > hfMaxHops:
			return hfRefusal("too many redirects")
		case u.Scheme != "https" || u.User != nil: // SECURITY: never down to http (CWE-319)
			return hfRefusal("redirect to a non-https address refused")
		case !h.hosts[u.Host]: // SECURITY: reviewed hosts only (CWE-918, CWE-601)
			n := "with an unusual name"
			if hfHostRe.MatchString(u.Host) { // SECURITY: the name is safe to log (CWE-117); path and query are not logged
				n = u.Host
			}
			return hfRefusal("redirect to host " + n + " refused: it is not on the reviewed list")
		case u.Host == baseHost:
			// SECURITY: a redirect on huggingface.co (a renamed repo, a branch, a login page) must stay on this exact
			// repo, commit and file.
			if u.Path != "/api/resolve-cache/models/"+m.Repo+"/"+m.Revision+"/"+want.path {
				return hfRefusal("Hugging Face redirected to another path; refused")
			}
		case want.sha256 == "":
			return hfRefusal("a file without a digest was redirected off huggingface.co; refused")
		}
		return nil
	}
}

// stallReader restarts a timer on every read that returns bytes; the timer cancels the request.
type stallReader struct {
	r io.Reader
	t *time.Timer
	d time.Duration
}

func (s *stallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.t.Reset(s.d)
	}
	return n, err
}

// get is try, but after "too many requests" (HTTP 429) it pauses and asks again, at most hfWaits times. Hugging Face
// counts per address, so a provider that shares its address (an office, a cloud network) meets this limit without
// having done much itself; giving the shard back at once would only move the same request to the next claim. The lease
// stays alive meanwhile, and ctx ends the pause when the lease is lost, the job runs out of time or p2pbench stops.
func (h *hfClient) get(ctx context.Context, rawURL string, rule func(*http.Request, []*http.Request) error,
	use func(*http.Response, io.Reader) error) error {
	for n := 0; ; n++ {
		wait, err := h.try(ctx, rawURL, rule, use)
		if wait == 0 || n == hfWaits {
			return err
		}
		select {
		case <-ctx.Done():
			return hfRefusal("download stopped (cancelled, lease lost or out of time)")
		case <-h.pause(wait):
		}
	}
}

// hfReset reads how long to pause from a 429 answer: Retry-After in seconds, else the reset time in RateLimit, else one
// minute. SECURITY: the server's figure is kept between 1 second and hfMaxWait (CWE-400).
func hfReset(hd http.Header) time.Duration {
	v := hd.Get("Retry-After")
	if m := hfResetRe.FindStringSubmatch(hd.Get("RateLimit")); v == "" && m != nil {
		v = m[1]
	}
	s, err := strconv.ParseInt(v, 10, 32)
	if err != nil || s < 0 {
		return time.Minute
	}
	return min(time.Duration(s+1)*time.Second, hfMaxWait) // one second more: the window must really be over
}

// try requests rawURL once and passes the body to use. The request ends when ctx ends or when no byte arrives for
// h.stall. wait is above zero only for HTTP 429: how long to pause before asking again.
// SECURITY: no Authorization header, no cookie jar; every error text is fixed, so no signed URL is logged (CWE-532).
func (h *hfClient) try(ctx context.Context, rawURL string, rule func(*http.Request, []*http.Request) error,
	use func(*http.Response, io.Reader) error) (wait time.Duration, err error) {
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var once sync.Once
	stalled := make(chan struct{})
	t := time.AfterFunc(h.stall, func() { once.Do(func() { close(stalled) }); cancel() })
	defer t.Stop()
	fail := func(def string) error {
		if ctx.Err() != nil {
			return hfRefusal("download stopped (cancelled, lease lost or out of time)")
		}
		select {
		case <-stalled:
			return hfRefusal("download stalled; stopped")
		default:
			return hfRefusal(def)
		}
	}
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, hfRefusal("cannot build the Hugging Face request")
	}
	req.Header.Set("User-Agent", "p2pbench/1") // generic name, no personal data
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := (&http.Client{Transport: h.tr, CheckRedirect: rule}).Do(req)
	if err != nil {
		var r hfRefusal
		if errors.As(err, &r) {
			return 0, r
		}
		return 0, fail("Hugging Face could not be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusTooManyRequests {
			wait = hfReset(resp.Header)
		}
		return wait, hfRefusal(fmt.Sprintf("Hugging Face answered HTTP %d", resp.StatusCode))
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && ce != "identity" {
		return 0, hfRefusal("Hugging Face sent an encoded body; refused")
	}
	if err := use(resp, &stallReader{r: resp.Body, t: t, d: h.stall}); err != nil {
		var r hfRefusal
		if errors.As(err, &r) {
			return 0, r
		}
		return 0, fail("download failed (network or disk)")
	}
	return 0, nil
}

func (h *hfClient) repoURL(prefix, repo string) string {
	owner, name, _ := strings.Cut(repo, "/")
	return h.base + prefix + url.PathEscape(owner) + "/" + url.PathEscape(name)
}

// listing reads the repo's file list at the pinned commit, applies the access and licence rules, checks the lease's weight
// files against the ones listed there, and returns everything to download (small files first, so a refusal there costs no
// weight traffic).
func (h *hfClient) listing(ctx context.Context, m *HFModel) ([]hfWant, error) {
	var a struct {
		ID       string          `json:"id"`
		SHA      string          `json:"sha"`
		Private  bool            `json:"private"`
		Disabled bool            `json:"disabled"`
		Gated    json.RawMessage `json:"gated"`
		CardData struct {
			License     json.RawMessage `json:"license"`
			LicenseName json.RawMessage `json:"license_name"`
		} `json:"cardData"`
		Siblings []struct {
			Name string `json:"rfilename"`
			Size int64  `json:"size"`
			LFS  *struct {
				SHA256 string `json:"sha256"`
				Size   int64  `json:"size"`
			} `json:"lfs"`
		} `json:"siblings"`
	}
	err := h.get(ctx, h.repoURL("/"+"api/models/", m.Repo)+"/revision/"+m.Revision+"?blobs=true",
		h.redirectRule(m, nil), func(_ *http.Response, r io.Reader) error {
			raw, err := io.ReadAll(io.LimitReader(r, hfMaxListing+1)) // SECURITY: bounded (CWE-400)
			if err != nil {
				return err
			}
			if len(raw) > hfMaxListing || json.Unmarshal(raw, &a) != nil {
				return hfRefusal("the Hugging Face listing is too large or not valid JSON")
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(a.ID, m.Repo) || a.SHA != m.Revision || len(a.Siblings) > hfMaxFiles {
		return nil, hfRefusal("the Hugging Face listing does not match the lease")
	}
	// SECURITY: only an explicit "gated": false is open (CWE-636).
	if string(a.Gated) != "false" || a.Private || a.Disabled {
		return nil, hfNever("the model is gated, private or disabled on Hugging Face")
	}
	var lic, name string
	_ = json.Unmarshal(a.CardData.License, &lic) // a list or another type leaves "" and is refused below
	_ = json.Unmarshal(a.CardData.LicenseName, &name)
	if strings.EqualFold(strings.TrimSpace(lic), "other") {
		lic = name // Hugging Face's form for licences without an id: license: other + license_name
	}
	if strings.TrimSpace(lic) == "" {
		return nil, hfNever("the model card names no licence")
	}
	if !hfLicenceOK(lic) {
		return nil, hfNever("the model's licence is not on the accepted list")
	}
	leased, one := make(map[string]HFFile, len(m.Files)), hfOneGGUF(m.Files)
	for _, f := range m.Files {
		leased[f.Path] = f
	}
	var small, weights []hfWant
	var smallSum int64
	seen := map[string]bool{}
	for _, s := range a.Siblings {
		weight := hfIsWeight(s.Name)
		if !weight && !hfSmallFiles[path.Base(s.Name)] {
			continue // SECURITY: everything not on the lists is never requested (pickle, .py, images, ...)
		}
		if !hfPathOK(s.Name) || seen[strings.ToLower(s.Name)] {
			return nil, hfNever("the Hugging Face listing has an unsafe or repeated file name")
		}
		seen[strings.ToLower(s.Name)] = true
		w := hfWant{path: s.Name, size: s.Size}
		if s.LFS != nil {
			if !tokenRe.MatchString(s.LFS.SHA256) || s.LFS.Size != s.Size {
				return nil, hfNever("the Hugging Face listing has a malformed digest")
			}
			w.sha256 = s.LFS.SHA256
		}
		if weight {
			f, has := leased[s.Name]
			if !has && one {
				continue // another size of the same model
			}
			// SECURITY: the lease must agree with Hugging Face file by file (CWE-345).
			if f != (HFFile{Path: s.Name, SHA256: w.sha256, Size: s.Size}) {
				return nil, hfNever("the lease's weight files differ from the ones Hugging Face lists at this commit")
			}
			weights = append(weights, w)
			continue
		}
		if s.Size < 0 || s.Size > hfMaxSmall {
			return nil, hfNever("a config or tokenizer file is too large")
		}
		smallSum += s.Size
		small = append(small, w)
	}
	if len(weights) != len(m.Files) {
		return nil, hfNever("the lease's weight files differ from the ones Hugging Face lists at this commit")
	}
	if smallSum > hfMaxSmallAll {
		return nil, hfNever("the config and tokenizer files are too large together")
	}
	sort.Slice(small, func(i, j int) bool { return small[i].path < small[j].path })
	sort.Slice(weights, func(i, j int) bool { return weights[i].path < weights[j].path })
	return append(small, weights...), nil
}

// file streams one file to root/<path>, hashing on the way, and deletes it again unless every check passed.
func (h *hfClient) file(ctx context.Context, root *os.Root, m *HFModel, w hfWant) error {
	segs := strings.Split(w.path, "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	// The commit is part of the URL; there is no code path that asks for a branch.
	u := h.repoURL("/", m.Repo) + "/resolve/" + m.Revision + "/" + strings.Join(segs, "/")
	return h.get(ctx, u, h.redirectRule(m, &w), func(resp *http.Response, r io.Reader) (err error) {
		if resp.ContentLength >= 0 && resp.ContentLength != w.size {
			return hfRefusal("a file's size differs from the signed size; refused")
		}
		p := filepath.FromSlash(w.path)
		if err := root.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return hfRefusal("cannot create a folder for the model")
		}
		// SECURITY: os.Root never leaves the model folder, O_EXCL never writes through an existing name (CWE-59).
		f, err := root.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return hfRefusal("cannot create a model file")
		}
		defer func() {
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				_ = root.Remove(p) // SECURITY: unverified bytes never stay (CWE-459, CWE-494)
			}
		}()
		sum := sha256.New()
		// SECURITY: at most one byte over the signed size is ever read (CWE-400).
		n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(r, w.size+1))
		if err != nil {
			return err
		}
		if n != w.size {
			return hfRefusal("a file's size differs from the signed size; deleted")
		}
		if w.sha256 != "" && hex.EncodeToString(sum.Sum(nil)) != w.sha256 {
			return hfRefusal("a file's SHA-256 differs from the signed digest; deleted")
		}
		return nil
	})
}

// fetchHF downloads and verifies the lease's Hugging Face model into <ws>/model and returns that folder.
//
// Preconditions: l.HF passed check(l.ModelCID); ws is this job's fresh 0700 workspace, deleted by the caller on every
// path. ctx ends on a signal, a lost lease or the run timeout. Errors are hfRefusal texts, safe to log.
func (c *Config) fetchHF(ctx context.Context, ws string, l *Lease) (string, error) {
	h := c.hf
	if h == nil {
		h = newHFClient()
	}
	wants, err := h.listing(ctx, l.HF)
	if err != nil {
		return "", err
	}
	var total, noDigest int64
	for _, w := range wants {
		total += w.size // at most 10,000 files of at most 2 TiB: no overflow (CWE-190)
		if w.sha256 == "" {
			noDigest++
		}
	}
	// SECURITY: the real sizes, not the lease's stated need, must fit above the operator's floor (CWE-400).
	fits := func(need int64) bool {
		disk, _ := c.caps()
		return need <= disk*mib
	}
	if !fits(total) {
		return "", hfRefusal("not enough free disk above the floor for this model")
	}
	dir := filepath.Join(ws, hfModelDir)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", hfRefusal("cannot create the model folder")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", hfRefusal("cannot open the model folder")
	}
	defer root.Close()
	left := total
	for _, w := range wants {
		if !fits(left) { // other programs may have filled the disk since the last file
			return "", hfRefusal("not enough free disk above the floor for this model")
		}
		if err := h.file(ctx, root, l.HF, w); err != nil {
			return "", err
		}
		left -= w.size
	}
	c.logf("bench: job %s model verified: %d files, %d bytes; %d small files pinned by commit only", l.Job,
		len(wants), total, noDigest)
	return dir, nil
}
