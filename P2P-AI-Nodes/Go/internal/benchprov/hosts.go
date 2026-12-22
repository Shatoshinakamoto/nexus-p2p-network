package benchprov

// hosts.go — send and fetch providers' own scores (NBS-52, docs/features/host-score-sources.md).
//
// A host score source is any server with the routes under /v1/bench/hosts. It keeps signed host cards and result
// records and gives no verdict; nobody has to use a particular one, and several can be asked at once. HostPush sends an
// owner's records to sources, HostPull collects what sources know, HostSource.Keys reads a source's signed list of
// admitted keys.
//
// Inputs / trust boundary: the owner's files, and answers of sources (UNTRUSTED). Outputs: verified record texts,
// counts and fixed words.
//
// Security controls:
//   - CWE-347/345, NIST SI-7: every record is verified here before it is sent and after it was fetched, and has to be
//     about the model that was asked for; a list of admitted keys counts only with the pinned key's signature.
//   - CWE-319: https only (http to loopback); CWE-601: redirects are not followed.
//   - CWE-400/835: bounded files, requests, answers, pages and waits; the page mark has to move forward.
//   - CWE-200: a bundle's node id, model tag and proof stay here; only the card and the results are sent.
//   - CWE-117/209: what a source answers is printed only when it is a short lowercase word.
//
// Dependencies: Go standard library, sharepkg.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	hostsPath       = "/v1/bench/hosts"
	hostsKeysDomain = "NEXUS-BENCH-HOST-KEYS-V1\n"
	hostsMaxBody    = 1 << 20  // of a request, as the source takes it
	hostsMaxAnswer  = 16 << 20 // a page holds at most 4 MiB of records, longer once quoted
	hostsMaxPull    = 256 << 20
	hostsMaxPages   = 2000
	hostsMaxModels  = 100_000
	hostsMaxWaits   = 30 // times one source may ask to come back later during one push, pull or key list
	hostsMaxKeys    = 1000
	hostsKeysAge    = 15 * time.Minute
)

var (
	hostsWordRe = regexp.MustCompile(`^[a-z][a-z_]{0,39}$`)
	hostsHexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostsCIDRe  = regexp.MustCompile(`^(b[a-z2-7]{20,120}|Qm[1-9A-HJ-NP-Za-km-z]{44})$`) // as sharepkg reads model_cid
	hostsIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

// HostSource is one server that keeps host cards and results.
type HostSource struct {
	Base  string // scheme, host and port, as given
	http  *http.Client
	sleep func(context.Context, time.Duration) error // replaced in tests
	waits int
}

// NewHostSource checks the address of a source: https, or http to a loopback address, and nothing after the port.
func NewHostSource(raw string) (*HostSource, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("a source must be https://host[:port]")
	}
	ip := net.ParseIP(u.Hostname())
	// SECURITY: nobody on the way may drop a worse result from an answer (CWE-319).
	if u.Scheme != "https" && (u.Scheme != "http" || (u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()))) {
		return nil, errors.New("a source must use https (http only to a loopback address)")
	}
	return &HostSource{Base: strings.TrimSuffix(raw, "/"), sleep: sleepCtx, http: &http.Client{
		Timeout: time.Minute,
		// SECURITY: records go to the address that was given and to no other (CWE-601).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// call sends one request and reads the JSON answer into out. When the source asks for fewer requests it waits as long
// as the source says, at most a minute at a time.
//
// Returns the HTTP status (0 without an answer) and an error with a fixed word: `unreachable`, `answer_too_long`,
// `bad_answer`, `http_<code>`, or the source's own word.
func (s *HostSource) call(ctx context.Context, method, pathAndQuery string, body []byte, out any) (int, error) {
	for {
		req, err := http.NewRequestWithContext(ctx, method, s.Base+pathAndQuery, bytes.NewReader(body))
		if err != nil {
			return 0, errors.New("unreachable")
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := s.http.Do(req)
		if err != nil {
			return 0, errors.New("unreachable")
		}
		// SECURITY: bounded read; one byte more than allowed shows an oversized answer (CWE-400).
		b, err := io.ReadAll(io.LimitReader(res.Body, hostsMaxAnswer+1))
		res.Body.Close()
		if err != nil {
			return 0, errors.New("unreachable")
		}
		if len(b) > hostsMaxAnswer {
			return res.StatusCode, errors.New("answer_too_long")
		}
		if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusCreated {
			if json.Unmarshal(b, out) != nil {
				return res.StatusCode, errors.New("bad_answer")
			}
			return res.StatusCode, nil
		}
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		if after := res.Header.Get("Retry-After"); res.StatusCode == http.StatusTooManyRequests && after != "" && s.waits < hostsMaxWaits {
			s.waits++
			secs, err := strconv.Atoi(after)
			if err != nil || secs < 1 || secs > 60 {
				secs = 60
			}
			if s.sleep(ctx, time.Duration(secs)*time.Second) != nil {
				return 0, errors.New("unreachable")
			}
			continue
		}
		if hostsWordRe.MatchString(e.Error) { // SECURITY: never print other text of a source (CWE-117)
			return res.StatusCode, errors.New(e.Error)
		}
		return res.StatusCode, errors.New("http_" + strconv.Itoa(res.StatusCode))
	}
}

// hostRecord is one verified card or result.
type hostRecord struct {
	cid, text string
	card      *sharepkg.HostCard
	result    *sharepkg.HostResult
}

// of names whose record it is, for which model and on which hardware.
func (r hostRecord) of() [3]string {
	if r.card != nil {
		return [3]string{r.card.NodeKey, r.card.ModelCID, r.card.Hardware}
	}
	return [3]string{r.result.ProducerKey, r.result.ModelCID, r.result.Hardware}
}

// readHostRecord verifies one record text.
func readHostRecord(text []byte, pol sharepkg.Policy) (hostRecord, error) {
	r := hostRecord{cid: sharepkg.CIDOf(text), text: string(text)}
	var head struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(text, &head) != nil {
		return r, errors.New("bad_json")
	}
	var err error
	switch head.Format {
	case sharepkg.BenchHostFormat:
		r.card, err = sharepkg.VerifyHostCard(text, pol)
	case sharepkg.BenchResultFormat:
		r.result, err = sharepkg.VerifyHostResult(text, pol)
	default:
		err = errors.New("bad_format")
	}
	return r, err
}

// hostFiles reads the records behind paths: cards, results and bundles (host-card, own), each verified. The second
// value counts files that hold something else or do not verify.
func hostFiles(paths []string) ([]hostRecord, int, error) {
	files, err := swarmFiles(paths)
	if err != nil {
		return nil, 0, err
	}
	var out []hostRecord
	skipped, seen := 0, map[string]bool{}
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			return nil, 0, errors.New("cannot read a file")
		}
		// SECURITY: bounded read (CWE-400).
		b, err := io.ReadAll(io.LimitReader(f, 2*sharepkg.MaxHostBundleBytes+1))
		f.Close()
		if err != nil {
			return nil, 0, errors.New("cannot read a file")
		}
		texts := [][]byte{bytes.TrimRight(b, "\r\n")}
		if h, err := sharepkg.ParseHostBundle(b); err == nil {
			// SECURITY: the node id, the model tag and the proof of a bundle are not sent (CWE-200).
			texts = [][]byte{[]byte(h.Card)}
			for _, r := range h.Results {
				texts = append(texts, []byte(r))
			}
		}
		bad := false
		for _, t := range texts {
			r, err := readHostRecord(t, sharepkg.Policy{})
			if err != nil {
				bad = true
			} else if !seen[r.cid] {
				seen[r.cid] = true
				out = append(out, r)
			}
		}
		if bad {
			skipped++
		}
	}
	return out, skipped, nil
}

type hostBody struct {
	Card    string   `json:"card,omitempty"`
	Results []string `json:"results,omitempty"`
}

// size is the number of records in a request.
func (h hostBody) size() int {
	if h.Card != "" {
		return 1 + len(h.Results)
	}
	return len(h.Results)
}

// hostBatches packs records into requests a source takes: the newest card of a provider, model and hardware goes first,
// with its results; at most 8 results and 1 MiB each.
func hostBatches(recs []hostRecord) []hostBody {
	type group struct {
		card    *hostRecord
		results []string
	}
	groups := map[[3]string]*group{}
	for i, r := range recs {
		g := groups[r.of()]
		if g == nil {
			g = &group{}
			groups[r.of()] = g
		}
		if r.card == nil {
			g.results = append(g.results, r.text)
		} else if g.card == nil || r.card.IssuedAt > g.card.card.IssuedAt || (r.card.IssuedAt == g.card.card.IssuedAt && r.cid > g.card.cid) {
			g.card = &recs[i]
		}
	}
	order := make([][3]string, 0, len(groups))
	for k := range groups {
		order = append(order, k)
	}
	slices.SortFunc(order, func(a, b [3]string) int { return slices.Compare(a[:], b[:]) })
	var out []hostBody
	for _, k := range order {
		g, h := groups[k], hostBody{}
		if g.card != nil {
			h.Card = g.card.text
		}
		flush := func() {
			if h.size() > 0 {
				out = append(out, h)
			}
			h = hostBody{}
		}
		slices.Sort(g.results)
		for _, t := range g.results {
			next := hostBody{Card: h.Card, Results: append(slices.Clone(h.Results), t)}
			if b, _ := json.Marshal(next); len(next.Results) > sharepkg.MaxHostBundleResults || (len(b) > hostsMaxBody && h.size() > 0) {
				flush()
				next = hostBody{Results: []string{t}}
			}
			h = next
		}
		flush()
	}
	return out
}

// HostPushReport says what one source did with the records; the three counts add up to all of them.
type HostPushReport struct {
	Source  string         `json:"source"`
	Kept    int            `json:"kept"`
	Known   int            `json:"known"`             // it had them, or newer ones
	Refused map[string]int `json:"refused,omitempty"` // records by the source's reason
}

// HostPush verifies the cards, results and bundles behind paths and sends them to every source.
//
// Returns one report per source, in the same order, and how many files hold something that is no verified record.
// SECURITY: see the file header; signing keys are not needed here and never read.
func HostPush(ctx context.Context, sources []*HostSource, paths []string) ([]HostPushReport, int, error) {
	recs, skipped, err := hostFiles(paths)
	if err != nil {
		return nil, 0, err
	}
	batches := hostBatches(recs)
	if len(batches) == 0 {
		return nil, skipped, errors.New("no signed card or result found")
	}
	var out []HostPushReport
	for _, s := range sources {
		rep, over := HostPushReport{Source: s.Base}, ""
		s.waits = 0
		for _, b := range batches {
			s.give(ctx, b, &rep, &over)
		}
		out = append(out, rep)
	}
	return out, skipped, nil
}

// give sends one request and counts its records in rep. When the source finds fault with a request of several records
// (400), each goes alone, so a bad one doesn't keep the others back. over holds the reason why nothing more is sent.
func (s *HostSource) give(ctx context.Context, h hostBody, rep *HostPushReport, over *string) {
	word := *over
	if word == "" {
		var a struct {
			Kept int `json:"kept"`
		}
		b, _ := json.Marshal(h) // strings only: cannot fail
		status, err := s.call(ctx, http.MethodPost, hostsPath, b, &a)
		if err == nil {
			// SECURITY: a source can't report more than it was sent (CWE-20).
			a.Kept = min(max(a.Kept, 0), h.size())
			rep.Kept += a.Kept
			rep.Known += h.size() - a.Kept
			return
		}
		if status == http.StatusBadRequest && h.size() > 1 {
			if h.Card != "" {
				s.give(ctx, hostBody{Card: h.Card}, rep, over)
			}
			for _, t := range h.Results {
				s.give(ctx, hostBody{Results: []string{t}}, rep, over)
			}
			return
		}
		word = err.Error()
		if word == "unreachable" || word == "source_limit" || word == "rate_limited" {
			*over = word // the next request would end the same way
		}
	}
	if rep.Refused == nil {
		rep.Refused = map[string]int{}
	}
	rep.Refused[word] += h.size()
}

// HostPullReport is what one source sent.
type HostPullReport struct {
	Source  string `json:"source"`
	Cards   int    `json:"cards"`
	Results int    `json:"results"`
	Bad     int    `json:"bad"`             // did not verify, or was not about what was asked for
	Error   string `json:"error,omitempty"` // why the source was not read to the end
}

// HostPull fetches what every source knows about models (all models it names when models is empty).
//
// Parameters: benchmark limits the answer to providers with a result on it ("" for all); pol is the caller's signature
// policy. Returns the verified record texts by CID, each once, and one report per source.
//
// SECURITY: a source can leave records out but can't make any up; ask more than one (CWE-345). What does not verify is
// counted and dropped.
func HostPull(ctx context.Context, sources []*HostSource, models []string, benchmark string, pol sharepkg.Policy) (map[string]string, []HostPullReport) {
	have := map[string]string{}
	total := 0
	var out []HostPullReport
	for _, s := range sources {
		rep := HostPullReport{Source: s.Base}
		s.waits = 0
		want, err := models, error(nil)
		if len(models) == 0 {
			want, err = s.models(ctx)
		}
		for i := 0; err == nil && i < len(want); i++ {
			err = s.pull(ctx, want[i], benchmark, pol, &rep, have, &total)
		}
		if err != nil {
			rep.Error = err.Error()
		}
		out = append(out, rep)
	}
	return have, out
}

// models lists the models a source knows.
func (s *HostSource) models(ctx context.Context) ([]string, error) {
	var out []string
	after := ""
	for page := 0; page < hostsMaxPages; page++ {
		var a struct {
			Models []struct {
				CID string `json:"model_cid"`
			} `json:"models"`
			Next string `json:"next"`
		}
		q := hostsPath
		if after != "" {
			q += "?after=" + url.QueryEscape(after)
		}
		if _, err := s.call(ctx, http.MethodGet, q, nil, &a); err != nil {
			return nil, err
		}
		for _, m := range a.Models {
			if hostsCIDRe.MatchString(m.CID) {
				out = append(out, m.CID)
			}
		}
		if len(out) > hostsMaxModels { // SECURITY: a list without end fills no memory (CWE-770)
			return nil, errors.New("too_much")
		}
		if a.Next == "" {
			return out, nil
		}
		// SECURITY: the mark has to move forward, so a hostile source can't keep us in a circle (CWE-835).
		if !hostsCIDRe.MatchString(a.Next) || a.Next <= after {
			return nil, errors.New("bad_answer")
		}
		after = a.Next
	}
	return nil, errors.New("too_many_pages")
}

// pull reads all pages about one model into have.
func (s *HostSource) pull(ctx context.Context, model, benchmark string, pol sharepkg.Policy, rep *HostPullReport, have map[string]string, total *int) error {
	after := ""
	for page := 0; page < hostsMaxPages; page++ {
		var a struct {
			Cards   []string `json:"cards"`
			Results []string `json:"results"`
			Next    string   `json:"next"`
		}
		q := url.Values{"model": {model}}
		if benchmark != "" {
			q.Set("benchmark", benchmark)
		}
		if after != "" {
			q.Set("after", after)
		}
		if _, err := s.call(ctx, http.MethodGet, hostsPath+"?"+q.Encode(), nil, &a); err != nil {
			return err
		}
		for _, text := range append(a.Cards, a.Results...) {
			r, err := readHostRecord([]byte(text), pol)
			// SECURITY: only verified records about the model that was asked for (CWE-347, CWE-345).
			if err != nil || r.of()[1] != model || (r.result != nil && benchmark != "" && r.result.Benchmark != benchmark) {
				rep.Bad++
				continue
			}
			if r.card != nil {
				rep.Cards++
			} else {
				rep.Results++
			}
			if _, known := have[r.cid]; !known {
				if *total += len(text); *total > hostsMaxPull {
					return errors.New("too_much")
				}
				have[r.cid] = text
			}
		}
		if a.Next == "" {
			return nil
		}
		if !hostsHexRe.MatchString(a.Next) || a.Next <= after {
			return errors.New("bad_answer")
		}
		after = a.Next
	}
	return errors.New("too_many_pages")
}

// Keys returns the keys a source admits by default (providers whose confirmations count), in order.
//
// pin is the source's public key, known from its operator. SECURITY: the list counts only with that key's signature and
// when it was made in the last 15 minutes, so nobody can show an old list again (CWE-347, CWE-294).
func (s *HostSource) Keys(ctx context.Context, pin ed25519.PublicKey, now time.Time) ([]string, error) {
	var a struct {
		List string `json:"list"`
		Sig  string `json:"sig"`
	}
	s.waits = 0
	if _, err := s.call(ctx, http.MethodGet, hostsPath+"/keys", nil, &a); err != nil {
		return nil, err
	}
	sig, err := hex.DecodeString(a.Sig)
	if err != nil || len(pin) != ed25519.PublicKeySize || !ed25519.Verify(pin, []byte(hostsKeysDomain+a.List), sig) {
		return nil, errors.New("bad_signature")
	}
	var l struct {
		V        int      `json:"v"`
		IssuedAt int64    `json:"issued_at"`
		Keys     []string `json:"keys"`
	}
	if json.Unmarshal([]byte(a.List), &l) != nil || l.V != 1 || len(l.Keys) > hostsMaxKeys {
		return nil, errors.New("bad_list")
	}
	if d := now.Sub(time.UnixMilli(l.IssuedAt)); d > hostsKeysAge || d < -hostsKeysAge {
		return nil, errors.New("old_list")
	}
	for i, k := range l.Keys {
		if !hostsHexRe.MatchString(k) || (i > 0 && l.Keys[i-1] >= k) {
			return nil, errors.New("bad_list")
		}
	}
	return l.Keys, nil
}

// HostModelOK reports whether s can be the CID of a model, HostBenchmarkOK whether it can be a benchmark id.
func HostModelOK(s string) bool     { return hostsCIDRe.MatchString(s) }
func HostBenchmarkOK(s string) bool { return hostsIDRe.MatchString(s) }
