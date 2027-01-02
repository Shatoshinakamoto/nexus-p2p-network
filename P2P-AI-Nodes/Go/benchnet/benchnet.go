// =============================================================================
// File: benchnet/benchnet.go
// Purpose: reads and writes the records of the benchmark peer network (NBS-34 to NBS-36) through the nexus-runtime of
//
//	this machine, which passes them from peer to peer. Both sides without a server use it: the provider
//	`p2pbench swarm-work` (internal/benchprov) and a gateway that offers its waiting jobs to peers
//	(P2P-AI-Gateways bench_swarm_offer.go). Every record is fetched once and kept as the caller parsed it.
//
// Inputs / trust boundaries: records come from OTHER PEERS and are untrusted until the caller's parse function has
//
//	verified them. The runtime is local (loopback only) and gets the management token.
//
// Outputs: verified records by content id; records posted to the local runtime.
// Security controls:
//   - CWE-918 / NIST SC-7: only a literal loopback address is accepted; no redirects and no proxy, so the token never
//     leaves the machine. CWE-209: errors carry no URL or token.
//   - CWE-345: the bytes must hash to the listed id. The runtime's word on who signed a record only decides what is
//     fetched at all.
//   - CWE-400 / CWE-770: page, record and time caps.
//
// Dependencies: sharepkg (content ids); standard library otherwise.
// =============================================================================

// Package benchnet is a client for the benchmark records that a local nexus-runtime shares with its peers.
package benchnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	// RecordsPath lists and takes records, RecordPath serves one, ManifestPath serves a listing of the community share.
	RecordsPath  = "/v1/nexus/swarm/bench/records"
	RecordPath   = "/v1/nexus/swarm/bench/record"
	ManifestPath = "/v1/nexus/swarm/share/manifest"
	// SyncPath makes the runtime fetch new listings from the community hub that its owner chose.
	SyncPath = "/v1/nexus/swarm/share/hub/sync"

	callTime = 20 * time.Second
	pageSize = 1000 // the runtime's largest page
	maxPages = 50   // 50,000 records: all that a runtime holds, so a flood can't push honest records out of sight
)

var (
	// ErrUnreachable means that no runtime answers.
	ErrUnreachable = errors.New("cannot reach the runtime")
	// ErrToken means that the runtime did not accept the management token.
	ErrToken = errors.New("the runtime refused the token")
	// ErrOff means that the runtime's owner did not turn benchmark sharing on.
	ErrOff = errors.New("the runtime does not share benchmark records (nexus-runtime swarm set share_bench on)")
	// ErrKind means that the runtime does not know this kind of record (it is older than this program).
	ErrKind = errors.New("the runtime does not know this kind of record")
	// ErrRefused means that the runtime will never take a record. Every other failure may pass.
	ErrRefused = errors.New("the runtime refused a record")
	// ErrGone means that the runtime does not have a record that it listed, or gave other bytes for it.
	ErrGone = errors.New("the runtime does not have a listed record")
)

// LoopbackOK reports whether raw is http(s) on a literal loopback address with nothing else in it.
//
// Security: stops the token and the records from going to another host (CWE-918).
func LoopbackOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// Client talks to the local runtime.
type Client struct {
	c         *http.Client
	base, tok string
}

// New returns a client for the runtime at base with its management token. The caller closes it.
//
// Security: any other address than a literal loopback one is an error; no proxy and no redirects (CWE-918).
func New(base, token string) (*Client, error) {
	if !LoopbackOK(base) {
		return nil, errors.New("the runtime address must be http(s)://127.0.0.1:<port>")
	}
	return &Client{base: strings.TrimRight(base, "/"), tok: token,
		c: &http.Client{Timeout: callTime, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 1},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Close gives up the idle connections.
func (c *Client) Close() { c.c.CloseIdleConnections() }

// call sends one request and returns at most max bytes of the answer and the status code.
func (c *Client) call(ctx context.Context, method, pathAndQuery string, body []byte, max int64) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.base+pathAndQuery, bytes.NewReader(body))
	if err != nil {
		return nil, 0, errors.New("cannot build the request")
	}
	req.Header.Set("Authorization", "Bearer "+c.tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.c.Do(req)
	if err != nil {
		return nil, 0, ErrUnreachable // SECURITY: no URL or token in the text (CWE-209)
	}
	defer res.Body.Close()
	// SECURITY: bounded read; one byte more than allowed shows an oversized answer (CWE-400).
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, res.StatusCode, errors.New("the runtime's answer is too long")
	}
	return b, res.StatusCode, nil
}

// refusal is the error for a status code that every route may answer, or nil.
func refusal(code int) error {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrToken
	case http.StatusConflict:
		return ErrOff
	}
	return nil
}

// Listed is one line of the runtime's list.
type Listed struct {
	CID    string `json:"cid"`
	Signer string `json:"signer"` // empty from a runtime that does not say it
}

// List returns every record of one kind (job, witness, claim, result, part, host) that the runtime holds, oldest
// arrival first. ErrKind when the runtime does not know the kind.
func (c *Client) List(ctx context.Context, kind string) ([]Listed, error) {
	var out []Listed
	after, epoch := int64(0), ""
	for page := 0; page < maxPages; page++ {
		q := fmt.Sprintf("%s?kind=%s&limit=%d&after=%d", RecordsPath, url.QueryEscape(kind), pageSize, after)
		if epoch != "" {
			q += "&epoch=" + url.QueryEscape(epoch)
		}
		body, code, err := c.call(ctx, http.MethodGet, q, nil, 1<<20)
		if err == nil {
			err = refusal(code)
		}
		switch {
		case err != nil:
			return nil, err
		case code == http.StatusUnprocessableEntity:
			return nil, ErrKind
		case code != http.StatusOK:
			return nil, errors.New("the runtime could not list records")
		}
		var l struct {
			Epoch   string   `json:"epoch"`
			Next    int64    `json:"next"`
			Records []Listed `json:"records"`
		}
		if json.Unmarshal(body, &l) != nil || len(l.Records) > pageSize {
			return nil, errors.New("the runtime's list is malformed")
		}
		for _, r := range l.Records {
			if sharepkg.ValidCID(r.CID) {
				out = append(out, r)
			}
		}
		if len(l.Records) < pageSize || l.Next <= after {
			break
		}
		after, epoch = l.Next, l.Epoch
	}
	return out, nil
}

// Send posts records in order until one is not taken. It returns the records that are left and why it stopped.
func (c *Client) Send(ctx context.Context, recs ...[]byte) ([][]byte, error) {
	for i, raw := range recs {
		_, code, err := c.call(ctx, http.MethodPost, RecordsPath, raw, 4096)
		if err == nil {
			err = refusal(code)
		}
		switch {
		case err != nil:
			return recs[i:], err
		case code == http.StatusOK:
		case code == http.StatusUnprocessableEntity || code == http.StatusRequestEntityTooLarge:
			return recs[i:], fmt.Errorf("%w (HTTP %d)", ErrRefused, code)
		default: // the store is full, or the runtime is in trouble: the operator can fix that
			return recs[i:], fmt.Errorf("the runtime did not take a record (HTTP %d)", code)
		}
	}
	return nil, nil
}

// Manifest returns the signed manifest of a package that the runtime has in its community index, or nil when it has
// none.
//
// Security: the bytes must hash to cid (CWE-345). The caller still verifies the signature.
func (c *Client) Manifest(ctx context.Context, cid string) ([]byte, error) {
	// The answer holds the manifest as text inside JSON, and a preview of its readme.
	body, code, err := c.call(ctx, http.MethodGet, ManifestPath+"?cid="+url.QueryEscape(cid), nil, 4*sharepkg.MaxManifest)
	if err != nil {
		return nil, err
	}
	var a struct {
		Manifest string `json:"manifest"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &a) != nil || sharepkg.CIDOf([]byte(a.Manifest)) != cid {
		return nil, refusal(code)
	}
	return []byte(a.Manifest), nil
}

// SyncHub asks the runtime to fetch new listings from the community hub, and does not wait for them. It is false when the
// runtime does no such thing now: it has no hub, Offline Mode is on, or it is older than hubs.
//
// Security: whom the runtime contacts, and whether at all, was decided by its owner; no address is passed on here, and
// the runtime verifies every listing (CWE-918, CWE-345).
func (c *Client) SyncHub(ctx context.Context) (bool, error) {
	_, code, err := c.call(ctx, http.MethodPost, SyncPath, []byte("{}"), 4096)
	if err != nil {
		return false, err
	}
	// "Too many requests" means that a look at the hub is going on already.
	return code == http.StatusAccepted || code == http.StatusTooManyRequests, nil
}

// Record returns the bytes of one record, or ErrGone when the runtime does not have it.
//
// Security: the bytes must hash to cid (CWE-345). The caller still verifies the signature.
func (c *Client) Record(ctx context.Context, cid string) ([]byte, error) {
	raw, code, err := c.call(ctx, http.MethodGet, RecordPath+"?cid="+url.QueryEscape(cid), nil, sharepkg.MaxBenchRecord)
	if err == nil {
		err = refusal(code)
	}
	if err == nil && (code != http.StatusOK || sharepkg.CIDOf(raw) != cid) {
		err = ErrGone
	}
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// Kept are the records of one kind that were read, by content id. A record that did not verify is remembered as
// refused, and one that is fine but not needed as nil, so neither is fetched again.
type Kept[T any] struct {
	Recs    map[string]*T
	refused map[string]bool
}

// Refused is the number of listed records that did not verify.
func (k *Kept[T]) Refused() int { return len(k.refused) }

// Again forgets which records were not needed, so that the next Read looks at them once more. For a reader that learned
// what else it needs.
func (k *Kept[T]) Again() { maps.DeleteFunc(k.Recs, func(_ string, r *T) bool { return r == nil }) }

// Read brings the kept records up to date with the runtime's list.
//
// Parameters: want says whether a listed record is of interest now (nil: every record); parse verifies the bytes and
// returns nil for a record that will never be needed. Records the runtime no longer lists are dropped. What was read
// before ctx ended stays, so a long list is worked off over several calls.
//
// Security: the bytes must hash to the listed id (CWE-345). A record that can't be fetched now is tried again in the
// next call.
func (k *Kept[T]) Read(ctx context.Context, c *Client, kind string, want func(Listed) bool,
	parse func(raw []byte) (*T, error)) error {
	l, err := c.List(ctx, kind)
	if err != nil {
		return err
	}
	if k.Recs == nil {
		k.Recs, k.refused = map[string]*T{}, map[string]bool{}
	}
	listed := make(map[string]bool, len(l))
	for _, r := range l {
		listed[r.CID] = true
	}
	maps.DeleteFunc(k.Recs, func(cid string, _ *T) bool { return !listed[cid] })
	maps.DeleteFunc(k.refused, func(cid string, _ bool) bool { return !listed[cid] })
	for _, r := range l {
		if _, has := k.Recs[r.CID]; has || k.refused[r.CID] || (want != nil && !want(r)) {
			continue
		}
		raw, err := c.Record(ctx, r.CID)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			continue
		}
		if rec, err := parse(raw); err != nil {
			k.refused[r.CID] = true
		} else {
			k.Recs[r.CID] = rec
		}
	}
	return nil
}

// View is what one reader knows of the network: the records that matter to it, each verified once.
type View struct {
	Jobs      Kept[sharepkg.BenchJob]
	Witnesses Kept[sharepkg.BenchWitness]
	Claims    Kept[sharepkg.BenchClaim]
	Results   Kept[sharepkg.BenchResult]
	Parts     Kept[sharepkg.BenchPart]
	NoParts   bool // the runtime does not know part records
}

// Refused is the number of listed records that did not verify.
func (v *View) Refused() int {
	return v.Jobs.Refused() + v.Witnesses.Refused() + v.Claims.Refused() + v.Results.Refused() + v.Parts.Refused()
}

// Reader says whose records count, and which results are of interest.
type Reader struct {
	Client  *Client
	Admits  func(key string) bool              // the operator's list of provider keys
	Results func(r *sharepkg.BenchResult) bool // false: this result will never be needed
	Policy  sharepkg.Policy
}

// Update reads jobs, claims, results and part records, and with witnesses also those. Results come before part
// records: a producer posts them in this order, so a result whose part record is missing here is rarely one shard that
// looks like a whole run.
//
// Security: anyone can write jobs. All other records are used, and even fetched, only when an admitted key signed
// them, so strangers neither decide anything nor fill the memory (CWE-345, CWE-770). With made-up witnesses, for
// instance, a job could name an early time and pass everybody else.
func (v *View) Update(ctx context.Context, r Reader, witnesses bool) error {
	if err := v.Jobs.Read(ctx, r.Client, "job", nil, func(raw []byte) (*sharepkg.BenchJob, error) {
		return sharepkg.VerifyBenchJob(raw, r.Policy)
	}); err != nil {
		return err
	}
	if witnesses {
		if err := v.Witnesses.Read(ctx, r.Client, "witness", r.signed, func(raw []byte) (*sharepkg.BenchWitness, error) {
			x, err := sharepkg.VerifyBenchWitness(raw, r.Policy)
			if err != nil || !r.Admits(x.Key) {
				return nil, err
			}
			return x, nil
		}); err != nil {
			return err
		}
	}
	if err := v.UpdateClaims(ctx, r); err != nil {
		return err
	}
	if err := v.Results.Read(ctx, r.Client, "result", r.signed, func(raw []byte) (*sharepkg.BenchResult, error) {
		x, err := sharepkg.VerifyBenchResult(raw, r.Policy)
		if err != nil || !r.Admits(x.ProducerKey) || !r.Results(x) {
			return nil, err
		}
		return x, nil
	}); err != nil {
		return err
	}
	err := v.Parts.Read(ctx, r.Client, "part", r.signed, func(raw []byte) (*sharepkg.BenchPart, error) {
		x, err := sharepkg.VerifyBenchPart(raw, r.Policy)
		if err != nil || !r.Admits(x.Key) {
			return nil, err
		}
		return x, nil
	})
	if v.NoParts = errors.Is(err, ErrKind); v.NoParts {
		return nil
	}
	return err
}

// UpdateClaims reads the claims alone: they change while a provider waits for its turn.
func (v *View) UpdateClaims(ctx context.Context, r Reader) error {
	return v.Claims.Read(ctx, r.Client, "claim", r.signed, func(raw []byte) (*sharepkg.BenchClaim, error) {
		x, err := sharepkg.VerifyBenchClaim(raw, r.Policy)
		if err != nil || !r.Admits(x.Key) {
			return nil, err
		}
		return x, nil
	})
}

// signed says whether a listed record is signed by an admitted key. A runtime that does not say who signed a record
// leaves the decision to the check of its bytes.
func (r Reader) signed(l Listed) bool { return l.Signer == "" || r.Admits(l.Signer) }

// Stamp writes a time as benchmark records do.
func Stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
