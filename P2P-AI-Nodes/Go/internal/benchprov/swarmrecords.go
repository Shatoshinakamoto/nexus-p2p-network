// =============================================================================
// File: internal/benchprov/swarmrecords.go
// Purpose: what `p2pbench swarm-work` knows of the benchmark peer network (NBS-36): it reads the signed jobs,
//
//	witnesses, claims, results and part records that this machine's nexus-runtime holds, checks each one once,
//	and keeps what it needs for the next pass. It also hands this provider's own records to the runtime.
//
// Inputs / trust boundaries: records come from OTHER PEERS and are untrusted until verified here. The runtime is local
//
//	(loopback only) and gets the management token.
//
// Outputs: verified records for the plan (swarmplan.go); records posted to the local runtime.
// Security controls:
//   - CWE-345 / CWE-347: the bytes must hash to the listed id, and the signature and every field are checked before
//     use. The runtime's word on who signed a record only decides what is fetched at all.
//   - CWE-345 / CWE-400 / CWE-770: page, record and time caps. Witnesses, claims, results and part records count, and
//     are fetched, only when an admitted provider signed them, and item scores are kept only for the model and the
//     benchmarks this provider offers, so strangers can't fill the memory.
//   - CWE-918: loopback only; no redirects, no proxy. CWE-209: errors carry no URL or token.
//
// Dependencies: sharepkg (record rules); standard library otherwise.
// =============================================================================
package benchprov

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	swarmGetPath  = "/v1/nexus/swarm/bench/record"
	swarmPageSize = 1000 // the runtime's largest page
	swarmMaxPages = 50   // 50,000 records: all that a runtime holds, so a flood can't push honest records out of sight
)

var (
	// errSwarmKind means that the runtime does not know this kind of record (it is older than this program).
	errSwarmKind = errors.New("the runtime does not know this kind of record")
	// errSwarmRefused means that the runtime will never take a record. Every other failure may pass.
	errSwarmRefused = errors.New("the runtime refused a record")
)

// swarmClient talks to the local runtime.
type swarmClient struct {
	c    *http.Client
	base string
	tok  string
}

// newSwarmClient returns a client for one pass; the caller closes its idle connections.
//
// Security: no proxy and no redirects, so the token never leaves the machine (CWE-918).
func newSwarmClient(base, tok string) *swarmClient {
	return &swarmClient{base: strings.TrimRight(base, "/"), tok: tok,
		c: &http.Client{Timeout: swarmCallTime, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 1},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// get returns the body of a GET (at most max bytes) and the status code.
func (s *swarmClient) get(ctx context.Context, pathAndQuery string, max int64) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, swarmCallTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+pathAndQuery, nil)
	if err != nil {
		return nil, 0, errors.New("cannot build the request")
	}
	req.Header.Set("Authorization", "Bearer "+s.tok)
	res, err := s.c.Do(req)
	if err != nil {
		return nil, 0, errors.New("cannot reach the runtime") // SECURITY: no URL or token in the text (CWE-209)
	}
	defer res.Body.Close()
	// SECURITY: bounded read; one byte more than allowed shows an oversized answer (CWE-400).
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, res.StatusCode, errors.New("the runtime's answer is too long")
	}
	return b, res.StatusCode, nil
}

// swarmListed is one line of the runtime's list.
type swarmListed struct {
	CID    string `json:"cid"`
	Signer string `json:"signer"` // empty from a runtime that does not say it
}

// list returns every record of one kind that the runtime holds, oldest arrival first. errSwarmKind when the runtime
// does not know the kind.
func (s *swarmClient) list(ctx context.Context, kind string) ([]swarmListed, error) {
	var out []swarmListed
	after, epoch := int64(0), ""
	for page := 0; page < swarmMaxPages; page++ {
		q := fmt.Sprintf("%s?kind=%s&limit=%d&after=%d", swarmPath, kind, swarmPageSize, after)
		if epoch != "" {
			q += "&epoch=" + url.QueryEscape(epoch)
		}
		body, code, err := s.get(ctx, q, 1<<20)
		if err != nil {
			return nil, err
		}
		switch code {
		case http.StatusOK:
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, errors.New("the runtime refused the token")
		case http.StatusConflict:
			return nil, errors.New("the runtime does not share benchmark records (nexus-runtime swarm set share_bench on)")
		case http.StatusUnprocessableEntity:
			return nil, errSwarmKind
		default:
			return nil, errors.New("the runtime could not list records")
		}
		var l struct {
			Epoch   string        `json:"epoch"`
			Next    int64         `json:"next"`
			Records []swarmListed `json:"records"`
		}
		if json.Unmarshal(body, &l) != nil || len(l.Records) > swarmPageSize {
			return nil, errors.New("the runtime's list is malformed")
		}
		for _, r := range l.Records {
			if sharepkg.ValidCID(r.CID) {
				out = append(out, r)
			}
		}
		if len(l.Records) < swarmPageSize || l.Next <= after {
			break
		}
		after, epoch = l.Next, l.Epoch
	}
	return out, nil
}

// send posts records in order until one is not taken. It returns the records that are left and why it stopped.
func (s *swarmClient) send(ctx context.Context, recs ...[]byte) ([][]byte, error) {
	for i, raw := range recs {
		code, err := swarmPost(ctx, s.c, s.base+swarmPath, s.tok, raw)
		switch {
		case err != nil:
			return recs[i:], err
		case code == http.StatusOK:
		case code == http.StatusUnprocessableEntity || code == http.StatusRequestEntityTooLarge:
			return recs[i:], fmt.Errorf("%w (HTTP %d)", errSwarmRefused, code)
		default: // the store is full, sharing is off, the token was changed: the operator can fix that
			return recs[i:], fmt.Errorf("the runtime did not take a record (HTTP %d)", code)
		}
	}
	return nil, nil
}

// swarmKept are the records of one kind that were read, by CID. A record that did not verify is remembered as
// refused, and one that is fine but not needed as nil, so neither is fetched again.
type swarmKept[T any] struct {
	recs    map[string]*T
	refused map[string]bool
}

// read brings the kept records up to date with the runtime's list.
//
// Parameters: want says by signer whether a record is of interest at all (nil: every record); parse verifies the bytes
// and returns nil for a record that is not needed. Records the runtime no longer lists are dropped.
//
// Security: the bytes must hash to the listed id (CWE-345). A record that can't be fetched now is tried again in the
// next pass.
func (k *swarmKept[T]) read(ctx context.Context, s *swarmClient, kind string, want func(signer string) bool,
	parse func(raw []byte) (*T, error)) error {
	l, err := s.list(ctx, kind)
	if err != nil {
		return err
	}
	recs, refused := make(map[string]*T, len(l)), map[string]bool{}
	for _, r := range l {
		if old, ok := k.recs[r.CID]; ok {
			recs[r.CID] = old
			continue
		}
		if k.refused[r.CID] {
			refused[r.CID] = true
			continue
		}
		if want != nil && r.Signer != "" && !want(r.Signer) {
			continue
		}
		raw, code, err := s.get(ctx, swarmGetPath+"?cid="+url.QueryEscape(r.CID), sharepkg.MaxBenchRecord)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || code != http.StatusOK || sharepkg.CIDOf(raw) != r.CID {
			continue
		}
		if rec, err := parse(raw); err != nil {
			refused[r.CID] = true
		} else {
			recs[r.CID] = rec
		}
	}
	k.recs, k.refused = recs, refused
	return nil
}

// swarmNet is this provider's view of the network, kept between passes.
type swarmNet struct {
	model     string // the view belongs to this model; another model starts a new one
	jobs      swarmKept[sharepkg.BenchJob]
	witnesses swarmKept[sharepkg.BenchWitness]
	claims    swarmKept[sharepkg.BenchClaim]
	results   swarmKept[sharepkg.BenchResult]
	parts     swarmKept[sharepkg.BenchPart]
	noParts   bool // the runtime does not know part records
}

func (n *swarmNet) refused() int {
	return len(n.jobs.refused) + len(n.witnesses.refused) + len(n.claims.refused) + len(n.results.refused) +
		len(n.parts.refused)
}

// readClaims reads the claims of admitted providers.
func (n *swarmNet) readClaims(ctx context.Context, s *swarmClient, admits func(string) bool, pol sharepkg.Policy) error {
	return n.claims.read(ctx, s, "claim", admits, func(raw []byte) (*sharepkg.BenchClaim, error) {
		c, err := sharepkg.VerifyBenchClaim(raw, pol)
		if err != nil || !admits(c.Key) {
			return nil, err
		}
		return c, nil
	})
}

// read reads everything the plan needs. Results come before part records: a producer posts them in this order, so a
// result whose part record is missing here is rarely one shard that looks like a whole run.
func (n *swarmNet) read(ctx context.Context, s *swarmClient, admits, suite func(string) bool, own string,
	pol sharepkg.Policy) error {
	if err := n.jobs.read(ctx, s, "job", nil, func(raw []byte) (*sharepkg.BenchJob, error) {
		return sharepkg.VerifyBenchJob(raw, pol)
	}); err != nil {
		return err
	}
	// SECURITY: only sightings by admitted providers order the queue; with made-up witnesses a job could name an early
	// time and pass everybody else (CWE-345).
	if err := n.witnesses.read(ctx, s, "witness", admits, func(raw []byte) (*sharepkg.BenchWitness, error) {
		x, err := sharepkg.VerifyBenchWitness(raw, pol)
		if err != nil || !admits(x.Key) {
			return nil, err
		}
		return x, nil
	}); err != nil {
		return err
	}
	if err := n.readClaims(ctx, s, admits, pol); err != nil {
		return err
	}
	if err := n.results.read(ctx, s, "result", admits, func(raw []byte) (*sharepkg.BenchResult, error) {
		r, err := sharepkg.VerifyBenchResult(raw, pol)
		// Own results of any model show which settings our runner uses.
		if err != nil || !admits(r.ProducerKey) || !suite(r.Benchmark) || (r.ModelCID != n.model && r.ProducerKey != own) {
			return nil, err
		}
		return r, nil
	}); err != nil {
		return err
	}
	err := n.parts.read(ctx, s, "part", admits, func(raw []byte) (*sharepkg.BenchPart, error) {
		p, err := sharepkg.VerifyBenchPart(raw, pol)
		if err != nil || !admits(p.Key) {
			return nil, err
		}
		return p, nil
	})
	if n.noParts = errors.Is(err, errSwarmKind); n.noParts {
		return nil
	}
	return err
}

func swarmStamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
