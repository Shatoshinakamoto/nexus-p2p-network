package peerhost

// client.go -- requests to one provider, and fetching blocks from several.
//
// Inputs / trust boundaries: every answer of a provider is UNTRUSTED. A block counts only when its hash is right, a head only
// when its signature is right (format.go), and sizes are capped before reading.
//
// Security controls: CWE-345 / NIST SI-7 (hash on receipt), CWE-400 (caps, time limits), CWE-601 (no redirects), CWE-117 (a
// provider's error text is reduced to a short code).
//
// Dependencies: Go standard library, sharestore, transport.go.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	pathExchange = "/v1/peer/exchange"
	pathBlocks   = "/v1/peer/blocks/"
	pathHolds    = "/v1/peer/holds/"
	pathHeads    = "/v1/peer/heads/"
	pathStatus   = "/v1/peer/status"
	pathGuests   = "/v1/peer/guests/"
	parallel     = 4 // requests at once to one provider
)

// Client talks to one provider.
type Client struct {
	Peer Peer
	own  string // the key this side shows, as small hex
	http *http.Client
	got  atomic.Int64 // bytes of right blocks received, for the statement (money.go)
}

// NewClient returns a client; no connection is made yet.
func (d Connector) NewClient(p Peer) *Client {
	return &Client{Peer: p, own: hex.EncodeToString(d.Key.Public().(ed25519.PublicKey)), http: &http.Client{Timeout: 5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{MaxConnsPerHost: parallel, MaxIdleConnsPerHost: parallel, IdleConnTimeout: 30 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second, DisableCompression: true,
			// SECURITY: DialTLSContext returns a session that already proved the provider's key; the host name of the URL
			// is not used for anything (CWE-295).
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return d.dial(ctx, p) }}}}
}

// Close ends idle sessions.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// RefusedError is a provider's "no": the HTTP status and a short code.
type RefusedError struct {
	Status int
	Code   string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("the provider refused (%d %s)", e.Status, e.Code)
}

var codeRe = regexp.MustCompile(`^[a-z_]{1,40}$`)

func (c *Client) do(ctx context.Context, method, path string, body []byte, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, "https://peer.invalid"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("the provider cannot be reached")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("the provider's answer broke off or is too long")
	}
	if resp.StatusCode != http.StatusOK {
		code := string(b)
		if !codeRe.MatchString(code) { // SECURITY: no foreign text into our logs or screens (CWE-117)
			code = "refused"
		}
		return nil, &RefusedError{resp.StatusCode, code}
	}
	return b, nil
}

// Have asks which of cids the provider holds for us, in the same order.
func (c *Client) Have(ctx context.Context, cids []sharestore.CID) ([]bool, error) {
	out := make([]bool, 0, len(cids))
	for len(cids) > 0 {
		part := cids[:min(len(cids), sharestore.MaxHave)]
		req, err := sharestore.HaveRequest(part)
		if err != nil {
			return nil, err
		}
		b, err := c.do(ctx, http.MethodPost, pathExchange, req, 64)
		if err != nil {
			return nil, err
		}
		if len(b) != 1+(len(part)+7)/8 || b[0] != sharestore.StatusOK {
			return nil, errors.New("the provider gave a wrong answer")
		}
		for i := range part {
			out = append(out, b[1+i/8]&(1<<(i%8)) != 0)
		}
		cids = cids[len(part):]
	}
	return out, nil
}

var (
	errNotHeld = errors.New("the provider does not have the block")
	errBusy    = errors.New("the provider is busy or closed now")
	errForged  = errors.New("the provider sent a block with other content")
)

// Get fetches one block and checks its hash.
func (c *Client) Get(ctx context.Context, cid sharestore.CID) ([]byte, error) {
	b, err := c.do(ctx, http.MethodPost, pathExchange, sharestore.GetRequest(cid), sharestore.MaxBlock+1)
	if err != nil {
		return nil, err
	}
	switch {
	case len(b) == 0:
		return nil, errors.New("the provider gave a wrong answer")
	case b[0] == sharestore.StatusBusy:
		return nil, errBusy
	case b[0] != sharestore.StatusOK:
		return nil, errNotHeld
	case !cid.Verify(b[1:]): // SECURITY: the hash decides, not the provider (CWE-345)
		return nil, errForged
	}
	c.got.Add(int64(len(b) - 1))
	return b[1:], nil
}

// Put sends one block.
func (c *Client) Put(ctx context.Context, cid sharestore.CID, b []byte) error {
	_, err := c.do(ctx, http.MethodPut, pathBlocks+cid.String(), b, 1024)
	return err
}

// holdRequest asks a provider to keep the blocks of one release. For a site the provider reads the block list from the release
// itself; for a vault, whose list it cannot read, Blocks names them.
type holdRequest struct {
	Head   json.RawMessage `json:"head"`
	Blocks []string        `json:"blocks,omitempty"`
	Proof  string          `json:"proof,omitempty"` // that the sender has the key of the site or vault (claim.go)
}

// Hold makes the provider keep the release that head points at. key is the key that signed head, or nil when the caller does not
// have it; with it the caller gets the hold also when somebody else stored a copy of the release first.
func (c *Client) Hold(ctx context.Context, id string, head []byte, blocks []sharestore.CID, key ed25519.PrivateKey) error {
	req := holdRequest{Head: head, Blocks: cidTexts(blocks)}
	if key != nil {
		req.Proof = signClaim(key, c.Peer.KeyHex(), c.own, id)
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPut, pathHolds+id, b, 1024)
	return err
}

// Drop ends a hold.
func (c *Client) Drop(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, pathHolds+id, nil, 1024)
	return err
}

// Head fetches the newest envelope the provider has for id. The caller verifies it.
func (c *Client) Head(ctx context.Context, id string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, pathHeads+id, nil, maxHeadBytes)
}

// Status is what a provider tells an owner about their account with it.
type Status struct {
	Open  bool  `json:"open"`  // the provider works now
	Used  int64 `json:"used"`  // bytes held for this owner
	Limit int64 `json:"limit"` // 0: this owner may not store here

	Price *SignedPrices `json:"price,omitempty"` // absent: free (money.go)
}

// Status asks for the owner's account.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var st Status
	b, err := c.do(ctx, http.MethodGet, pathStatus, nil, 2048)
	if err == nil {
		err = strictJSON(b, &st)
	}
	return st, err
}

// each runs f for every item, a few at a time, and returns the first error after all running calls ended.
func each[T any](ctx context.Context, items []T, f func(context.Context, T) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var once sync.Once
	var first error
	ch := make(chan T)
	for range min(parallel, len(items)) {
		wg.Go(func() {
			for it := range ch {
				if err := f(ctx, it); err != nil {
					once.Do(func() { first = err; cancel() })
				}
			}
		})
	}
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		ch <- it
	}
	close(ch)
	wg.Wait()
	if first == nil {
		first = ctx.Err()
	}
	return first
}

// blockStore is what fetching needs: a Store or a Pool.
type blockStore interface {
	sharestore.Reader
	Write(c sharestore.CID, b []byte) error
}

// fetchAll brings every block of cids that dst lacks from the first source that gives it with the right content. A source
// that sends other content is not asked again in this call.
func fetchAll(ctx context.Context, dst blockStore, cids []sharestore.CID, sources []*Client) error {
	var missing []sharestore.CID
	for _, c := range cids {
		if !dst.Has(c) {
			missing = append(missing, c)
		}
	}
	var mu sync.Mutex
	distrust := map[*Client]bool{}
	return each(ctx, missing, func(ctx context.Context, c sharestore.CID) error {
		last := errors.New("no provider has all blocks")
		for _, s := range sources {
			mu.Lock()
			skip := distrust[s]
			mu.Unlock()
			if skip {
				continue
			}
			b, err := s.Get(ctx, c)
			if err == nil {
				return dst.Write(c, b)
			}
			if errors.Is(err, errForged) {
				mu.Lock()
				distrust[s] = true
				mu.Unlock()
			}
			last = err
		}
		return last
	})
}

var errNobody = errors.New("no provider has this")

// newestHead asks every source for id and returns the valid head with the highest release number.
func newestHead(ctx context.Context, id string, sources []*Client, now int64) (raw []byte, h Head, err error) {
	err = errNobody
	for _, s := range sources {
		b, e := s.Head(ctx, id)
		if e != nil {
			continue
		}
		got, e := OpenHead(b, now)
		if e != nil || got.ID != id {
			err = errors.New("no provider has a valid release")
			continue
		}
		if raw == nil || got.Seq > h.Seq {
			raw, h = b, got
		}
	}
	if raw != nil {
		err = nil
	}
	return raw, h, err
}

// readList joins the blocks of a release list.
func readList(src sharestore.Reader, h Head) ([]byte, error) {
	cs, err := parseCIDs(h.List)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, c := range cs {
		b, ok := src.Read(c)
		if !ok {
			return nil, errors.New("list_incomplete")
		}
		out = append(out, b...)
	}
	return out, nil
}
