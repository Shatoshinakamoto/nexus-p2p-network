package peerhost

// inbox.go -- a letter box at a provider: anybody who knows its name may drop in a sealed answer, only its owner takes them out
// (the forms of row DSV-31, forms.go).
//
// Purpose: a person who fills in a form is no member of the table and is usually not online together with its owner. The answers
// wait at the providers until the owner's computer fetches them.
//
// Inputs / trust boundaries: the owner is known by the key of the session. An answer comes from ANYBODY who has the form and is
// UNTRUSTED; the provider cannot read it and keeps it as one more block. Outputs: one state file for each inbox.
//
// Security controls:
//   - CWE-862 / NIST AC-3: only a key on the provider's own list makes an inbox; a guest may not. CWE-639: list, take out and
//     remove answer the same for "not yours" and "not here" (CWE-204).
//   - The name of an inbox is 32 random-looking bytes from the owner's secret: who does not have the form cannot find it.
//   - CWE-770 / CWE-400: number and size of answers, answers in a minute, and inboxes for each owner are capped, and the bytes
//     count against the owner's space. Someone who has the form can still fill its inbox; the owner then makes a new form.
//   - No free ride: a provider that asks for money has no inboxes, because the bill names the owner's own holds only (money.go).
//   - CWE-532: the name of an inbox is not logged, only its first 8 characters.
//
// Dependencies: Go standard library, sharestore, lendlimits.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	pathInboxes = "/v1/peer/inboxes/"
	maxInboxes  = 64 // for each owner
	maxAnswers  = 1000
	maxAnswer   = 64 << 10 // sealed bytes
	maxInbox    = 16 << 20 // bytes of all answers that wait in one inbox
	answerRate  = 60       // in a minute, for each inbox
)

// letter is one answer that waits.
type letter struct {
	Block string `json:"block"`
	Bytes int64  `json:"bytes"`
}

// inbox is what the provider keeps about one inbox.
type inbox struct {
	Owner   string   `json:"owner"`
	Letters []letter `json:"letters"`

	coming int       // answers that are being written now
	minute time.Time // start of the minute that recent counts
	recent int
}

func (b *inbox) bytes() (n int64) {
	for _, l := range b.Letters {
		n += l.Bytes
	}
	return n + int64(b.coming)*maxAnswer
}

func tokenOK(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && strings.ToLower(s) == s
}

func (p *Provider) inboxDir() string { return filepath.Join(p.opt.Dir, "inboxes") }

func (p *Provider) inboxFile(token string) string { return filepath.Join(p.inboxDir(), token+".json") }

// loadInboxes reads the inboxes of the last run. SECURITY: a damaged one is left on the disk and not used (CWE-636).
func (p *Provider) loadInboxes() error {
	if err := os.MkdirAll(p.inboxDir(), 0o700); err != nil {
		return errors.New("the state folder cannot be made")
	}
	ents, err := os.ReadDir(p.inboxDir())
	if err != nil {
		return errors.New("the state folder cannot be read")
	}
	for _, e := range ents {
		token, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !tokenOK(token) {
			continue
		}
		raw, err := os.ReadFile(p.inboxFile(token))
		b := &inbox{}
		if err != nil || strictJSON(raw, b) != nil || len(b.Letters) > maxAnswers || slices.ContainsFunc(b.Letters, func(l letter) bool {
			_, err := sharestore.ParseCID(l.Block)
			return err != nil || l.Bytes < 1 || l.Bytes > maxAnswer
		}) {
			p.opt.Logf("peerhost inbox=%s outcome=not_loaded", token[:8])
			continue
		}
		p.inboxes[token] = b
		p.countLetters(b.Owner, b.Letters, 1)
	}
	return nil
}

// countLetters lets owner read the blocks of letters, or ends that. Callers hold p.mu, except during load.
func (p *Provider) countLetters(owner string, ls []letter, d int) {
	for _, l := range ls {
		if c, err := sharestore.ParseCID(l.Block); err == nil {
			p.countReader(c, owner, d)
		}
	}
}

func (p *Provider) saveInbox(token string, b *inbox) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return writeFile(p.inboxFile(token), raw)
}

// makeInbox answers PUT /v1/peer/inboxes/{token}: the inbox is there afterwards, and the answer lists the blocks that wait.
func (p *Provider) makeInbox(w http.ResponseWriter, r *http.Request) {
	owner, token := peerOf(r), r.PathValue("token")
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.inboxes[token]
	switch {
	case p.owners[owner] == 0:
		refuse(w, http.StatusForbidden, "not_an_owner")
		return
	case !tokenOK(token): // SECURITY: the name becomes a file name (CWE-22)
		refuse(w, http.StatusBadRequest, "bad_request")
		return
	case b != nil && b.Owner != owner:
		refuse(w, http.StatusConflict, "key_in_use")
		return
	case b == nil && p.opt.Prices != (Prices{}):
		refuse(w, http.StatusForbidden, "inboxes_not_sold")
		return
	}
	if b == nil {
		n := 0
		for _, x := range p.inboxes {
			if x.Owner == owner {
				n++
			}
		}
		if n >= maxInboxes {
			refuse(w, http.StatusInsufficientStorage, "too_many_inboxes")
			return
		}
		b = &inbox{Owner: owner, Letters: []letter{}}
		if p.saveInbox(token, b) != nil {
			refuse(w, http.StatusInternalServerError, "write_failed")
			return
		}
		p.inboxes[token] = b
		p.opt.Logf("peerhost inbox=%s owner=%s outcome=made", token[:8], owner)
	}
	out := make([]string, len(b.Letters))
	for i, l := range b.Letters {
		out[i] = l.Block
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// putAnswer answers POST /v1/peer/inboxes/{token}: anybody with a key and the name of the inbox leaves one sealed answer.
func (p *Provider) putAnswer(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if r.ContentLength < 1 || r.ContentLength > maxAnswer {
		refuse(w, http.StatusRequestEntityTooLarge, "too_big")
		return
	}
	if !p.opt.Meter.OpenFor(lendlimits.Storage) {
		refuse(w, http.StatusServiceUnavailable, "closed")
		return
	}
	// SECURITY: people who fill in forms have the places of visitors, not those of the owners (CWE-400).
	leave, ok := p.visitors.enter(peerOf(r))
	if !ok {
		refuse(w, http.StatusServiceUnavailable, "busy")
		return
	}
	defer leave()
	// SECURITY: the place is booked before the bytes are read, so many answers at once cannot pass the caps (CWE-367, CWE-770).
	if status, code := p.bookAnswer(token); code != "" {
		refuse(w, status, code)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAnswer))
	c := sharestore.CIDOf(sharestore.CodecRaw, body)
	code := ""
	if err != nil || int64(len(body)) != r.ContentLength {
		code = "read_failed"
	} else if err := p.opt.Pool.Write(c, body); err != nil {
		code = err.Error()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.inboxes[token]
	if b == nil { // removed meanwhile
		refuse(w, http.StatusNotFound, "no_inbox")
		return
	}
	b.coming = max(0, b.coming-1) // it is 0 when the inbox was removed and made again meanwhile
	if code != "" {
		status := http.StatusServiceUnavailable
		if code == "read_failed" {
			status = http.StatusBadRequest
		} else if code == "store_full" {
			status = http.StatusInsufficientStorage
		}
		refuse(w, status, code)
		return
	}
	l := letter{c.String(), int64(len(body))}
	if !slices.Contains(b.Letters, l) { // the same answer again is one answer
		b.Letters = append(b.Letters, l)
		if p.saveInbox(token, b) != nil {
			b.Letters = b.Letters[:len(b.Letters)-1]
			refuse(w, http.StatusInternalServerError, "write_failed")
			return
		}
		p.countLetters(b.Owner, []letter{l}, 1)
	}
	w.WriteHeader(http.StatusOK)
}

// bookAnswer checks every cap and keeps a place for one answer.
func (p *Provider) bookAnswer(token string) (status int, code string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.inboxes[token]
	if b == nil || p.owners[b.Owner] == 0 || p.opt.Prices != (Prices{}) {
		return http.StatusNotFound, "no_inbox"
	}
	if now := p.opt.Now(); now.Sub(b.minute) >= time.Minute || now.Before(b.minute) {
		b.minute, b.recent = now, 0
	}
	if b.recent++; b.recent > answerRate {
		return http.StatusTooManyRequests, "too_many_answers"
	}
	if len(b.Letters)+b.coming >= maxAnswers || b.bytes()+maxAnswer > maxInbox || p.used(b.Owner)+maxAnswer > p.owners[b.Owner] {
		return http.StatusInsufficientStorage, "inbox_full"
	}
	b.coming++
	return 0, ""
}

// takeAnswers answers POST /v1/peer/inboxes/{token}/taken with a JSON list of blocks: the owner has them, they may go.
func (p *Provider) takeAnswers(w http.ResponseWriter, r *http.Request) {
	var done []string
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAnswers*80))
	if err != nil || strictJSON(body, &done) != nil {
		refuse(w, http.StatusBadRequest, "bad_request")
		return
	}
	p.changeInbox(w, r, func(b *inbox) *inbox {
		gone := make(map[string]bool, len(done))
		for _, d := range done {
			gone[d] = true
		}
		n := *b
		n.Letters = slices.DeleteFunc(slices.Clone(b.Letters), func(l letter) bool { return gone[l.Block] })
		return &n
	})
}

// dropInbox answers DELETE /v1/peer/inboxes/{token}: the inbox and all that waits in it go.
func (p *Provider) dropInbox(w http.ResponseWriter, r *http.Request) {
	p.changeInbox(w, r, func(*inbox) *inbox { return nil })
}

// changeInbox replaces an inbox of the caller, on the disk first. Blocks without a reader are removed by Clean.
func (p *Provider) changeInbox(w http.ResponseWriter, r *http.Request, f func(*inbox) *inbox) {
	token := r.PathValue("token")
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.inboxes[token]
	if b == nil || b.Owner != peerOf(r) {
		refuse(w, http.StatusNotFound, "no_inbox")
		return
	}
	n := f(b)
	var err error
	if n != nil {
		err = p.saveInbox(token, n)
	} else if err = os.Remove(p.inboxFile(token)); errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		refuse(w, http.StatusInternalServerError, "write_failed")
		return
	}
	p.countLetters(b.Owner, b.Letters, -1)
	if n == nil {
		delete(p.inboxes, token)
		p.opt.Logf("peerhost inbox=%s owner=%s outcome=removed", token[:8], b.Owner)
	} else {
		p.countLetters(n.Owner, n.Letters, 1)
		p.inboxes[token] = n
	}
	w.WriteHeader(http.StatusOK)
}

// Inbox makes the inbox, if it is not there, and returns the blocks that wait in it.
func (c *Client) Inbox(ctx context.Context, token string) ([]sharestore.CID, error) {
	b, err := c.do(ctx, http.MethodPut, pathInboxes+token, nil, maxAnswers*80)
	if err != nil {
		return nil, err
	}
	var list []string
	if strictJSON(b, &list) != nil || len(list) > maxAnswers {
		return nil, errors.New("the provider gave a wrong answer")
	}
	return parseCIDs(list)
}

// Answer leaves one sealed answer.
func (c *Client) Answer(ctx context.Context, token string, sealed []byte) error {
	_, err := c.do(ctx, http.MethodPost, pathInboxes+token, sealed, 1024)
	return err
}

// Taken removes answers that the owner has.
func (c *Client) Taken(ctx context.Context, token string, cids []sharestore.CID) error {
	b, err := json.Marshal(cidTexts(cids))
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, pathInboxes+token+"/taken", b, 1024)
	return err
}

// DropInbox removes the inbox with all that waits in it.
func (c *Client) DropInbox(ctx context.Context, token string) error {
	_, err := c.do(ctx, http.MethodDelete, pathInboxes+token, nil, 1024)
	return err
}
