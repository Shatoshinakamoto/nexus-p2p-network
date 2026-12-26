package peerhost

// guests.go -- an owner lets another key use a part of the owner's space.
//
// Purpose: the members of a shared page (pages.go) store under one key of the page. Without guests every provider would have to
// put that key on the owner list by hand. A guest never gets more than its owner has: what it stores counts for both.
//
// Inputs / trust boundaries: the request of an owner, known by the key of the session. The guest key and the size are UNTRUSTED.
//
// Security controls:
//   - CWE-862 / NIST AC-3: only a key on the provider's own list may invite; a guest may not, so access does not spread.
//   - CWE-639: an owner sees and ends only guests of their own; a key that somebody else uses is refused. A guest that the
//     provider puts on its own list is a guest no more: nobody else can end or is charged for what it stores.
//   - CWE-770: at most 64 guests for each owner, and their bytes count against the owner's space.
//   - No free ride: a provider that asks for money takes no guests, because the bill names the owner's key only (money.go).
//
// Dependencies: Go standard library.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const maxGuests = 64 // for each owner

// Guest is a key that may use a part of the space of Owner.
type Guest struct {
	Owner    string `json:"owner"`
	MaxBytes int64  `json:"max_bytes"`
}

func (p *Provider) guestFile() string { return filepath.Join(p.opt.Dir, "guests.json") }

func (p *Provider) loadGuests() error {
	b, err := os.ReadFile(p.guestFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || strictJSON(b, &p.guests) != nil || p.guests == nil {
		return errors.New("guests.json in the state folder is damaged")
	}
	// SECURITY: the provider's own list wins over an older invitation (CWE-639).
	n := len(p.guests)
	maps.DeleteFunc(p.guests, func(key string, _ Guest) bool { return p.owners[key] > 0 })
	if len(p.guests) != n {
		return p.saveGuests()
	}
	return nil
}

// payer is the owner whose space key uses: the key itself, or the owner who invited it. Callers hold p.mu.
func (p *Provider) payer(key string) string {
	if g, ok := p.guests[key]; ok && p.owners[key] == 0 {
		return g.Owner
	}
	return key
}

func (p *Provider) saveGuests() error {
	b, err := json.Marshal(p.guests)
	if err != nil {
		return err
	}
	return writeFile(p.guestFile(), b)
}

// limit is the space of a key: 0 for a key that may not store here. A guest whose owner left the list has none.
// Callers hold p.mu.
func (p *Provider) limit(key string) int64 {
	if n := p.owners[key]; n > 0 {
		return n
	}
	if g, ok := p.guests[key]; ok && p.opt.Prices == (Prices{}) {
		return min(g.MaxBytes, p.owners[g.Owner])
	}
	return 0
}

// fits says whether key may store more bytes. SECURITY: a guest must fit into its own part and into the owner's space
// (CWE-770). Callers hold p.mu.
func (p *Provider) fits(key string, more int64) bool {
	if p.used(key)+more > p.limit(key) {
		return false
	}
	g, ok := p.guests[key]
	return !ok || p.owners[key] > 0 || p.used(g.Owner)+more <= p.owners[g.Owner]
}

// putGuest answers PUT /v1/peer/guests/{key} with the body {"max_bytes":N}. The same request again changes the size.
func (p *Provider) putGuest(w http.ResponseWriter, r *http.Request) {
	owner, key := peerOf(r), r.PathValue("key")
	var req struct {
		MaxBytes int64 `json:"max_bytes"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
	b, kerr := hex.DecodeString(key)
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.owners[owner] == 0:
		refuse(w, http.StatusForbidden, "not_an_owner")
		return
	case err != nil || kerr != nil || len(b) != 32 || strings.ToLower(key) != key || strictJSON(body, &req) != nil || req.MaxBytes < 1:
		refuse(w, http.StatusBadRequest, "bad_request")
		return
	case p.opt.Prices != (Prices{}):
		refuse(w, http.StatusForbidden, "guests_not_sold")
		return
	}
	old, known := p.guests[key]
	if p.owners[key] > 0 || (known && old.Owner != owner) {
		refuse(w, http.StatusConflict, "key_in_use")
		return
	}
	n := 0
	for _, g := range p.guests {
		if g.Owner == owner {
			n++
		}
	}
	if !known && n >= maxGuests {
		refuse(w, http.StatusInsufficientStorage, "too_many_guests")
		return
	}
	p.guests[key] = Guest{owner, req.MaxBytes}
	if p.saveGuests() != nil {
		if delete(p.guests, key); known {
			p.guests[key] = old
		}
		refuse(w, http.StatusInternalServerError, "write_failed")
		return
	}
	p.opt.Logf("peerhost guest=%s owner=%s bytes=%d outcome=allowed", key, owner, req.MaxBytes)
	w.WriteHeader(http.StatusOK)
}

// dropGuest answers DELETE /v1/peer/guests/{key}: what the guest stored is let go, then the key.
func (p *Provider) dropGuest(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	p.making.Lock()
	defer p.making.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	old, ok := p.guests[key]
	if !ok || old.Owner != peerOf(r) || p.owners[key] > 0 { // SECURITY: the same answer for "no such guest" and "not yours" (CWE-204)
		refuse(w, http.StatusNotFound, "no_guest")
		return
	}
	for id, h := range p.holds {
		if h.Owner == key && !p.endHold(id) {
			refuse(w, http.StatusInternalServerError, "write_failed")
			return
		}
	}
	delete(p.pending, key)
	delete(p.guests, key)
	if p.saveGuests() != nil {
		p.guests[key] = old
		refuse(w, http.StatusInternalServerError, "write_failed")
		return
	}
	p.opt.Logf("peerhost guest=%s owner=%s outcome=removed", key, old.Owner)
	w.WriteHeader(http.StatusOK)
}

// AllowGuest lets key use up to max bytes of this owner's space.
func (c *Client) AllowGuest(ctx context.Context, key string, max int64) error {
	b, err := json.Marshal(map[string]int64{"max_bytes": max})
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPut, pathGuests+key, b, 1024)
	return err
}

// RemoveGuest ends that, and what the guest stored goes.
func (c *Client) RemoveGuest(ctx context.Context, key string) error {
	_, err := c.do(ctx, http.MethodDelete, pathGuests+key, nil, 1024)
	return err
}
