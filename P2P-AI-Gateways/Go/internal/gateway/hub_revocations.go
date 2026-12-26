// hub_revocations.go -- the community hub obeys the master's signed hub revocation list (CSH-18 reader side;
// docs/features/community-hub.md section 12; master side: the private master repository, master/registry/src/hub_authority.ts).
//
// Purpose: the master is the revocation authority of the community sharing hub. With GATEWAY_HUB_REVOCATIONS_URL and
// the pinned master key GATEWAY_HUB_REVOCATIONS_KEY set, this gateway polls GET <url>/v1/hub/revocations every
// GATEWAY_HUB_REVOCATIONS_POLL_SEC (default 300), verifies the list, and then:
//   - removes listings whose manifest CID or publisher key is revoked (local and learned; local manifest files too),
//   - refuses new listings of revoked items or publishers (403 revoked) on POST /v1/hub/listings,
//   - skips revoked items learned from federation members (hub_federation.go).
//
// The last good list is kept in GATEWAY_HUB_DIR/revocations.json and verified again at start.
//
// Inputs / trust boundaries: the master's answer is untrusted until its signature verifies with the pinned key. The
// URL is https (or loopback http for development); redirects are never followed.
// Security controls:
//   - CWE-345 / CWE-347 / NIST SC-13: Ed25519 over "NEXUS-SHARE-HUB-REVOCATIONS-V1\n" + the exact list bytes, with the
//     operator-pinned key only; separate domain prefix so no other master-signed list can pose as this one.
//   - CWE-294 (replay / rollback): newer-only; a list whose issued_at is not newer than the held one is ignored, and a
//     list more than 5 minutes in the future is refused.
//   - CWE-20: strict JSON (unknown fields refused), CIDs "b" + 58 base32, keys 64 hex, at most 100,000 entries.
//   - CWE-400: answers capped at 8 MiB, 10 s timeout. CWE-601 / CWE-918: no redirects; TLS 1.2+ (NIST SC-8).
//   - CWE-636: an unreachable master keeps the last good list (listings are not all hidden, revokes are not lost); a
//     stored list that no longer verifies stops start-up. CWE-532 / CWE-779: errors logged on change, without bodies.
//   - CWE-732: the stored list is written owner-only through writeFileAtomic in the owner-only hub folder.
//
// Dependencies: Go standard library only (crypto/ed25519).
package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	hubRevPrefix     = "NEXUS-SHARE-HUB-REVOCATIONS-V1\n"
	hubRevPath       = "/v1/hub/revocations"
	hubRevMaxAnswer  = 8 << 20
	hubRevMaxEntries = 100_000
	hubRevFuture     = 5 * time.Minute
)

var (
	hubRevCIDRe = regexp.MustCompile(`^b[a-z2-7]{58}$`)
	hubRevKeyRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// hubRevocations is the held list and the poll state.
type hubRevocations struct {
	mu      sync.Mutex
	key     ed25519.PublicKey
	url     string
	client  *http.Client
	issued  int64
	cids    map[string]bool
	pubs    map[string]bool
	lastOK  time.Time
	lastErr string
}

// hubRevList is the signed list (field order as the master's canonical JSON).
type hubRevList struct {
	CIDs       []string `json:"cids"`
	IssuedAt   int64    `json:"issued_at"`
	Publishers []string `json:"publishers"`
	V          int      `json:"v"`
}

func strictJSON(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// parseHubRevocations verifies a {"list","sig"} answer with the pinned key and parses the list.
//
// Security: the signature is checked over the exact list bytes before the list is parsed (CWE-347); then every field
// is allow-listed (CWE-20) and issued_at must not be in the future by more than 5 minutes (CWE-294).
func parseHubRevocations(raw []byte, key ed25519.PublicKey, now time.Time) (*hubRevList, error) {
	var doc struct {
		List string `json:"list"`
		Sig  string `json:"sig"`
	}
	if err := strictJSON(raw, &doc); err != nil {
		return nil, errors.New("bad answer")
	}
	sig, err := hex.DecodeString(doc.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || strings.ToLower(doc.Sig) != doc.Sig {
		return nil, errors.New("bad signature encoding")
	}
	// SECURITY: pinned master key, domain-separated message (CWE-345, CWE-347).
	if !ed25519.Verify(key, []byte(hubRevPrefix+doc.List), sig) {
		return nil, errors.New("signature does not verify with the pinned master key")
	}
	var l hubRevList
	if err := strictJSON([]byte(doc.List), &l); err != nil {
		return nil, errors.New("bad list")
	}
	if l.V != 1 || l.IssuedAt <= 0 || l.IssuedAt > now.Add(hubRevFuture).UnixMilli() {
		return nil, errors.New("bad list version or time")
	}
	if len(l.CIDs)+len(l.Publishers) > hubRevMaxEntries {
		return nil, errors.New("list too long")
	}
	for _, c := range l.CIDs {
		if !hubRevCIDRe.MatchString(c) {
			return nil, errors.New("bad cid in list")
		}
	}
	for _, p := range l.Publishers {
		if !hubRevKeyRe.MatchString(p) {
			return nil, errors.New("bad publisher in list")
		}
	}
	return &l, nil
}

// validateHubRevocations checks the reader switches at start (CWE-20, fail closed).
func (f FabricConfig) validateHubRevocations() error {
	if f.HubRevocationsURL == "" && f.HubRevocationsKey == "" {
		return nil
	}
	if !f.hubOn() {
		return errors.New("GATEWAY_HUB_REVOCATIONS_URL needs GATEWAY_HUB=on")
	}
	if f.HubRevocationsURL == "" || f.HubRevocationsKey == "" {
		return errors.New("GATEWAY_HUB_REVOCATIONS_URL and GATEWAY_HUB_REVOCATIONS_KEY go together")
	}
	u, err := url.Parse(f.HubRevocationsURL)
	// SECURITY: https, or loopback http for development; no credentials, query or fragment (CWE-319, CWE-522).
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" ||
		!(u.Scheme == "https" || (u.Scheme == "http" && loopbackURL(f.HubRevocationsURL))) {
		return errors.New("GATEWAY_HUB_REVOCATIONS_URL must be an https URL (http only on loopback) without user info, query or fragment")
	}
	if !hubRevKeyRe.MatchString(f.HubRevocationsKey) {
		return errors.New("GATEWAY_HUB_REVOCATIONS_KEY must be 64 lowercase hex (the master's hub authority public key)")
	}
	if f.HubRevocationsPollSec < 30 || f.HubRevocationsPollSec > 86400 {
		return errors.New("GATEWAY_HUB_REVOCATIONS_POLL_SEC must be 30-86400")
	}
	return nil
}

func newHubRevocations(f FabricConfig) *hubRevocations {
	k, _ := hex.DecodeString(f.HubRevocationsKey) // validated at start
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12} // SECURITY: NIST SC-8
	return &hubRevocations{key: ed25519.PublicKey(k), url: strings.TrimRight(f.HubRevocationsURL, "/"),
		cids: map[string]bool{}, pubs: map[string]bool{},
		client: &http.Client{Transport: tr, Timeout: 10 * time.Second,
			// SECURITY: never follow a redirect away from the pinned master (CWE-601, CWE-918).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// revoked reports whether a listing's CID or publisher is revoked. Safe with or without the hub lock held
// (lock order: share.mu before rev.mu).
func (r *hubRevocations) revoked(cid, publisher string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cids[cid] || r.pubs[publisher]
}

// apply installs a verified list when it is newer than the held one and removes revoked listings from the hub.
// Returns whether the list was installed and how many listings were removed.
func (g *Gateway) hubRevApply(l *hubRevList, raw []byte, now time.Time, store bool) (bool, int) {
	r := g.hubRev
	r.mu.Lock()
	// SECURITY: newer-only, so an old list cannot un-revoke an item (CWE-294).
	if l.IssuedAt <= r.issued {
		r.mu.Unlock()
		return false, 0
	}
	r.issued = l.IssuedAt
	r.cids, r.pubs = make(map[string]bool, len(l.CIDs)), make(map[string]bool, len(l.Publishers))
	for _, c := range l.CIDs {
		r.cids[c] = true
	}
	for _, p := range l.Publishers {
		r.pubs[p] = true
	}
	r.mu.Unlock()
	h := g.share
	h.mu.Lock()
	defer h.mu.Unlock()
	if store && h.dir != "" {
		if err := writeFileAtomic(filepath.Join(h.dir, "revocations.json"), raw); err != nil {
			log.Printf("community hub: could not store the revocation list")
		}
	}
	removed := 0
	for cid, x := range h.listings {
		if r.revoked(cid, x.Publisher) {
			local := x.Origin == ""
			h.removeLocked(cid)
			if local && h.dir != "" {
				_ = os.Remove(filepath.Join(h.dir, "manifests", cid+".json"))
			}
			removed++
		}
	}
	if removed > 0 {
		if err := h.saveLocked(now); err != nil {
			log.Printf("community hub: index write failed")
		}
		// SECURITY: counts only (CWE-532); the list itself is public on the master.
		log.Printf("community hub: revocation list applied, %d listing(s) removed", removed)
	}
	return true, removed
}

// hubRevLoadStored verifies and applies the stored list at start. A stored list that no longer verifies stops
// start-up (tampering, CWE-636); a missing file is fine.
func (g *Gateway) hubRevLoadStored(now time.Time) error {
	if g.share == nil || g.share.dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(g.share.dir, "revocations.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || len(raw) > hubRevMaxAnswer {
		return errors.New("stored hub revocation list unreadable")
	}
	l, err := parseHubRevocations(raw, g.hubRev.key, now)
	if err != nil {
		return fmt.Errorf("stored hub revocation list: %w", err)
	}
	g.hubRevApply(l, raw, now, false)
	return nil
}

// hubRevPoll fetches, verifies and applies the master's list once.
func (g *Gateway) hubRevPoll(now time.Time) error {
	r := g.hubRev
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url+hubRevPath, nil)
	if err != nil {
		return err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return errors.New("master unreachable")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, hubRevMaxAnswer+1))
	if err != nil || len(raw) > hubRevMaxAnswer {
		return errors.New("master answer too large or cut")
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("master answered %d", resp.StatusCode)
	}
	l, err := parseHubRevocations(raw, r.key, now)
	if err != nil {
		return err
	}
	g.hubRevApply(l, raw, now, true)
	r.mu.Lock()
	r.lastOK, r.lastErr = now, ""
	r.mu.Unlock()
	return nil
}

// hubRevLoop polls until the gateway stops; errors are logged when they change (CWE-779).
func (g *Gateway) hubRevLoop() {
	every := time.Duration(g.Cfg.Fabric.HubRevocationsPollSec) * time.Second
	poll := func() {
		if err := g.hubRevPoll(time.Now()); err != nil {
			r := g.hubRev
			r.mu.Lock()
			changed := r.lastErr != err.Error()
			r.lastErr = err.Error()
			r.mu.Unlock()
			if changed {
				log.Printf("community hub: revocation list: %v (keeping the last good list)", err)
			}
		}
	}
	poll()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-t.C:
			poll()
		}
	}
}
