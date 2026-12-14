// File: federation_hub_accounts.go — the federation hub carries universal accounts to its members
// (ADR-030 phase A2b, docs/features/gateway-universal-accounts.md section 9).
//
// A hub with GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME runs beside an account service (cmd/p2p-accounts):
//
//	member --heartbeat capacity record {accounts_audience: <its GATEWAY_ID>}--> hub (bound, unique)
//	hub --PUT /v1/hub/audiences [approved members' ids (+ the hub's own)]--> account service
//	hub --GET /v1/hub/revocations?since=--> account service: [(aud, pairwise sub, at)]
//	hub --signed fed_accounts {home: {issuer, key}, revoked: [{sub, at}]}--> each member, next heartbeat
//
// The member (federation_member.go acceptAccounts) then accepts sign-ins from that home without a
// GATEWAY_ACCOUNTS_HOMES entry and refuses tokens issued at or before a revocation, within one
// sync interval (5 s) plus one heartbeat of the account being disabled, deleted or its password
// changed. With ACCOUNTS_AUDIENCES=hub the account service only issues tokens for the listed gateways.
//
// Inputs / trust boundaries:
//   - Capacity records are untrusted: the audience a member names is format-checked, may not be the
//     hub's own id, is unique among members and is fixed once bound (only a new approval frees it).
//   - The account service is trusted by the hub operator (it runs beside the hub). Its answers are
//     still size-bounded and checked field by field (CWE-20), and only audiences the hub listed are used.
//
// Security controls:
//   - NIST SC-8, SC-13, CWE-345: the home key reaches members only inside a hub-signed command
//     (Ed25519, P2PFED-CMD-V1, 120 s lifetime) verified against the hub key the member pinned.
//   - CWE-359: each member gets only the pairwise subjects of its own audience.
//   - NIST SP 800-57, CWE-321: the hub key for the service is its own secret (validHubAccountsConfig).
//   - CWE-319: the service URL is https (loopback http for development only, INSECURE — DEV ONLY);
//     TLS 1.2 minimum; redirects are not followed (CWE-601, SSRF hardening).
//   - CWE-770, CWE-400: answers at most 4 MiB, at most 256 revocations per command, at most 1024
//     waiting per member; a request times out after 10 s.
//   - NIST AU-2, CWE-532: sync failures are logged with the reason only, never the hub key.
//
// Dependencies: Go standard library; internal/accounts for the audience and subject formats.
package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

const (
	// fedAccountsFeature is the hello answer feature of a hub that announces an account service.
	fedAccountsFeature = "accounts_v1"
	// hubAcctInterval is how often the hub lists its gateways and reads revocations.
	hubAcctInterval = 5 * time.Second
	// hubAcctMaxAnswer bounds an answer from the account service (4096 triples fit easily).
	hubAcctMaxAnswer = 4 << 20
	// hubAcctPerCommand bounds the revocations in one fed_accounts command.
	hubAcctPerCommand = 256
	// hubAcctMaxWaiting bounds the revocations waiting for one member's heartbeat.
	hubAcctMaxWaiting = 1024
	// hubAcctFirstLook is how far back the first revocation read goes: the longest token lifetime.
	hubAcctFirstLook = 11 * time.Minute
)

// acctSubRe is a pairwise subject as accounts.PairwiseSubject makes it.
var acctSubRe = regexp.MustCompile(`^u_[a-z2-7]{26}$`)

// acctRev is one revocation for one member.
type acctRev struct {
	sub string
	sid string // PRC-B-39: pairwise session id of a session revocation; "" = the whole account
	at  int64
}

// hubAcct is the account service beside the hub.
type hubAcct struct {
	home   acctHome
	keyB64 string // the home's public key, base64url, as announced
	secret string // ACCOUNTS_HUB_KEY of the service; SECURITY: never logged or returned
	client *http.Client

	mu      sync.Mutex
	since   int64
	lastOK  time.Time
	lastErr string
	passed  int64 // revocations handed to members since start
	// seen remembers recent (audience, subject, time) triples so a re-read is not sent twice.
	seen map[string]int64
}

// newHubAcct reads the hub's account settings (already validated by validHubAccountsConfig).
func newHubAcct(c Config) (*hubAcct, error) {
	homes, err := parseAccountHomes([]string{c.FederationHubAccountsHome})
	if err != nil {
		return nil, err
	}
	a := &hubAcct{home: homes[0], secret: c.FederationHubAccountsKey, seen: map[string]int64{}}
	for _, k := range homes[0].keys {
		a.keyB64 = base64.RawURLEncoding.EncodeToString(k)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12} // SECURITY: NIST SC-8
	a.client = &http.Client{Transport: tr, Timeout: 10 * time.Second,
		// SECURITY: never follow a redirect away from the configured service (CWE-601, SSRF).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return a, nil
}

func (a *hubAcct) status() Map {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := Map{"home": a.home.issuer, "revocations_passed": a.passed}
	if !a.lastOK.IsZero() {
		out["last_sync"] = a.lastOK.UTC().Format(time.RFC3339)
	}
	if a.lastErr != "" {
		out["last_error"] = a.lastErr
	}
	return out
}

// call sends one request to the account service and decodes the JSON answer into out.
func (a *hubAcct) call(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.home.issuer+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return errors.New("account service unreachable")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, hubAcctMaxAnswer+1))
	if err != nil || len(data) > hubAcctMaxAnswer {
		return errors.New("account service answer too large or cut")
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("account service answered %d", resp.StatusCode)
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("account service answer is not JSON")
	}
	return nil
}

// bindAudience binds the audience a member's record names to that member.
//
// SECURITY: a member cannot take the hub's id or another member's id (so it cannot collect another
// gateway's revocations, CWE-359), and cannot switch ids while approved: a new approval frees it.
func (h *fedHub) bindAudience(l *hubLink, aud string) {
	if h.acct == nil || aud == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.members[l.memberID]
	if !ok || rec.Status != "approved" || rec.Audience == aud {
		return
	}
	refuse := func(code string) {
		go h.audit("accounts_audience_refused", l.memberID, Map{"code": code})
	}
	switch {
	case rec.Audience != "":
		refuse("audience_changed")
		return
	case aud == h.hubID:
		refuse("audience_is_hub")
		return
	}
	for id, m := range h.members {
		if id != l.memberID && m.Audience == aud && m.Status != "revoked" {
			refuse("audience_taken")
			return
		}
	}
	if err := h.commitLocked(func() {
		rec.Audience = aud
		h.members[l.memberID] = rec
	}); err != nil {
		log.Printf("federation hub: could not record the account audience of member %s", l.memberID)
		return
	}
	l.acctSent = false
	go h.audit("accounts_audience_bound", l.memberID, Map{"audience": aud})
}

// queueAccountsLocked queues a fed_accounts command for l when it has not had the announcement in
// this session or revocations are waiting. Caller holds h.mu.
func (h *fedHub) queueAccountsLocked(l *hubLink) {
	if h.acct == nil {
		return
	}
	rec, ok := h.members[l.memberID]
	if !ok || rec.Status != "approved" || rec.Audience == "" || (l.acctSent && len(l.acctRevs) == 0 && len(l.acctSess) == 0) {
		return
	}
	if !l.acctSent || len(l.acctRevs) > 0 {
		n := min(len(l.acctRevs), hubAcctPerCommand)
		revs := make([]Map, 0, n)
		for _, r := range l.acctRevs[:n] {
			revs = append(revs, Map{"sub": r.sub, "at": r.at})
		}
		body := Map{"home": Map{"issuer": h.acct.home.issuer, "key": h.acct.keyB64}, "revoked": revs}
		if _, _, queued := h.enqueueLocked(l, "fed_accounts", body, false); queued {
			l.acctSent, l.acctRevs = true, l.acctRevs[n:]
		}
	}
	// PRC-B-39: session revocations go in their own command, after the home was announced, so a member that predates
	// them refuses only this command (unsupported_command) and still gets every account revocation.
	if l.acctSent && len(l.acctSess) > 0 {
		n := min(len(l.acctSess), hubAcctPerCommand)
		revs := make([]Map, 0, n)
		for _, r := range l.acctSess[:n] {
			revs = append(revs, Map{"sub": r.sub, "sid": r.sid, "at": r.at})
		}
		if _, _, queued := h.enqueueLocked(l, "fed_acct_sessions", Map{"issuer": h.acct.home.issuer, "revoked": revs}, false); queued {
			l.acctSess = l.acctSess[n:]
		}
	}
}

// acctLoop runs acctSync every hubAcctInterval until the gateway stops.
func (h *fedHub) acctLoop() {
	t := time.NewTicker(hubAcctInterval)
	defer t.Stop()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		h.acctSync(ctx)
		cancel()
		select {
		case <-h.g.stop:
			return
		case <-t.C:
		}
	}
}

// acctSync lists the hub's gateways at the account service and hands new revocations to members
// (and to the hub itself when it accepts account tokens). Errors are recorded for the admin view.
func (h *fedHub) acctSync(ctx context.Context) {
	a := h.acct
	if a == nil {
		return
	}
	// The audiences: approved members' bound ids, plus the hub's own when it accepts sign-ins.
	h.mu.Lock()
	owner := map[string]string{}
	auds := []string{}
	for id, m := range h.members {
		if m.Status == "approved" && m.Audience != "" {
			owner[m.Audience] = id
			auds = append(auds, m.Audience)
		}
	}
	h.mu.Unlock()
	self := h.g.Cfg.AccountsAccept == "on"
	if self {
		auds = append(auds, h.g.Cfg.GatewayID)
	}
	fail := func(err error) {
		a.mu.Lock()
		changed := a.lastErr != err.Error()
		a.lastErr = err.Error()
		a.mu.Unlock()
		if changed {
			log.Printf("federation hub: account service sync failed: %v", err)
		}
	}
	var put struct {
		Audiences int `json:"audiences"`
	}
	if err := a.call(ctx, http.MethodPut, "/v1/hub/audiences", Map{"audiences": auds}, &put); err != nil {
		fail(err)
		return
	}
	now := h.now()
	a.mu.Lock()
	since := a.since
	a.mu.Unlock()
	if since == 0 {
		since = now.Add(-hubAcctFirstLook).Unix()
	}
	var ans struct {
		Now         int64 `json:"now"`
		More        bool  `json:"more"`
		Revocations []struct {
			Aud string `json:"aud"`
			Sub string `json:"sub"`
			Sid string `json:"sid"` // PRC-B-39: set for a session revocation
			At  int64  `json:"at"`
		} `json:"revocations"`
	}
	if err := a.call(ctx, http.MethodGet, "/v1/hub/revocations?since="+strconv.FormatInt(since, 10), nil, &ans); err != nil {
		fail(err)
		return
	}
	next, passed := ans.Now, int64(0)
	if ans.More && len(ans.Revocations) > 0 {
		next = ans.Revocations[len(ans.Revocations)-1].At // page: ask again from the last one
	}
	a.mu.Lock()
	for k, t := range a.seen {
		if t < now.Add(-hubAcctFirstLook).Unix() {
			delete(a.seen, k)
		}
	}
	a.mu.Unlock()
	h.mu.Lock()
	for _, r := range ans.Revocations {
		// SECURITY: allow-listed fields (CWE-20): an audience the hub listed, a pairwise subject,
		// a time within the last day.
		if !acctSubRe.MatchString(r.Sub) || (r.Sid != "" && !acctSidRe.MatchString(r.Sid)) || r.At < now.Add(-24*time.Hour).Unix() || r.At > now.Add(time.Minute).Unix() {
			continue
		}
		key := r.Aud + "|" + r.Sub + "|" + r.Sid + "|" + strconv.FormatInt(r.At, 10)
		a.mu.Lock()
		_, dup := a.seen[key]
		if !dup && len(a.seen) < 4*accounts.MaxHubRevocations {
			a.seen[key] = r.At
		}
		a.mu.Unlock()
		if dup {
			continue
		}
		if self && r.Aud == h.g.Cfg.GatewayID {
			if r.Sid != "" {
				h.g.revokeSession(a.home.issuer, r.Sub, r.Sid, r.At, now)
				passed++
				continue
			}
			h.g.revokeAccount(a.home.issuer, r.Sub, r.At, now)
			passed++
			continue
		}
		mid, ok := owner[r.Aud]
		if !ok {
			continue
		}
		l := h.links[mid]
		if l == nil {
			continue // offline: its tokens cannot reach it through us, and they expire in minutes
		}
		if r.Sid != "" {
			if len(l.acctSess) >= hubAcctMaxWaiting {
				l.acctSess = l.acctSess[1:] // SECURITY: bounded (CWE-770)
			}
			l.acctSess = append(l.acctSess, acctRev{sub: r.Sub, sid: r.Sid, at: r.At})
			passed++
			continue
		}
		if len(l.acctRevs) >= hubAcctMaxWaiting {
			l.acctRevs = l.acctRevs[1:] // SECURITY: bounded (CWE-770); the oldest is closest to expiry
		}
		l.acctRevs = append(l.acctRevs, acctRev{sub: r.Sub, at: r.At})
		passed++
	}
	h.mu.Unlock()
	if ans.More && next <= since {
		next = since + 1 // more than one page in one second: move on rather than loop
	}
	if next <= 0 || next > now.Add(time.Minute).Unix() {
		next = now.Unix()
	}
	a.mu.Lock()
	// "since" is inclusive, so a revocation recorded later in the same second is still read next time.
	a.since, a.lastOK, a.lastErr, a.passed = next, now, "", a.passed+passed
	a.mu.Unlock()
}
