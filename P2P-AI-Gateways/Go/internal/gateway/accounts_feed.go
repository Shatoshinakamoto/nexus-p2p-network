// accounts_feed.go -- revocations for gateways that pin an account service directly, without a federation hub
// (PRC-B-39; docs/features/gateway-universal-accounts.md section 10; account-service side internal/accounts/feed.go).
//
// Purpose: a hub member learns revocations from its hub (federation_member.go fed_accounts / fed_acct_sessions). A
// gateway that lists homes in GATEWAY_ACCOUNTS_HOMES and has no hub learned none, so a disabled account or a
// signed-out session kept working here until its 5-minute tokens expired. With GATEWAY_ACCOUNTS_FEED_KEY (or _FILE)
// set, this gateway polls each pinned home's GET /v1/revocations every GATEWAY_ACCOUNTS_FEED_POLL_SEC (default 30)
// and applies account and session revocations at once.
//
// Inputs / trust boundaries: answers from the homes the operator pinned (https only, except loopback for
// development; parseAccountHomes). Every entry is re-checked (pairwise subject and session formats, time within the
// last day) before use (CWE-20).
// Security controls:
//   - CWE-613 / NIST AC-2(3): revocations arrive within one poll interval instead of up to the token lifetime.
//   - CWE-636 (fail closed, opt-in by default value): when a home's feed has not answered for
//     GATEWAY_ACCOUNTS_FEED_MAX_STALE_SEC (default 600; 0 = never refuse), tokens of that home are refused with 503
//     until it answers again; before the first answer they are refused too.
//   - The feed key is a secret (32+ characters, from a file) that must differ from every other gateway secret
//     (NIST SP 800-57, CWE-321); it is sent only to the pinned homes, over TLS 1.2+ (NIST SC-8), never on a redirect
//     (CWE-601); answers are capped at 4 MiB (CWE-400) and errors are logged without the key (CWE-532).
//
// Dependencies: Go standard library only.
package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

const acctFeedMaxAnswer = 4 << 20

// acctFeed is the poll state of every pinned home.
type acctFeed struct {
	mu     sync.Mutex
	client *http.Client
	homes  map[string]*acctFeedHome // by issuer
}

type acctFeedHome struct {
	since   int64
	lastOK  time.Time
	lastErr string
	applied int64
}

func newAcctFeed(homes []acctHome) *acctFeed {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12} // SECURITY: NIST SC-8
	f := &acctFeed{homes: map[string]*acctFeedHome{}, client: &http.Client{Transport: tr, Timeout: 10 * time.Second,
		// SECURITY: never follow a redirect away from the pinned home (CWE-601, SSRF).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for _, h := range homes {
		f.homes[h.issuer] = &acctFeedHome{}
	}
	return f
}

// acctFeedStale reports whether tokens of issuer must be refused because its feed is stale (see the file header).
func (g *Gateway) acctFeedStale(issuer string, now time.Time) bool {
	f := g.acctFeed
	if f == nil || g.Cfg.AccountsFeedMaxStaleSec <= 0 {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.homes[issuer]
	if h == nil {
		return false // a hub-announced home: the hub carries its revocations
	}
	return h.lastOK.IsZero() || now.Sub(h.lastOK) > time.Duration(g.Cfg.AccountsFeedMaxStaleSec)*time.Second
}

// acctFeedLoop polls every pinned home until the gateway stops.
func (g *Gateway) acctFeedLoop() {
	every := time.Duration(g.Cfg.AccountsFeedPollSec) * time.Second
	g.acctFeedPollAll()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-t.C:
			g.acctFeedPollAll()
		}
	}
}

// acctFeedPollAll polls each pinned home once.
func (g *Gateway) acctFeedPollAll() {
	for _, h := range g.acctHomes {
		if err := g.acctFeedPoll(h.issuer, time.Now()); err != nil {
			g.acctFeed.mu.Lock()
			fh := g.acctFeed.homes[h.issuer]
			changed := fh != nil && fh.lastErr != err.Error()
			if fh != nil {
				fh.lastErr = err.Error()
			}
			g.acctFeed.mu.Unlock()
			if changed { // log on change only, so an outage does not flood the log (CWE-779)
				log.Printf("gateway: account revocation feed of %s: %v", h.issuer, err)
			}
		}
	}
}

// acctFeedPoll reads one home's revocations since the last answer (pages while it says more) and applies them.
func (g *Gateway) acctFeedPoll(issuer string, now time.Time) error {
	f := g.acctFeed
	f.mu.Lock()
	fh := f.homes[issuer]
	if fh == nil {
		f.mu.Unlock()
		return errors.New("not a pinned home")
	}
	since := fh.since
	f.mu.Unlock()
	if since == 0 {
		since = now.Add(-24 * time.Hour).Unix() // first look: everything the home still keeps
	}
	applied := int64(0)
	for page := 0; page < 16; page++ {
		ans, err := g.acctFeedGet(issuer, since)
		if err != nil {
			return err
		}
		for _, r := range ans.Revocations {
			// SECURITY: allow-listed fields, own audience only, time within the last day (CWE-20, CWE-345).
			if r.Aud != g.Cfg.GatewayID || !acctSubRe.MatchString(r.Sub) || (r.Sid != "" && !acctSidRe.MatchString(r.Sid)) ||
				r.At < now.Add(-24*time.Hour).Unix() || r.At > now.Add(time.Minute).Unix() {
				continue
			}
			if r.Sid != "" {
				g.revokeSession(issuer, r.Sub, r.Sid, r.At, now)
			} else {
				g.revokeAccount(issuer, r.Sub, r.At, now)
			}
			applied++
		}
		next := ans.Now
		if ans.More && len(ans.Revocations) > 0 {
			next = ans.Revocations[len(ans.Revocations)-1].At
			if next <= since {
				next = since + 1
			}
			since = next
			continue
		}
		since = next
		break
	}
	f.mu.Lock()
	fh.since, fh.lastOK, fh.lastErr = since, now, ""
	fh.applied += applied
	f.mu.Unlock()
	return nil
}

type acctFeedAnswer struct {
	Now         int64 `json:"now"`
	More        bool  `json:"more"`
	Revocations []struct {
		Aud string `json:"aud"`
		Sub string `json:"sub"`
		Sid string `json:"sid"`
		At  int64  `json:"at"`
	} `json:"revocations"`
}

func (g *Gateway) acctFeedGet(issuer string, since int64) (*acctFeedAnswer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/v1/revocations?since="+strconv.FormatInt(since, 10), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.Cfg.AccountsFeedKey)
	resp, err := g.acctFeed.client.Do(req)
	if err != nil {
		return nil, errors.New("account service unreachable")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, acctFeedMaxAnswer+1))
	if err != nil || len(data) > acctFeedMaxAnswer {
		return nil, errors.New("account service answer too large or cut")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("account service answered %d", resp.StatusCode)
	}
	var ans acctFeedAnswer
	if json.Unmarshal(data, &ans) != nil {
		return nil, errors.New("account service answer is not JSON")
	}
	return &ans, nil
}

// acctFeedStatus is the feed's state for the admin status page.
func (g *Gateway) acctFeedStatus() []Map {
	if g.acctFeed == nil {
		return nil
	}
	g.acctFeed.mu.Lock()
	defer g.acctFeed.mu.Unlock()
	out := []Map{}
	for iss, h := range g.acctFeed.homes {
		m := Map{"home": iss, "applied": h.applied}
		if !h.lastOK.IsZero() {
			m["last_sync"] = h.lastOK.UTC().Format(time.RFC3339)
		}
		if h.lastErr != "" {
			m["last_error"] = h.lastErr
		}
		out = append(out, m)
	}
	return out
}

// handleAcctFeedView answers GET /v1/admin/accounts/feed: whether the feed is on, the stale limit, and per pinned home
// the last good sync, the last error and the revocations applied. Admin only (adminGuard checked the key first);
// it shows home URLs and counts, never subjects or keys (CWE-200).
func (g *Gateway) handleAcctFeedView(w http.ResponseWriter, r *http.Request) *apiErr {
	if r.Method != http.MethodGet {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	homes := g.acctFeedStatus()
	sort.Slice(homes, func(a, b int) bool { return homes[a]["home"].(string) < homes[b]["home"].(string) })
	send(w, 200, Map{"enabled": g.acctFeed != nil, "max_stale_sec": g.Cfg.AccountsFeedMaxStaleSec, "homes": homes}, nil)
	return nil
}
