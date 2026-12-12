// File: feed.go — the revocation feed for gateways that pin this account service directly (PRC-B-39; feature page
// P2P-AI docs/features/gateway-universal-accounts.md section 10).
//
// Purpose: a gateway inside a federation gets revocations through its hub (hub.go). A gateway that pins this service
// in GATEWAY_ACCOUNTS_HOMES without a hub got none, so a disabled account, a changed password or a signed-out session
// kept working there until its 5-minute tokens ran out. Such a gateway now polls
//
//	GET /v1/revocations?since=<unix>     Authorization: Bearer <that gateway's feed key>
//
// and gets the revocations of the last day for its own audience only: pairwise subjects (and pairwise session ids
// for one ended session), never account ids.
//
// Inputs: the feed key file (ACCOUNTS_GATEWAY_FEED_KEYS_FILE, operator-written, owner-only) and requests from
// gateways (untrusted until the key matches).
// Security controls:
//   - One key per gateway: the operator stores only SHA-256 digests ("<gateway id> <64 hex>"), compared in constant
//     time over every entry (CWE-208, CWE-256); a key reads only its own gateway's revocations, so one gateway cannot
//     learn another's pairwise ids (CWE-359, NIST AC-6). The key cannot read or change accounts.
//   - The digest file must be owner-only (CWE-732), at most 1,024 entries, each a valid gateway id; a digest equal to
//     the admin or hub key's is refused (key separation, NIST SP 800-57, CWE-321).
//   - Failures count against the per-IP limiter (CWE-307); answers are capped at MaxHubRevocations (CWE-770).
//
// Dependencies: Go standard library only.
package accounts

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// MaxFeedKeys bounds the feed key file.
const MaxFeedKeys = 1024

// FeedKey is one gateway's feed key digest.
type FeedKey struct {
	Aud string
	Sum [32]byte
}

// LoadFeedKeys reads ACCOUNTS_GATEWAY_FEED_KEYS_FILE: one "<gateway id> <sha256 hex of its feed key>" per line;
// blank lines and lines starting with # are skipped. adminKey and hubKey ("" = none) must not match any digest.
func LoadFeedKeys(path, issuer, adminKey, hubKey string) ([]FeedKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// SECURITY: owner-only file (CWE-732; DACL on Windows, perms.go).
	if err := checkPrivateFile(f); err != nil {
		return nil, err
	}
	adm, hub := sha256.Sum256([]byte(adminKey)), sha256.Sum256([]byte(hubKey))
	out := []FeedKey{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 4096)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 || !ValidAudience(parts[0], "") || parts[0] == issuer || len(parts[1]) != 64 {
			return nil, fmt.Errorf("line %d: want \"<gateway id> <64 hex sha256 of the feed key>\"", n)
		}
		b, err := hex.DecodeString(strings.ToLower(parts[1]))
		if err != nil {
			return nil, fmt.Errorf("line %d: the digest is not hex", n)
		}
		var k FeedKey
		k.Aud = parts[0]
		copy(k.Sum[:], b)
		if k.Sum == adm || (hubKey != "" && k.Sum == hub) {
			return nil, fmt.Errorf("line %d: a feed key must differ from the admin and hub keys", n)
		}
		if seen[k.Aud] {
			return nil, fmt.Errorf("line %d: gateway %s is listed twice", n, k.Aud)
		}
		seen[k.Aud] = true
		out = append(out, k)
		if len(out) > MaxFeedKeys {
			return nil, errors.New("more than 1024 feed keys")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New("the feed key file has a line longer than 4 KiB")
	}
	return out, nil
}

// FeedRevocations returns the revocations at or after since for one audience, and whether the answer was cut.
func (s *Service) FeedRevocations(aud string, since int64) ([]HubRevocation, bool) {
	out := []HubRevocation{}
	for _, r := range s.Store.Revocations(since) {
		if len(out) >= MaxHubRevocations {
			return out, true
		}
		// SECURITY: pairwise ids for this audience only (CWE-359).
		hr := HubRevocation{Aud: aud, Sub: s.Keys.PairwiseSubject(r.AccountID, aud), At: r.At}
		if r.SessionID != "" {
			hr.Sid = s.Keys.PairwiseSession(r.SessionID, aud)
		}
		out = append(out, hr)
	}
	return out, false
}

// EnableFeed turns on GET /v1/revocations with the keys from LoadFeedKeys. Call it before serving.
func (h *Server) EnableFeed(keys []FeedKey) {
	h.feedKeys = keys
	h.mux.HandleFunc("GET /v1/revocations", h.feedRevocations)
}

func (h *Server) feedRevocations(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if h.limits.blocked(ip) {
		writeErr(w, &Error{Status: 429, Code: "slow_down", Msg: "too many requests; try again later", RetryAfter: 60})
		return
	}
	sum := sha256.Sum256([]byte(bearer(r)))
	aud := ""
	// SECURITY: every entry compared in constant time, no early exit (CWE-208).
	for _, k := range h.feedKeys {
		if subtle.ConstantTimeCompare(sum[:], k.Sum[:]) == 1 {
			aud = k.Aud
		}
	}
	if aud == "" {
		h.limits.take(ip)
		h.S.audit("feed_refused", "ip", ip)
		writeErr(w, errf(401, "unauthorized", "gateway feed key required"))
		return
	}
	since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if err != nil || since < 0 {
		writeErr(w, errf(400, "invalid_request", "since must be a Unix time"))
		return
	}
	now := h.S.Now().Unix()
	out, more := h.S.FeedRevocations(aud, since)
	writeJSON(w, 200, map[string]any{"now": now, "aud": aud, "revocations": out, "more": more})
}
