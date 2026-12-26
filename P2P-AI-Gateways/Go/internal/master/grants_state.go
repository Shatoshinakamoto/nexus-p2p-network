package master

// grants_state.go -- ADR-051 R-3 leaf slice extracted from gateway/master_grants.go.
//
// Purpose: pure grant-use record, revoked-id list validation, bounded request-body buffering, and
// deterministic sorted admin view formatting for master grants.
// Inputs / trust boundaries: configuration lists and HTTP request bodies are untrusted and bounded
// before allocation (CWE-20, CWE-400, CWE-770).
// Security controls: strict regex check for grant ids; bounded ReadAndRestoreBody with LimitReader;
// deterministic sorted output without exposing raw signatures or secrets (CWE-532).
// Dependencies: standard library only.

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// GrantUse is what a gateway remembers about a master grant it accepted.
type GrantUse struct {
	Scope    string `json:"scope"`
	Expires  int64  `json:"expires"`
	Uses     int64  `json:"uses"`
	LastUsed int64  `json:"last_used"`
}

// ValidateRevokedIDs checks that every non-empty comma-separated id matches idRe.
func ValidateRevokedIDs(raw string, idRe *regexp.Regexp) error {
	for _, id := range strings.Split(raw, ",") {
		if id = strings.TrimSpace(id); id != "" && !idRe.MatchString(id) {
			return errors.New("GATEWAY_MASTER_GRANTS_REVOKED must list grant ids like g-0123456789abcdef")
		}
	}
	return nil
}

// ReadAndRestoreBody reads at most maxBytes from r.Body for request hashing and restores r.Body.
func ReadAndRestoreBody(r *http.Request, maxBytes int64) ([]byte, bool) {
	if r.Body == nil {
		return nil, true
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, false
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b, true
}

// SortedGrantViews builds deterministic sorted grant and revocation slices for the admin endpoint.
func SortedGrantViews(seen map[string]*GrantUse, revoked map[string]bool) ([]map[string]any, []string) {
	out := make([]map[string]any, 0, len(seen))
	for id, u := range seen {
		out = append(out, map[string]any{
			"id": id, "scope": u.Scope, "expires": u.Expires,
			"uses": u.Uses, "last_used": u.LastUsed, "revoked": revoked[id],
		})
	}
	rev := make([]string, 0, len(revoked))
	for id := range revoked {
		rev = append(rev, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
	sort.Strings(rev)
	return out, rev
}
