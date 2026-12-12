// File: session_revoke_test.go — tests of PRC-B-39 on the account service side: a pairwise session id in gateway
// tokens, a session revocation for every way a session ends, the gateway feed key file checks and the
// GET /v1/revocations feed (key check, audience isolation, rate limit).
package accounts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const feedKeyA = "feed-key-gw-a-0123456789abcdefghijklmnop"
const feedKeyB = "feed-key-gw-b-0123456789abcdefghijklmnop"

func feedLine(aud, key string) string {
	s := sha256.Sum256([]byte(key))
	return aud + " " + hex.EncodeToString(s[:]) + "\n"
}

func writeFeedFile(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "feed-keys")
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPairwiseSessionInTokens(t *testing.T) {
	f := newFixture(t, nil)
	id, _ := f.createAccount("sid@example.org")
	a := f.h.S.Store.accounts[id]
	_, x, e := f.h.S.NewSession(a, "p2p-ai-ide", "t", DefaultScopes, "127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	re := regexp.MustCompile(`^s_[a-z2-7]{26}$`)
	sidFor := func(aud string) string {
		tok, _, e := f.h.S.IssueAccess(x, aud, nil)
		if e != nil {
			t.Fatal(e)
		}
		c, err := Verify(tok, f.h.S.Keys.PublicKeys(), f.h.S.Cfg.Issuer, aud, f.now)
		if err != nil {
			t.Fatal(err)
		}
		return c.Sid
	}
	a1, b1 := sidFor("gw-a"), sidFor("gw-b")
	if !re.MatchString(a1) || !re.MatchString(b1) || a1 == b1 || strings.Contains(a1, x.ID) {
		t.Fatalf("gateway sids must be pairwise: %q %q (real %q)", a1, b1, x.ID)
	}
	if a1 != f.h.S.Keys.PairwiseSession(x.ID, "gw-a") || sidFor("gw-a") != a1 {
		t.Fatal("pairwise sid is not stable")
	}
	if own := sidFor(f.h.S.Cfg.Issuer); own != x.ID {
		t.Fatalf("own audience keeps the real sid: %q", own)
	}
}

func TestSessionEndRecordsRevocation(t *testing.T) {
	f := newFixture(t, nil)
	id, _ := f.createAccount("end@example.org")
	a := f.h.S.Store.accounts[id]
	_, x1, _ := f.h.S.NewSession(a, "p2p-ai-ide", "t", DefaultScopes, "127.0.0.1")
	_, x2, _ := f.h.S.NewSession(a, "p2p-ai-ide", "t", DefaultScopes, "127.0.0.1")
	f.now = f.now.Add(time.Minute)
	if !f.h.S.EndSession(id, x1.ID, "127.0.0.1") {
		t.Fatal("end session")
	}
	revs := f.h.S.Store.Revocations(0)
	if len(revs) != 1 || revs[0].SessionID != x1.ID || revs[0].AccountID != id || revs[0].At != f.now.Unix() {
		t.Fatalf("session revocation: %+v", revs)
	}
	// Another account's id cannot end the session (no revocation added).
	if f.h.S.EndSession("acct_nobody", x2.ID, "127.0.0.1") || len(f.h.S.Store.Revocations(0)) != 1 {
		t.Fatal("foreign end session")
	}
	// Survives a reload of the store (JSON field session_id).
	st, err := OpenStore(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if r := st.Revocations(0); len(r) != 1 || r[0].SessionID != x1.ID {
		t.Fatalf("reload: %+v", r)
	}
	// Revocations older than a day drop out on the next add.
	f.now = f.now.Add(25 * time.Hour)
	f.h.S.EndSession(id, x2.ID, "127.0.0.1")
	if r := f.h.S.Store.Revocations(0); len(r) != 1 || r[0].SessionID != x2.ID {
		t.Fatalf("day window: %+v", r)
	}
}

func TestLoadFeedKeys(t *testing.T) {
	good := "# gateways\n\n" + feedLine("gw-a", feedKeyA) + feedLine("gw-b", feedKeyB)
	keys, err := LoadFeedKeys(writeFeedFile(t, good, 0o600), "http://accounts.test", adminKey, hubKey)
	if err != nil || len(keys) != 2 || keys[0].Aud != "gw-a" || keys[1].Aud != "gw-b" {
		t.Fatalf("good file: %v %+v", err, keys)
	}
	// Windows: mode bits do not change the DACL checkPrivateFile reads (covered by perms_windows_test.go).
	if _, err := LoadFeedKeys(writeFeedFile(t, good, 0o644), "http://accounts.test", adminKey, ""); err == nil && runtime.GOOS != "windows" {
		t.Fatal("world-readable feed key file accepted")
	}
	for name, body := range map[string]string{
		"bad id":      feedLine("Bad Id", feedKeyA),
		"issuer":      feedLine("http://accounts.test", feedKeyA),
		"short":       "gw-a abcd\n",
		"not hex":     "gw-a " + strings.Repeat("z", 64) + "\n",
		"three parts": "gw-a " + strings.Repeat("a", 64) + " x\n",
		"twice":       feedLine("gw-a", feedKeyA) + feedLine("gw-a", feedKeyB),
		"admin key":   feedLine("gw-a", adminKey),
		"hub key":     feedLine("gw-a", hubKey),
		"long line":   strings.Repeat("x", 5000) + "\n",
	} {
		if _, err := LoadFeedKeys(writeFeedFile(t, body, 0o600), "http://accounts.test", adminKey, hubKey); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	var many strings.Builder
	for i := 0; i <= MaxFeedKeys; i++ {
		many.WriteString(feedLine("gw-"+strings.Repeat("a", 1)+hex.EncodeToString([]byte{byte(i >> 8), byte(i)}), "k"+string(rune('a'+i%26))+hex.EncodeToString([]byte{byte(i >> 8), byte(i)})))
	}
	if _, err := LoadFeedKeys(writeFeedFile(t, many.String(), 0o600), "http://accounts.test", adminKey, ""); err == nil {
		t.Fatal("more than MaxFeedKeys accepted")
	}
}

func TestRevocationFeed(t *testing.T) {
	f := newFixture(t, nil)
	if r, _ := f.do("GET", "/v1/revocations?since=0", feedKeyA, "", ""); r.StatusCode != 404 && r.StatusCode != 405 {
		t.Fatalf("feed answered before EnableFeed: %d", r.StatusCode)
	}
	keys, err := LoadFeedKeys(writeFeedFile(t, feedLine("gw-a", feedKeyA)+feedLine("gw-b", feedKeyB), 0o600), f.h.S.Cfg.Issuer, adminKey, "")
	if err != nil {
		t.Fatal(err)
	}
	f.h.EnableFeed(keys)
	for _, k := range []string{"", "wrong", adminKey} {
		if r, _ := f.do("GET", "/v1/revocations?since=0", k, "", ""); r.StatusCode != 401 {
			t.Fatalf("feed with key %q: %d", k, r.StatusCode)
		}
	}
	// The feed key cannot use the admin API.
	if r, _ := f.do("GET", "/v1/admin/accounts", feedKeyA, "", ""); r.StatusCode != 401 {
		t.Fatalf("feed key on the admin API: %d", r.StatusCode)
	}
	id, _ := f.createAccount("feed@example.org")
	a := f.h.S.Store.accounts[id]
	_, x, _ := f.h.S.NewSession(a, "p2p-ai-ide", "t", DefaultScopes, "127.0.0.1")
	f.now = f.now.Add(time.Minute)
	f.h.S.EndSession(id, x.ID, "127.0.0.1")
	f.now = f.now.Add(time.Minute)
	if e := f.h.S.SetDisabled(id, true, "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	type answer struct {
		Now         int64           `json:"now"`
		Aud         string          `json:"aud"`
		More        bool            `json:"more"`
		Revocations []HubRevocation `json:"revocations"`
	}
	get := func(key, since string) answer {
		r, body := f.do("GET", "/v1/revocations?since="+since, key, "", "")
		if r.StatusCode != 200 || strings.Contains(body, id) || strings.Contains(body, x.ID) {
			t.Fatalf("feed: %d %s", r.StatusCode, body)
		}
		var out answer
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ga, gb := get(feedKeyA, "0"), get(feedKeyB, "0")
	if ga.Aud != "gw-a" || gb.Aud != "gw-b" || len(ga.Revocations) != 2 || ga.More || ga.Now != f.now.Unix() {
		t.Fatalf("feed answer: %+v", ga)
	}
	sess, acct := ga.Revocations[0], ga.Revocations[1]
	if sess.Sid != f.h.S.Keys.PairwiseSession(x.ID, "gw-a") || sess.Sub != f.h.S.Keys.PairwiseSubject(id, "gw-a") || acct.Sid != "" {
		t.Fatalf("pairwise entries: %+v", ga.Revocations)
	}
	// Each key sees only its own audience's ids.
	for _, rv := range gb.Revocations {
		if rv.Aud != "gw-b" || rv.Sub == acct.Sub || (rv.Sid != "" && rv.Sid == sess.Sid) {
			t.Fatalf("audience isolation: %+v", gb.Revocations)
		}
	}
	if n := len(get(feedKeyA, "9999999999").Revocations); n != 0 {
		t.Fatalf("since filter: %d", n)
	}
	for _, s := range []string{"-1", "x", ""} {
		if r, _ := f.do("GET", "/v1/revocations?since="+s, feedKeyA, "", ""); r.StatusCode != 400 {
			t.Fatalf("since %q: %d", s, r.StatusCode)
		}
	}
	blocked := false
	for i := 0; i < 40 && !blocked; i++ {
		r, _ := f.do("GET", "/v1/revocations?since=0", "guess", "", "")
		blocked = r.StatusCode == 429
	}
	if !blocked {
		t.Fatal("feed key guessing is not rate limited")
	}
	if !strings.Contains(f.logs.String(), "feed_refused") {
		t.Fatal("refused feed calls are not audited")
	}
}
