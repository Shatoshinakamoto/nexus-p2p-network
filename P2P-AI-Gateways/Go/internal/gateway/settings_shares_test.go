// settings_shares_test.go -- tests of the NEXUS settings share relay (settings_shares.go): off by default, the
// put/get/revoke life cycle, expiry, use limits, input checks and the keys mode.
package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	shareID     = "0123456789abcdef0123456789abcdef"
	shareRevoke = "fedcba9876543210fedcba9876543210"
)

func shareReq(t *testing.T, e *env, method, id string, body []byte, hdr map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+settingsSharePath+id, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(r.Body)
	return r, b.Bytes()
}

func putHeaders(expires time.Time, uses int) map[string]string {
	h := sha256.Sum256([]byte(shareRevoke))
	return map[string]string{
		"X-Share-Expires":     strconv.FormatInt(expires.Unix(), 10),
		"X-Share-Max-Uses":    strconv.Itoa(uses),
		"X-Share-Revoke-Hash": hex.EncodeToString(h[:]),
	}
}

func envelope() []byte { return append([]byte("NXE"), bytes.Repeat([]byte{7}, 60)...) }

func TestSettingsSharesOffByDefault(t *testing.T) {
	e := setup(t, nil)
	r, _ := shareReq(t, e, "GET", shareID, nil, nil)
	if r.StatusCode != 404 || e.gw.shares != nil {
		t.Fatalf("off by default: %d", r.StatusCode)
	}
}

func TestSettingsSharesLifeCycle(t *testing.T) {
	e := setup(t, func(c *Config) { c.SettingsShares = "open" })
	now := time.Now()
	r, _ := shareReq(t, e, "PUT", shareID, envelope(), putHeaders(now.Add(time.Hour), 2))
	if r.StatusCode != 201 {
		t.Fatalf("put %d", r.StatusCode)
	}
	if r, _ := shareReq(t, e, "PUT", shareID, envelope(), putHeaders(now.Add(time.Hour), 2)); r.StatusCode != 409 {
		t.Fatalf("second put %d", r.StatusCode)
	}
	for i := 0; i < 2; i++ {
		r, b := shareReq(t, e, "GET", shareID, nil, nil)
		if r.StatusCode != 200 || !bytes.Equal(b, envelope()) || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("get %d: %d", i, r.StatusCode)
		}
	}
	if r, _ := shareReq(t, e, "GET", shareID, nil, nil); r.StatusCode != 404 {
		t.Fatalf("used up: %d", r.StatusCode)
	}
	// Revoke: wrong token refused, right token removes.
	shareReq(t, e, "PUT", shareID, envelope(), putHeaders(now.Add(time.Hour), 0))
	if r, _ := shareReq(t, e, "DELETE", shareID, nil, map[string]string{"X-Share-Revoke-Token": strings.Repeat("0", 32)}); r.StatusCode != 403 {
		t.Fatalf("wrong token %d", r.StatusCode)
	}
	if r, _ := shareReq(t, e, "DELETE", shareID, nil, map[string]string{"X-Share-Revoke-Token": strings.ToUpper(shareRevoke)}); r.StatusCode != 204 {
		t.Fatalf("revoke %d", r.StatusCode)
	}
	if r, _ := shareReq(t, e, "GET", shareID, nil, nil); r.StatusCode != 404 {
		t.Fatalf("after revoke %d", r.StatusCode)
	}
	// Expiry.
	shareReq(t, e, "PUT", shareID, envelope(), putHeaders(now.Add(time.Hour), 0))
	e.gw.shares.now = func() time.Time { return now.Add(2 * time.Hour) }
	if r, _ := shareReq(t, e, "GET", shareID, nil, nil); r.StatusCode != 404 {
		t.Fatalf("expired %d", r.StatusCode)
	}
}

func TestSettingsSharesInputChecks(t *testing.T) {
	e := setup(t, func(c *Config) { c.SettingsShares = "open" })
	now := time.Now()
	cases := []struct {
		id   string
		body []byte
		hdr  map[string]string
		want int
	}{
		{"../../etc/passwd", envelope(), putHeaders(now.Add(time.Hour), 0), 400},
		{"ABCDEF0123456789ABCDEF0123456789", envelope(), putHeaders(now.Add(time.Hour), 0), 400},
		{shareID, []byte("not an envelope at all, plain text here........"), putHeaders(now.Add(time.Hour), 0), 400},
		{shareID, envelope(), putHeaders(now.Add(40*24*time.Hour), 0), 400},
		{shareID, envelope(), putHeaders(now.Add(-time.Minute), 0), 400},
		{shareID, append([]byte("NXE"), make([]byte, shareMaxBody)...), putHeaders(now.Add(time.Hour), 0), 413},
	}
	for i, c := range cases {
		if r, _ := shareReq(t, e, "PUT", c.id, c.body, c.hdr); r.StatusCode != c.want {
			t.Fatalf("case %d: %d, want %d", i, r.StatusCode, c.want)
		}
	}
	bad := putHeaders(now.Add(time.Hour), 0)
	bad["X-Share-Revoke-Hash"] = "zz"
	if r, _ := shareReq(t, e, "PUT", shareID, envelope(), bad); r.StatusCode != 400 {
		t.Fatalf("bad hash %d", r.StatusCode)
	}
}

func TestSettingsSharesKeysMode(t *testing.T) {
	e := setup(t, func(c *Config) { c.SettingsShares = "keys" })
	r, _ := shareReq(t, e, "PUT", shareID, envelope(), putHeaders(time.Now().Add(time.Hour), 0))
	if r.StatusCode != 401 {
		t.Fatalf("keys mode without a key: %d", r.StatusCode)
	}
	h := putHeaders(time.Now().Add(time.Hour), 0)
	h["Authorization"] = "Bearer " + adminKey
	if r, _ := shareReq(t, e, "PUT", shareID, envelope(), h); r.StatusCode != 201 {
		t.Fatalf("keys mode with a key: %d", r.StatusCode)
	}
}

func TestSettingsSharesConfigChecked(t *testing.T) {
	c := DefaultConfig()
	c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
	c.SettingsShares = "everyone"
	if err := c.Validate(); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

// TestSettingsSharesSurviveRestart: with GATEWAY_SETTINGS_SHARES_DIR a share, its use count and a revoke all
// outlive a restart; files are owner-only; expired, damaged and orphaned files are removed on load.
func TestSettingsSharesSurviveRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shares")
	e := setup(t, func(c *Config) { c.SettingsShares = "open"; c.SettingsSharesDir = dir })
	if err := e.gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if r, _ := shareReq(t, e, "PUT", shareID, envelope(), putHeaders(now.Add(time.Hour), 2)); r.StatusCode != 201 {
		t.Fatalf("put %d", r.StatusCode)
	}
	if r, _ := shareReq(t, e, "GET", shareID, nil, nil); r.StatusCode != 200 {
		t.Fatalf("get %d", r.StatusCode)
	}
	for _, f := range []string{shareID + ".nxe", shareID + ".json"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil || (!isWindows() && fi.Mode().Perm()&0o077 != 0) { // no Unix mode bits on Windows
			t.Fatalf("%s: %v %v", f, err, fi)
		}
	}
	// A second share that will be revoked, an expired one, a damaged one and a stray envelope.
	other := strings.Repeat("a", 32)
	shareReq(t, e, "PUT", other, envelope(), putHeaders(now.Add(time.Hour), 0))
	if r, _ := shareReq(t, e, "DELETE", other, nil, map[string]string{"X-Share-Revoke-Token": shareRevoke}); r.StatusCode != 204 {
		t.Fatalf("revoke %d", r.StatusCode)
	}
	expired := strings.Repeat("b", 32)
	_ = os.WriteFile(filepath.Join(dir, expired+".nxe"), envelope(), 0o600)
	h := sha256.Sum256([]byte(shareRevoke))
	_ = os.WriteFile(filepath.Join(dir, expired+".json"), []byte(`{"v":1,"expiresAt":1,"maxUses":0,"uses":0,"revokeHash":"`+hex.EncodeToString(h[:])+`"}`), 0o600)
	damaged := strings.Repeat("c", 32)
	_ = os.WriteFile(filepath.Join(dir, damaged+".nxe"), []byte("not an envelope at all, much too plain......"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, damaged+".json"), []byte(`{"v":1,"expiresAt":9999999999,"maxUses":0,"uses":0,"revokeHash":"`+hex.EncodeToString(h[:])+`"}`), 0o600)
	stray := strings.Repeat("d", 32)
	_ = os.WriteFile(filepath.Join(dir, stray+".nxe"), envelope(), 0o600)

	// "Restart": a fresh store on the same folder.
	s2 := newSettingsShares(10)
	n, err := s2.openDir(dir)
	if err != nil || n != 1 {
		t.Fatalf("reload: n=%d err=%v", n, err)
	}
	it := s2.items[shareID]
	if it == nil || it.uses != 1 || it.maxUses != 2 || !bytes.Equal(it.blob, envelope()) {
		t.Fatalf("reloaded share wrong: %+v", it)
	}
	for _, id := range []string{other, expired, damaged, stray} {
		if _, err := os.Stat(filepath.Join(dir, id+".nxe")); err == nil {
			t.Fatalf("%s left on disk", id)
		}
	}
	// The last allowed use after the restart deletes the files.
	e.gw.shares = s2
	if r, _ := shareReq(t, e, "GET", shareID, nil, nil); r.StatusCode != 200 {
		t.Fatalf("get after restart %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(dir, shareID+".json")); err == nil {
		t.Fatal("used-up share still on disk")
	}
}

func TestSettingsSharesDirMustBeAbsolute(t *testing.T) {
	_, err := ConfigFromEnv(func(k string) string {
		switch k {
		case "GATEWAY_ADMIN_KEY":
			return strings.Repeat("k", 24)
		case "GATEWAY_SETTINGS_SHARES":
			return "open"
		case "GATEWAY_SETTINGS_SHARES_DIR":
			return "relative/shares"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "SETTINGS_SHARES_DIR") {
		t.Fatalf("relative dir accepted: %v", err)
	}
}
