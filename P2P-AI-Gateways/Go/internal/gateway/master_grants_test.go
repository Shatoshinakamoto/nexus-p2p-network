package gateway

// master_grants_test.go — tests for NR-13 RS-2b (master_grants.go): a valid master grant reads observe routes and
// (propose) runs dry runs; forged, wrong-gateway, expired, too-long, apply-scope, revoked, replayed, re-targeted and
// body-swapped requests are refused (CWE-347, CWE-294, NIST AC-6); settings checked at start.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type grantKit struct {
	master  ed25519.PrivateKey
	session ed25519.PrivateKey
}

func newGrantKit(t *testing.T) grantKit {
	t.Helper()
	_, m, _ := ed25519.GenerateKey(rand.Reader)
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	return grantKit{m, s}
}

func (k grantKit) masterPubHex() string {
	return hex.EncodeToString(k.master.Public().(ed25519.PublicKey))
}

// grantHeader signs payload fields (overrides merge into a valid default) with signer.
func (k grantKit) grantHeader(gw string, over Map, signer ed25519.PrivateKey) string {
	now := time.Now().Unix()
	p := Map{"v": 1, "id": "g-0123456789abcdef", "gateway": gw, "scope": "observe",
		"session_key": hex.EncodeToString(k.session.Public().(ed25519.PublicKey)), "not_before": now - 60, "expires": now + 3600}
	for kk, v := range over {
		p[kk] = v
	}
	raw, _ := json.Marshal(p)
	sig := ed25519.Sign(signer, append([]byte(masterGrantDomain), raw...))
	return base64.RawURLEncoding.EncodeToString(raw) + "." + hex.EncodeToString(sig)
}

func (k grantKit) requestHeader(method, path string, body []byte, id, nonce string, ts int64) string {
	sum := sha256.Sum256(body)
	msg := masterRequestDomain + method + "\n" + path + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:]) + "\n" + id
	return strconv.FormatInt(ts, 10) + "." + nonce + "." + hex.EncodeToString(ed25519.Sign(k.session, []byte(msg)))
}

func grantsCfg(k grantKit) func(*Config) {
	return func(c *Config) {
		c.GatewayID = "gw-test"
		c.Fabric = defaultFabric()
		c.Fabric.AdminScopes, c.Fabric.RoutingProfiles, c.Fabric.MasterGrants = "on", "on", "on"
		c.Fabric.MasterGrantKeys = k.masterPubHex()
	}
}

// grantCall sends one request with the two headers and no bearer key.
func grantCall(t *testing.T, e *env, method, path string, body []byte, grant, req string) int {
	t.Helper()
	r, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(body))
	r.Header.Set(masterGrantHeader, grant)
	r.Header.Set(masterRequestHeader, req)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(res.Body)
	res.Body.Close()
	return res.StatusCode
}

var nonceN int

func nonce() string { nonceN++; return hex.EncodeToString([]byte(strconv.Itoa(1e15 + nonceN)))[:32] }

func TestMasterGrantObserveAndPropose(t *testing.T) {
	k := newGrantKit(t)
	e := setup(t, grantsCfg(k))
	now := time.Now().Unix()
	obs := k.grantHeader("gw-test", nil, k.master)
	id := "g-0123456789abcdef"
	if st := grantCall(t, e, "GET", "/v1/admin/usage", nil, obs, k.requestHeader("GET", "/v1/admin/usage", nil, id, nonce(), now)); st != 200 {
		t.Fatalf("observe read: %d", st)
	}
	preset, _ := json.Marshal(studioPreset("chat", map[string]string{"X-P2P-Route": "climb-up"}))
	chk := presetsRoute + "/check"
	if st := grantCall(t, e, "POST", chk, preset, obs, k.requestHeader("POST", chk, preset, id, nonce(), now)); st != 403 {
		t.Fatalf("observe grant ran a dry run: %d", st)
	}
	pro := k.grantHeader("gw-test", Map{"id": "g-1111111111111111", "scope": "propose"}, k.master)
	if st := grantCall(t, e, "POST", chk, preset, pro, k.requestHeader("POST", chk, preset, "g-1111111111111111", nonce(), now)); st != 200 {
		t.Fatalf("propose dry run: %d", st)
	}
	store := presetsRoute + "/x"
	if st := grantCall(t, e, "POST", store, preset, pro, k.requestHeader("POST", store, preset, "g-1111111111111111", nonce(), now)); st != 403 {
		t.Fatalf("propose grant stored: %d", st)
	}
	// The admin view lists both grants.
	r := e.call("GET", masterGrantsRoute, adminKey, nil)
	if r.status != 200 || len(r.json["grants"].([]any)) != 2 {
		t.Fatalf("grants view: %d %s", r.status, r.text)
	}
}

func TestMasterGrantRefusals(t *testing.T) {
	k := newGrantKit(t)
	other := newGrantKit(t)
	e := setup(t, grantsCfg(k))
	now := time.Now().Unix()
	id := "g-0123456789abcdef"
	path := "/v1/admin/usage"
	good := k.grantHeader("gw-test", nil, k.master)
	cases := map[string]struct{ grant, req string }{
		"forged signer":        {k.grantHeader("gw-test", nil, other.master), k.requestHeader("GET", path, nil, id, nonce(), now)},
		"other gateway":        {k.grantHeader("gw-other", nil, k.master), k.requestHeader("GET", path, nil, id, nonce(), now)},
		"apply scope":          {k.grantHeader("gw-test", Map{"scope": "apply"}, k.master), k.requestHeader("GET", path, nil, id, nonce(), now)},
		"expired":              {k.grantHeader("gw-test", Map{"not_before": now - 7200, "expires": now - 3600}, k.master), k.requestHeader("GET", path, nil, id, nonce(), now)},
		"over 30 days":         {k.grantHeader("gw-test", Map{"expires": now + 31*24*3600}, k.master), k.requestHeader("GET", path, nil, id, nonce(), now)},
		"extra field":          {k.grantHeader("gw-test", Map{"admin": true}, k.master), k.requestHeader("GET", path, nil, id, nonce(), now)},
		"no request proof":     {good, ""},
		"stale request":        {good, k.requestHeader("GET", path, nil, id, nonce(), now-600)},
		"proof for other path": {good, k.requestHeader("GET", "/v1/admin/audit", nil, id, nonce(), now)},
		"proof by other key":   {good, other.requestHeader("GET", path, nil, id, nonce(), now)},
		"garbage grant":        {"abc.def", k.requestHeader("GET", path, nil, id, nonce(), now)},
	}
	for name, c := range cases {
		if st := grantCall(t, e, "GET", path, nil, c.grant, c.req); st != 401 && st != 403 {
			t.Errorf("%s: %d", name, st)
		}
		e.gw.fails.Success("127.0.0.1") // keep the lockout out of the per-case answer
	}
	// SECURITY: the failures above trip the per-address lockout (429), which is the right answer; start clean.
	e.gw.fails.Success("127.0.0.1")
	// Replay: the same nonce twice.
	n := nonce()
	if st := grantCall(t, e, "GET", path, nil, good, k.requestHeader("GET", path, nil, id, n, now)); st != 200 {
		t.Fatalf("first use: %d", st)
	}
	if st := grantCall(t, e, "GET", path, nil, good, k.requestHeader("GET", path, nil, id, n, now)); st != 401 {
		t.Fatalf("replay: %d", st)
	}
	// Body swapped after signing.
	pro := k.grantHeader("gw-test", Map{"id": "g-2222222222222222", "scope": "propose"}, k.master)
	signed, _ := json.Marshal(studioPreset("chat", nil))
	swapped, _ := json.Marshal(studioPreset("run", nil))
	chk := presetsRoute + "/check"
	if st := grantCall(t, e, "POST", chk, swapped, pro, k.requestHeader("POST", chk, signed, "g-2222222222222222", nonce(), now)); st != 401 {
		t.Fatalf("body swap: %d", st)
	}
	// Local revocation: full admin only; then the grant stops working.
	if r := e.call("POST", masterGrantsRoute+"/revoke", adminKey, Map{"id": id}); r.status != 200 {
		t.Fatalf("revoke: %d %s", r.status, r.text)
	}
	if st := grantCall(t, e, "GET", path, nil, good, k.requestHeader("GET", path, nil, id, nonce(), now)); st != 401 {
		t.Fatalf("revoked grant used: %d", st)
	}
	// The master cannot reach the revocation routes with its grant.
	if st := grantCall(t, e, "POST", masterGrantsRoute+"/revoke", []byte(`{"id":"g-3333333333333333"}`), pro,
		k.requestHeader("POST", masterGrantsRoute+"/revoke", []byte(`{"id":"g-3333333333333333"}`), "g-2222222222222222", nonce(), now)); st != 403 {
		t.Fatalf("grant reached revoke: %d", st)
	}
}

func TestMasterGrantsOffAndSettings(t *testing.T) {
	k := newGrantKit(t)
	e := setup(t, nil)
	now := time.Now().Unix()
	if st := grantCall(t, e, "GET", "/v1/admin/usage", nil, k.grantHeader("", nil, k.master),
		k.requestHeader("GET", "/v1/admin/usage", nil, "g-0123456789abcdef", nonce(), now)); st != 403 {
		t.Fatalf("off: %d", st)
	}
	bad := []FabricConfig{
		{MasterGrants: "yes"},
		{MasterGrants: "on", MasterGrantKeys: k.masterPubHex()},                                             // scopes off
		{MasterGrants: "on", AdminScopes: "on"},                                                             // no keys
		{MasterGrants: "on", AdminScopes: "on", MasterGrantKeys: "zz"},                                      // bad key
		{MasterGrants: "on", AdminScopes: "on", MasterGrantKeys: k.masterPubHex() + "," + k.masterPubHex()}, // same twice
		{MasterGrants: "on", AdminScopes: "on", MasterGrantKeys: k.masterPubHex(), MasterGrantsRevoked: "x\n"},
	}
	for i, f := range bad {
		if f.validate() == nil {
			t.Errorf("bad settings %d accepted", i)
		}
	}
	if (FabricConfig{MasterGrants: "on", AdminScopes: "on", MasterGrantKeys: k.masterPubHex()}).validate() != nil {
		t.Fatal("good settings refused")
	}
}

// TestMasterGrantVectorFromTheMasterSide verifies a grant and request made by the master's own code (the private master repository
// master/registry/src/master_grants.ts, vector pinned there by tests/master_grants.test.ts), so both sides agree on
// every byte. The vector holds test keys only.
func TestMasterGrantVectorFromTheMasterSide(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "master-grants", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		MasterPublicKey string `json:"master_public_key"`
		GatewayID       string `json:"gateway_id"`
		GrantID         string `json:"grant_id"`
		Now             int64  `json:"now"`
		Method, Path    string
		Body            string `json:"body"`
		GrantHeader     string `json:"grant_header"`
		RequestHeader   string `json:"request_header"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	e := setup(t, func(c *Config) {
		c.GatewayID = v.GatewayID
		c.Fabric = defaultFabric()
		c.Fabric.AdminScopes, c.Fabric.RoutingProfiles, c.Fabric.MasterGrants = "on", "on", "on"
		c.Fabric.MasterGrantKeys = v.MasterPublicKey
	})
	try := func(body string, at int64) (*APIKey, *apiErr) {
		r := httptest.NewRequest(v.Method, v.Path, strings.NewReader(body))
		r.Header.Set(masterGrantHeader, v.GrantHeader)
		r.Header.Set(masterRequestHeader, v.RequestHeader)
		k, ae, handled := e.gw.masterGrantAuth(r, time.Unix(at, 0))
		if !handled {
			t.Fatal("grant header not handled")
		}
		return k, ae
	}
	k, ae := try(v.Body, v.Now)
	if ae != nil || k.Role != roleAdminPropose || k.ID != "master-grant:"+v.GrantID {
		t.Fatalf("vector refused: %v %+v", ae, k)
	}
	// The same request again is a replay, a changed body or a late clock is refused.
	if _, ae := try(v.Body, v.Now); ae == nil {
		t.Fatal("replayed vector accepted")
	}
	if _, ae := try(v.Body+" ", v.Now); ae == nil {
		t.Fatal("changed body accepted")
	}
	if _, ae := try(v.Body, v.Now+7200); ae == nil {
		t.Fatal("expired grant accepted")
	}
}
