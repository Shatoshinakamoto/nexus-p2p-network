package gateway

// master_owner_test.go -- tests for NR-13 RS-6 (master_owner.go): the shared vector with the private master repository (Go signs
// the identical opt-in and accepts the master's released profile), the owner routes over HTTP (admin key only,
// pinned master key only, closed scopes and days, discovery key required, master grants cannot reach them), and the
// refusals of a released document (tampered, other gateway, unpinned key, floats, same approver and applier).

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type ownerVector struct {
	OwnerSeedHex   string   `json:"owner_seed_hex"`
	MasterGrantKey string   `json:"master_grant_key"`
	GatewayID      string   `json:"gateway_id"`
	APIURL         string   `json:"api_url"`
	Scopes         []string `json:"scopes"`
	IssuedAt       int64    `json:"issued_at"`
	ExpiresAt      int64    `json:"expires_at"`
	Optin          string   `json:"optin"`
	Released       string   `json:"released"`
}

func loadOwnerVector(t *testing.T) ownerVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "master-owner", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v ownerVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMasterOwnerVectorFromTheMasterSide(t *testing.T) {
	v := loadOwnerVector(t)
	seed, _ := hex.DecodeString(v.OwnerSeedHex)
	got, err := signMasterOptin(ed25519.NewKeyFromSeed(seed), v.GatewayID, v.APIURL, v.MasterGrantKey, v.Scopes, v.IssuedAt, v.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	_ = json.Unmarshal([]byte(got), &a)
	_ = json.Unmarshal([]byte(v.Optin), &b)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("Go opt-in differs from the master's vector:\n go   %s\n want %s", ja, jb)
	}
	keyRaw, _ := hex.DecodeString(v.MasterGrantKey)
	keys := []ed25519.PublicKey{keyRaw}
	m, ok := verifyReleasedProfile([]byte(v.Released), keys, v.GatewayID)
	if !ok || m["approver"] != "bob" || m["proposal"] != "p-00112233445566aa" {
		t.Fatalf("released profile from the master refused: %v", m)
	}
	refusals := map[string]func() ([]byte, []ed25519.PublicKey, string){
		"tampered profile": func() ([]byte, []ed25519.PublicKey, string) {
			return []byte(strings.Replace(v.Released, "climb-up", "climb-down", 1)), keys, v.GatewayID
		},
		"other gateway": func() ([]byte, []ed25519.PublicKey, string) { return []byte(v.Released), keys, "gw-other" },
		"unpinned key": func() ([]byte, []ed25519.PublicKey, string) {
			pub, _, _ := ed25519.GenerateKey(nil)
			return []byte(v.Released), []ed25519.PublicKey{pub}, v.GatewayID
		},
		"float value": func() ([]byte, []ed25519.PublicKey, string) {
			return []byte(strings.Replace(v.Released, `"max_tier":3`, `"max_tier":3.5`, 1)), keys, v.GatewayID
		},
		"no signature": func() ([]byte, []ed25519.PublicKey, string) {
			var d map[string]any
			_ = json.Unmarshal([]byte(v.Released), &d)
			delete(d, "sig")
			out, _ := json.Marshal(d)
			return out, keys, v.GatewayID
		},
		"trailing data": func() ([]byte, []ed25519.PublicKey, string) { return []byte(v.Released + " {}"), keys, v.GatewayID },
	}
	for name, f := range refusals {
		raw, ks, gw := f()
		if _, ok := verifyReleasedProfile(raw, ks, gw); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

// selfApplied builds a released document where approver == applier, signed with the vector's key shape.
func TestMasterOwnerReleasedNeedsTwoPeople(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	profile := map[string]any{"routing_profile": map[string]any{"route": "climb-up"}}
	pc, _ := canonJSON(profile)
	sum := sha256Hex([]byte(pc))
	doc := map[string]any{"v": int64(1), "kind": "master_approved_profile", "gateway": "gw-test", "proposal": "p-0000000000000001",
		"profile_hash": sum, "before_hash": "none", "author": "alice", "approver": "bob", "applier": "bob", "issued_at": int64(1), "profile": profile}
	c, _ := canonJSON(doc)
	doc["sig"] = hex.EncodeToString(ed25519.Sign(priv, []byte(masterApprovedDomain+c)))
	raw, _ := json.Marshal(doc)
	if _, ok := verifyReleasedProfile(raw, []ed25519.PublicKey{pub}, "gw-test"); ok {
		t.Fatal("approver == applier accepted")
	}
	doc["applier"] = "alice"
	delete(doc, "sig")
	c, _ = canonJSON(doc)
	doc["sig"] = hex.EncodeToString(ed25519.Sign(priv, []byte(masterApprovedDomain+c)))
	raw, _ = json.Marshal(doc)
	if _, ok := verifyReleasedProfile(raw, []ed25519.PublicKey{pub}, "gw-test"); !ok {
		t.Fatal("valid two-person document refused")
	}
}

// withDiscovery gives a test gateway a discovery key and public URL without starting the publisher (no network).
func withDiscovery(e *env) {
	_, priv, _ := ed25519.GenerateKey(nil)
	pub := priv.Public().(ed25519.PublicKey)
	e.gw.disc = &discovery{g: e.gw, priv: priv, pub: pub, id: sha256Hex(pub)[:40], now: time.Now, done: make(chan struct{})}
	e.gw.Cfg.DiscoveryPublicURL = "https://GW.example.org:443/api"
}

func TestMasterOwnerOptinRoute(t *testing.T) {
	k := newGrantKit(t)
	e := setup(t, grantsCfg(k))
	withDiscovery(e)
	body := Map{"master_grant_key": k.masterPubHex(), "scopes": []string{"observe", "propose"}, "days": 90}
	r := e.call("POST", masterOptinRoute, adminKey, body)
	if r.status != 200 {
		t.Fatalf("optin: %d %s", r.status, r.text)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(r.json["optin"].(string)), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["gateway"] != "gw-test" || doc["api_url"] != "https://gw.example.org" || doc["discovery_id"] != e.gw.disc.id {
		t.Fatalf("optin fields: %v", doc)
	}
	exp, iss := doc["expires_at"].(float64), doc["issued_at"].(float64)
	if exp-iss != 90*86400 || int64(iss) > time.Now().Unix()+1 {
		t.Fatalf("optin times: %v %v", iss, exp)
	}
	// The signature verifies over the canonical bytes with the discovery key.
	sig := doc["sig"].(string)
	delete(doc, "sig")
	conv := map[string]any{}
	for kk, vv := range doc {
		if f, isF := vv.(float64); isF {
			conv[kk] = int64(f)
		} else {
			conv[kk] = vv
		}
	}
	c, _ := canonJSON(conv)
	if !ed25519.Verify(e.gw.disc.pub, []byte(masterOptinDomain+c), mustB64(t, sig)) {
		t.Fatal("opt-in signature does not verify")
	}
	other := newGrantKit(t)
	bad := map[string]Map{
		"unpinned master": {"master_grant_key": other.masterPubHex(), "scopes": []string{"observe"}, "days": 1},
		"apply scope":     {"master_grant_key": k.masterPubHex(), "scopes": []string{"observe", "apply"}, "days": 1},
		"propose only":    {"master_grant_key": k.masterPubHex(), "scopes": []string{"propose"}, "days": 1},
		"too long":        {"master_grant_key": k.masterPubHex(), "scopes": []string{"observe"}, "days": 366},
		"fraction":        {"master_grant_key": k.masterPubHex(), "scopes": []string{"observe"}, "days": 1.5},
		"extra field":     {"master_grant_key": k.masterPubHex(), "scopes": []string{"observe"}, "days": 1, "api_url": "https://evil.example"},
	}
	for name, b := range bad {
		if r := e.call("POST", masterOptinRoute, adminKey, b); r.status != 400 && r.status != 403 {
			t.Errorf("%s: %d", name, r.status)
		}
	}
	if r := e.call("POST", masterOptinRoute, adminKey, Map{"master_grant_key": k.masterPubHex(), "scopes": []string{}, "days": 1}); r.status != 200 {
		t.Errorf("withdrawal: %d", r.status)
	}
	if r := e.call("POST", masterOptinRoute, "", body); r.status != 401 {
		t.Errorf("no key: %d", r.status)
	}
	// A master grant (even propose) cannot reach the owner routes.
	pro := k.grantHeader("gw-test", Map{"scope": "propose"}, k.master)
	raw, _ := json.Marshal(body)
	if st := grantCall(t, e, "POST", masterOptinRoute, raw, pro, k.requestHeader("POST", masterOptinRoute, raw, "g-0123456789abcdef", nonce(), time.Now().Unix())); st != 403 {
		t.Errorf("master grant reached the opt-in route: %d", st)
	}
}

func TestMasterOwnerNeedsDiscoveryAndGrants(t *testing.T) {
	k := newGrantKit(t)
	e := setup(t, grantsCfg(k))
	body := Map{"master_grant_key": k.masterPubHex(), "scopes": []string{"observe"}, "days": 1}
	if r := e.call("POST", masterOptinRoute, adminKey, body); r.status != 409 {
		t.Fatalf("without discovery: %d %s", r.status, r.text)
	}
	off := setup(t, nil)
	if r := off.call("POST", masterOptinRoute, adminKey, body); r.status != 404 {
		t.Fatalf("grants off: %d", r.status)
	}
	if r := off.call("POST", masterReleasedRoute, adminKey, Map{}); r.status != 404 {
		t.Fatalf("grants off, verify: %d", r.status)
	}
}

func TestMasterOwnerReleasedRoute(t *testing.T) {
	v := loadOwnerVector(t)
	e := setup(t, func(c *Config) {
		c.GatewayID = v.GatewayID
		c.Fabric = defaultFabric()
		c.Fabric.AdminScopes, c.Fabric.MasterGrants, c.Fabric.MasterGrantKeys = "on", "on", v.MasterGrantKey
	})
	var doc Map
	_ = json.Unmarshal([]byte(v.Released), &doc)
	r := e.call("POST", masterReleasedRoute, adminKey, doc)
	if r.status != 200 || r.json["valid"] != true || r.json["applier"] != "alice" {
		t.Fatalf("verify: %d %s", r.status, r.text)
	}
	doc["approver"] = "mallory"
	if r := e.call("POST", masterReleasedRoute, adminKey, doc); r.status != 400 {
		t.Fatalf("changed approver accepted: %d", r.status)
	}
}

// mustB64 decodes standard base64 or fails the test.
func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
