package node

// Tests for master_list.go (ADR-039 follow-up): the master-signed verified-hub list. Hostile cases: the shared vector
// from the master registry's TypeScript signer must verify byte for byte; tampered items, another root, another list
// kind, expired or future lists, duplicate keys, extra fields and non-canonical base64 are refused (CWE-345, CWE-347,
// CWE-294, CWE-694); with root keys pinned the directory's unsigned operator_verified field is ignored, so a hostile
// directory cannot mark a hub as verified.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// masterVector is testdata/verified-list-vector.json, made by the private master repository, master/registry (fixed test seeds).
type masterVector struct {
	Now       int64    `json:"now"`
	RootKey   string   `json:"root_key"`
	Items     []string `json:"items"`
	Doc       string   `json:"doc"`
	WrongKind string   `json:"doc_wrong_kind"`
}

func loadMasterVector(t *testing.T) (masterVector, []ed25519.PublicKey) {
	t.Helper()
	raw, err := os.ReadFile("testdata/verified-list-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v masterVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	roots, err := parseMasterRootKeys([]string{v.RootKey})
	if err != nil {
		t.Fatal(err)
	}
	return v, roots
}

// signTestMasterList signs a list the way signed.ts ListSigner does, with seeds that are test values only.
func signTestMasterList(t *testing.T, rootSeed, onlineSeed byte, kind string, items []string, issued, certFrom int64) string {
	t.Helper()
	root := ed25519.NewKeyFromSeed(bytesOf(rootSeed))
	online := ed25519.NewKeyFromSeed(bytesOf(onlineSeed))
	cert := map[string]any{"v": int64(1), "kind": "online_key_cert",
		"online_public_key": base64.StdEncoding.EncodeToString(online.Public().(ed25519.PublicKey)),
		"not_before":        certFrom, "not_after": certFrom + 90*86400}
	its := make([]any, len(items))
	for i, s := range items {
		its[i] = s
	}
	list := map[string]any{"v": int64(1), "kind": kind, "issued_at": issued, "expires_at": issued + 3600, "items": its}
	cc, _ := canonJSON(cert)
	lc, _ := canonJSON(list)
	doc := map[string]any{"list": list, "cert": cert,
		"sig":      base64.StdEncoding.EncodeToString(ed25519.Sign(online, []byte(masterListPrefix+lc))),
		"cert_sig": base64.StdEncoding.EncodeToString(ed25519.Sign(root, []byte(masterCertPrefix+cc)))}
	b, _ := json.Marshal(doc)
	return string(b)
}

func bytesOf(b byte) []byte { return []byte(strings.Repeat(string([]byte{b}), 32)) }

func TestMasterListSharedVector(t *testing.T) {
	v, roots := loadMasterVector(t)
	ids, code := verifiedFromMaster([]byte(v.Doc), roots, v.Now)
	if code != "" || len(ids) != len(v.Items) {
		t.Fatalf("the registry's own vector: %v %q", ids, code)
	}
	for _, id := range v.Items {
		if !ids[id] {
			t.Fatalf("missing %s", id)
		}
	}
	// Another kind signed by the same keys never passes as the verified list.
	if _, code := verifiedFromMaster([]byte(v.WrongKind), roots, v.Now); code != "wrong_kind" {
		t.Fatalf("wrong kind: %q", code)
	}
	other, _ := parseMasterRootKeys([]string{base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(bytesOf(9)).Public().(ed25519.PublicKey))})
	if _, code := verifiedFromMaster([]byte(v.Doc), other, v.Now); code != "bad_cert" {
		t.Fatalf("other root: %q", code)
	}
	// A rotation lists two roots; either one is enough.
	if _, code := verifiedFromMaster([]byte(v.Doc), append(other, roots...), v.Now); code != "" {
		t.Fatalf("two roots: %q", code)
	}
	if _, code := verifiedFromMaster([]byte(v.Doc), roots, v.Now+3600); code != "list_expired" {
		t.Fatalf("expired: %q", code)
	}
	// Before the online key's certificate starts.
	if _, code := verifiedFromMaster([]byte(v.Doc), roots, v.Now-400); code != "cert_expired" {
		t.Fatalf("before the certificate: %q", code)
	}
	// A list issued more than 5 minutes ahead is refused.
	future := signTestMasterList(t, 7, 8, masterKindVerified, v.Items, v.Now+400, v.Now-10)
	if _, code := verifiedFromMaster([]byte(future), roots, v.Now); code != "list_expired" {
		t.Fatalf("from the future: %q", code)
	}
}

func TestMasterListHostileDocuments(t *testing.T) {
	v, roots := loadMasterVector(t)
	tamper := map[string]string{
		// A changed id breaks the online signature.
		"item":       strings.Replace(v.Doc, v.Items[1], strings.Repeat("b", 40), 1),
		"dup key":    strings.Replace(v.Doc, `{"list":{"v":1,`, `{"list":{"v":1,"v":1,`, 1),
		"extra":      strings.Replace(v.Doc, `{"list":{`, `{"extra":1,"list":{`, 1),
		"list extra": strings.Replace(v.Doc, `"items":[`, `"x":1,"items":[`, 1),
		"float":      strings.Replace(v.Doc, `"issued_at":1800000000`, `"issued_at":1800000000.0`, 1),
		"trailing":   v.Doc + "{}",
		"not json":   "{",
	}
	for name, doc := range tamper {
		if _, code := verifiedFromMaster([]byte(doc), roots, v.Now); code == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	// A validly signed list with a malformed id is refused whole (fail closed).
	bad := signTestMasterList(t, 7, 8, masterKindVerified, []string{"NOT-AN-ID"}, v.Now, v.Now-10)
	if _, code := verifiedFromMaster([]byte(bad), roots, v.Now); code != "bad id" {
		t.Fatalf("bad id: %q", code)
	}
	// The Go test signer and the registry agree (same seeds, same bytes).
	if got := signTestMasterList(t, 7, 8, masterKindVerified, v.Items, v.Now, v.Now-10); got != v.Doc {
		if ids, code := verifiedFromMaster([]byte(got), roots, v.Now); code != "" || len(ids) != 2 {
			t.Fatalf("go-signed list: %q", code)
		}
	}
}

func TestMasterRootKeysConfig(t *testing.T) {
	k := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(bytesOf(7)).Public().(ed25519.PublicKey))
	for _, bad := range [][]string{{"x"}, {k, k}, {k, k, k}, {k + "\n"}, {strings.TrimRight(k, "=")}} {
		c := Defaults()
		c.MasterRootKeys = bad
		if err := validateUpstreams(&c); err == nil || !strings.Contains(err.Error(), "master_root_keys") {
			t.Errorf("%q: want refusal, got %v", bad, err)
		}
	}
	c := Defaults()
	c.MasterRootKeys = []string{k}
	if err := validateUpstreams(&c); err != nil {
		t.Fatal(err)
	}
}

// With master_root_keys, only the master-signed list counts; a directory that names a hub in its unsigned field (or
// that has no signed list) does not make it verified.
func TestDiscoverOrchestratorsMasterSigned(t *testing.T) {
	signedHub := newTestGW(t, 31, 0)
	claimedHub := newTestGW(t, 32, 0)
	ads := []string{orchAdvert(t, signedHub, map[string]int64{"small_ollama": 2}), orchAdvert(t, claimedHub, map[string]int64{"small_ollama": 2})}
	verifiedDoc := signTestMasterList(t, 7, 8, masterKindVerified, []string{signedHub.id}, dNow, dNow-10)
	withList := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/adverts/verified" {
			w.Write([]byte(verifiedDoc))
			return
		}
		// SECURITY test: the unsigned field names both hubs; it must be ignored.
		json.NewEncoder(w).Encode(map[string]any{"adverts": ads, "operator_verified": []string{signedHub.id, claimedHub.id}})
	}))
	t.Cleanup(withList.Close)
	noList := dirServerVerified(t, []string{claimedHub.id}, ads...) // answers /v1/adverts/verified with the plain list: malformed
	client := trustClient(withList, noList, signedHub.srv, claimedHub.srv)
	now := func() time.Time { return time.Unix(dNow, 0) }
	cfg := discCfg(withList.URL)
	cfg.DiscoveryDirectories = append(cfg.DiscoveryDirectories, noList.URL)
	cfg.Discovery, cfg.HelpDevOrchestrators, cfg.Role, cfg.DiscoveryProbes = "auto", HelpDevAuto, RoleModels, 2
	cfg.MasterRootKeys = []string{base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(bytesOf(7)).Public().(ed25519.PublicKey))}

	list, rej := DiscoverOrchestrators(context.Background(), cfg, now, client, true)
	if len(list) != 1 || list[0].GatewayID != signedHub.id || !list[0].MasterSigned || !list[0].OperatorVerified {
		t.Fatalf("signed pick: %+v (rejected %v)", list, rej)
	}
	if rej[claimedHub.id] != "not account-verified" {
		t.Fatalf("the unsigned claim was trusted: %v", rej)
	}
	if rej[noList.URL+" verified list"] != "malformed" {
		t.Fatalf("directory without a signed list: %v", rej)
	}
	// Another root pinned: nothing is verified any more.
	cfg.MasterRootKeys = []string{base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(bytesOf(9)).Public().(ed25519.PublicKey))}
	if list, rej = DiscoverOrchestrators(context.Background(), cfg, now, client, true); len(list) != 0 || rej[withList.URL+" verified list"] != "bad_cert" {
		t.Fatalf("other root: %+v %v", list, rej)
	}
	// Without root keys the M5 behaviour stays: the directory's own word, not marked as master-signed.
	cfg.MasterRootKeys = nil
	list, _ = DiscoverOrchestrators(context.Background(), cfg, now, client, true)
	if len(list) != 2 || list[0].MasterSigned || list[1].MasterSigned {
		t.Fatalf("unsigned mode: %+v", list)
	}
}
