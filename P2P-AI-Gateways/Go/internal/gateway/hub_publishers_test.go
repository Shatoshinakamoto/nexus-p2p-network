// hub_publishers_test.go — tests of CSH-17 verified publisher badges (hub_publishers.go).
//
// Covers: only an account token with the MFA-only "contribute" scope reaches the publisher routes (NIST IA-2(1));
// a proof for another gateway, a proof by another key and a reused challenge are refused (CWE-287, CWE-294, CWE-347);
// a bound key shows "verified": true on its listings and the verified=true filter; a key bound to one account cannot
// be bound or unbound by another (NIST AC-3, CWE-639, CWE-203); bodies with extra keys are refused (CWE-20); admins
// list and remove bindings; bindings survive a restart through GATEWAY_HUB_DIR and a damaged file stops start-up
// (CWE-636); the hub without contributor accounts shows no badge.
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

// publisherProof signs the bind message as `p2pshare publisher-proof` does.
func publisherProof(priv ed25519.PrivateKey, gwID, ch string) Map {
	pub := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	sig := ed25519.Sign(priv, []byte("NEXUS-SHARE-PUBLISHER-BIND-v1\x00"+gwID+"\x00"+ch+"\x00"+pub))
	return Map{"challenge": ch, "publisher_key_hex": pub, "signature_hex": hex.EncodeToString(sig)}
}

func TestHubPublisherBadge(t *testing.T) {
	dir := t.TempDir()
	ce := setupContrib(t, func(c *Config) { c.Fabric.Hub, c.Fabric.HubDir = "on", dir })
	if err := ce.gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	_, pubKey, _ := ed25519.GenerateKey(rand.Reader)
	pubHex := hex.EncodeToString(pubKey.Public().(ed25519.PublicKey))
	uk := ce.userKey(-1)
	r := ce.call("POST", "/v1/hub/listings", uk, Map{"manifest": goShare(t, pubKey, "prompt", "badge", "1.0.0", nil)})
	eq(t, r.status, 201, r.text)
	eq(t, r.json["verified"], false, "not verified before binding")
	cid := r.json["cid"].(string)

	alice := ce.token("alice@example.org", accounts.ContributeScope)
	bob := ce.token("bob@example.org", accounts.ContributeScope)
	// SECURITY: plain keys and tokens without "contribute" are refused (NIST IA-2(1)).
	for _, cred := range []string{adminKey, uk, ce.token("nocontrib@example.org")} {
		eq(t, ce.call("GET", "/v1/contributor/publishers", cred, nil).status, 403, "publisher routes without contribute")
	}
	// Refused proofs; each uses up its challenge (CWE-294).
	ch := ce.challenge(alice)
	eq(t, ce.call("POST", "/v1/contributor/publishers", alice, publisherProof(pubKey, "gw-other", ch)).status, 400, "other gateway")
	eq(t, ce.call("POST", "/v1/contributor/publishers", alice, publisherProof(pubKey, acctGW, ch)).status, 400, "challenge reused")
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged := publisherProof(other, acctGW, ce.challenge(alice))
	forged["publisher_key_hex"] = pubHex
	eq(t, ce.call("POST", "/v1/contributor/publishers", alice, forged).status, 400, "proof by another key")
	extra := publisherProof(pubKey, acctGW, ce.challenge(alice))
	extra["x"] = 1
	eq(t, ce.call("POST", "/v1/contributor/publishers", alice, extra).status, 400, "extra key")
	ce.gw.fails.Success("127.0.0.1")

	// Bind.
	r = ce.call("POST", "/v1/contributor/publishers", alice, publisherProof(pubKey, acctGW, ce.challenge(alice)))
	eq(t, r.status, 200, r.text)
	eq(t, r.json["already"], false, "first bind")
	eq(t, ce.call("GET", "/v1/hub/listings/"+cid, uk, nil).json["verified"], true, "badge after binding")
	l := ce.call("GET", "/v1/hub/listings?verified=true", uk, nil).json["data"].([]any)
	eq(t, len(l), 1, "verified filter")
	mine := ce.call("GET", "/v1/contributor/publishers", alice, nil).json["data"].([]any)
	eq(t, len(mine), 1, "alice lists her key")
	eq(t, len(ce.call("GET", "/v1/contributor/publishers", bob, nil).json["data"].([]any)), 0, "bob lists nothing")

	// Another account cannot take or remove it (NIST AC-3, CWE-639).
	eq(t, ce.call("POST", "/v1/contributor/publishers", bob, publisherProof(pubKey, acctGW, ce.challenge(bob))).status, 409, "bound elsewhere")
	eq(t, ce.call("DELETE", "/v1/contributor/publishers/"+pubHex, bob, nil).status, 404, "bob cannot unbind")

	// Admin view; restart reads the file back.
	al := ce.call("GET", "/v1/admin/contributors/publishers", adminKey, nil)
	eq(t, al.status, 200, al.text)
	eq(t, len(al.json["data"].([]any)), 1, "admin list")
	p2, err := newHubPublishers(dir)
	if err != nil || !p2.verified(pubHex) {
		t.Fatalf("bindings must survive a restart: %v", err)
	}
	bindings, err := os.Open(filepath.Join(dir, pubBindingsFile))
	if err != nil {
		t.Fatalf("open bindings file: %v", err)
	}
	if err := accounts.CheckPrivateFile(bindings); err != nil {
		_ = bindings.Close()
		t.Fatalf("bindings file must have owner-only permissions/ACL: %v", err)
	}
	if err := bindings.Close(); err != nil {
		t.Fatalf("close bindings file: %v", err)
	}

	// Alice unbinds; the badge goes away.
	eq(t, ce.call("DELETE", "/v1/contributor/publishers/"+pubHex, alice, nil).status, 200, "alice unbinds")
	eq(t, ce.call("GET", "/v1/hub/listings/"+cid, uk, nil).json["verified"], false, "badge gone")
	eq(t, ce.call("DELETE", "/v1/admin/contributors/publishers/"+pubHex, adminKey, nil).status, 404, "admin: nothing left")

	// A damaged file stops start-up (CWE-636).
	if err := os.WriteFile(filepath.Join(dir, pubBindingsFile), []byte(`[{"publisher":"zz","key_id":"k","bound_at":1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newHubPublishers(dir); err == nil {
		t.Fatal("a bad bindings file must be refused")
	}
}

func TestHubPublisherBadgeOffWithoutAccounts(t *testing.T) {
	e := shareHubEnv(t, "", false)
	if e.gw.pubs != nil {
		t.Fatal("no publisher bindings without contributor accounts")
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	r := e.call("POST", "/v1/hub/listings", e.userKey(-1), Map{"manifest": goShare(t, k, "prompt", "x", "1.0.0", nil)})
	eq(t, r.status, 201, r.text)
	eq(t, r.json["verified"], false, "no badge without accounts")
}
