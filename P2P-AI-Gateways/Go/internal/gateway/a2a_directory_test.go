package gateway

// a2a_directory_test.go — A2A-4a federation card directory (a2a_directory.go). Covers: a trusted member's card is
// published on join and listed in a directory signed by the hub's A2A key (CWE-345/CWE-347); a member at trust
// "public" or revoked is never listed (NIST AC-3, AC-2, owner decision D6); the directory needs a credential
// (CWE-306); bad publishes are refused (wrong key, foreign RPC host, unknown field; CWE-20, CWE-918); the feature
// is off by default and needs GATEWAY_A2A (CWE-1188).

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// a2aDirCfg turns on agent runs, the A2A facade under host and the directory.
func a2aDirCfg(host, dir string) func(*Config) {
	return func(c *Config) {
		c.WorkspaceSync, c.WorkspaceTools, c.AgentRuns = true, true, true
		c.NodeListen = "localhost:0" // differs from the hub listener string (start-up check)
		c.NodeKeyFile = filepath.Join(dir, host+".node.key")
		c.NodePubKeyFile = filepath.Join(dir, host+".node.pub")
		c.A2A, c.A2ADirectory = true, true
		c.A2APublicURL = "https://" + host + "/base"
		c.A2AKeyFile = filepath.Join(dir, host+".a2a.key")
	}
}

func dirMember(t *testing.T, he *hubEnv, label, host, trust string) *memberGW {
	t.Helper()
	dir := t.TempDir()
	mg := he.realMemberWith(t, he.token(t, label), a2aDirCfg(host, dir))
	if err := mg.m.connect(context.Background()); err != nil {
		t.Fatalf("%s connect: %v", label, err)
	}
	// The join's publish is refused while the member is pending; the next heartbeat after approval publishes.
	he.approve(t, mg.m.memberID, trust)
	beatMember(t, mg)
	return mg
}

// verifyDir checks the directory signature with the hub's pinned key, as a client does.
func verifyDir(t *testing.T, he *hubEnv, r resp) []any {
	t.Helper()
	if r.status != 200 {
		t.Fatalf("directory: %d %s", r.status, r.text)
	}
	if err := verifyA2ACard([]byte(r.text), he.gw.a2a.pub); err != nil {
		t.Fatalf("directory signature: %v", err)
	}
	if err := verifyA2ACard([]byte(r.text), ed25519.PublicKey(make([]byte, 32))); err == nil {
		t.Fatal("directory verified with a wrong key")
	}
	now := time.Now().Unix()
	if exp, _ := r.json["expiresAt"].(float64); int64(exp) <= now || int64(exp) > now+3700 {
		t.Fatalf("expiresAt: %v", r.json["expiresAt"])
	}
	return r.json["agents"].([]any)
}

func TestA2ADirectoryListsTrustedMembers(t *testing.T) {
	he := newHubEnv(t, a2aDirCfg("hub.example.test", t.TempDir()))
	a := dirMember(t, he, "site-a", "a.example.test", "trusted")
	dirMember(t, he, "site-b", "b.example.test", "public")
	user := he.userKey(-1)

	// SECURITY: a credential is required (CWE-306).
	if r := he.call("GET", a2aDirectoryPath, "", nil); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	agents := verifyDir(t, he, he.call("GET", a2aDirectoryPath, user, nil))
	if len(agents) != 1 {
		t.Fatalf("want only the trusted member, got %v", agents)
	}
	e := agents[0].(map[string]any)
	if e["id"] != a.m.memberID || e["cardUrl"] != "https://a.example.test/base"+a2aCardPath || e["key"] != hex.EncodeToString(a.gw.a2a.pub) {
		t.Fatalf("entry: %v", e)
	}
	// The listed key verifies the member's own card (what a client checks before adding it).
	if err := verifyA2ACard(a.gw.a2a.card, ed25519.PublicKey(mustHex(t, e["key"].(string)))); err != nil {
		t.Fatalf("member card with listed key: %v", err)
	}
	// Revoking the member removes it at once (NIST AC-2).
	he.approve(t, a.m.memberID, "public")
	if agents := verifyDir(t, he, he.call("GET", a2aDirectoryPath, user, nil)); len(agents) != 0 {
		t.Fatalf("after trust change: %v", agents)
	}
}

func TestA2ADirectoryRefusesBadPublishes(t *testing.T) {
	he := newHubEnv(t, a2aDirCfg("hub.example.test", t.TempDir()))
	a := dirMember(t, he, "site-a", "a.example.test", "trusted")
	a.m.mu.Lock()
	tok := a.m.session
	a.m.mu.Unlock()
	var card Map
	_ = json.Unmarshal(a.gw.a2a.card, &card)
	good := func() Map {
		return Map{"op": "publish", "card_url": "https://a.example.test/base" + a2aCardPath, "key": hex.EncodeToString(a.gw.a2a.pub), "card": card}
	}
	post := func(body Map) int {
		st, _, err := a.m.call(context.Background(), "/v1/member/a2a", tok, body, a2aDirMaxAnswer)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := post(good()); st != 200 {
		t.Fatalf("good publish: %d", st)
	}
	wrongKey := good()
	wrongKey["key"] = hex.EncodeToString(he.gw.a2a.pub)
	foreign := good()
	foreign["card_url"] = "https://elsewhere.example.test/base" + a2aCardPath
	plain := good()
	plain["card_url"] = "http://a.example.test/base" + a2aCardPath
	extra := good()
	extra["token"] = "x"
	badOp := good()
	badOp["op"] = "delete"
	for name, b := range map[string]Map{"wrong key": wrongKey, "foreign host": foreign, "plain http": plain, "unknown field": extra, "bad op": badOp} {
		if st := post(b); st != 400 {
			t.Fatalf("%s: %d", name, st)
		}
	}
	if st := post(Map{"op": "withdraw"}); st != 200 {
		t.Fatalf("withdraw: %d", st)
	}
	if agents := verifyDir(t, he, he.call("GET", a2aDirectoryPath, he.userKey(-1), nil)); len(agents) != 0 {
		t.Fatalf("after withdraw: %v", agents)
	}
}

func TestA2ADirectoryOffByDefault(t *testing.T) {
	he := newHubEnv(t, func(c *Config) {
		a2aDirCfg("hub.example.test", t.TempDir())(c)
		c.A2ADirectory = false
	})
	if r := he.call("GET", a2aDirectoryPath, he.userKey(-1), nil); r.status != 404 {
		t.Fatalf("directory with the switch off: %d", r.status)
	}
	c := Config{A2ADirectory: true}
	if validA2ADirectoryConfig(&c) == nil {
		t.Fatal("GATEWAY_A2A_DIRECTORY without GATEWAY_A2A accepted")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
