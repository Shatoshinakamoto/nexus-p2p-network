// hub_revocations_test.go -- tests for hub_revocations.go (CSH-18 reader): the master's shared vector verifies with
// the pinned key and fails with any other key or a changed byte (CWE-347); newer-only (CWE-294); revoked items are
// removed and refused, revoked publishers too; the stored list survives a restart and a tampered one is refused
// (CWE-636); start-up refuses bad settings (CWE-20).
// Security: keys here are fixed test keys, never used anywhere else.
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type hubRevVector struct {
	PublicKey   string `json:"public_key"`
	NowMs       int64  `json:"now_ms"`
	CID         string `json:"cid_revoked"`
	Publisher   string `json:"publisher_revoked"`
	Revocations struct {
		List string `json:"list"`
		Sig  string `json:"sig"`
	} `json:"revocations"`
}

func TestHubRevocationsMasterVector(t *testing.T) {
	b, err := os.ReadFile("testdata/hub-authority-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v hubRevVector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(v.PublicKey)
	raw, _ := json.Marshal(v.Revocations)
	now := time.UnixMilli(v.NowMs)
	l, err := parseHubRevocations(raw, key, now)
	if err != nil || len(l.CIDs) != 1 || l.CIDs[0] != v.CID || len(l.Publishers) != 1 || l.Publishers[0] != v.Publisher || l.IssuedAt != v.NowMs {
		t.Fatalf("vector: %v %+v", err, l)
	}
	// The Go side signs the same bytes with the same seed (Ed25519 is deterministic).
	if sig := ed25519.Sign(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6c}, 32)), []byte(hubRevPrefix+v.Revocations.List)); hex.EncodeToString(sig) != v.Revocations.Sig {
		t.Fatal("Go signature differs from the master vector")
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public().(ed25519.PublicKey)
	if _, err := parseHubRevocations(raw, other, now); err == nil {
		t.Fatal("another key must not verify")
	}
	bad := strings.Replace(string(raw), "efef", "efee", 1)
	if _, err := parseHubRevocations([]byte(bad), key, now); err == nil {
		t.Fatal("a changed byte must not verify")
	}
	if _, err := parseHubRevocations(raw, key, now.Add(-time.Hour)); err == nil {
		t.Fatal("a list from the future must be refused")
	}
	if _, err := parseHubRevocations([]byte(`{"list":"{}","sig":"00","x":1}`), key, now); err == nil {
		t.Fatal("unknown fields must be refused")
	}
}

// fakeMaster serves whatever list the test sets, signed with the 0x6c test key.
type fakeMaster struct {
	mu   sync.Mutex
	body []byte
	ed   ed25519.PrivateKey
}

func (m *fakeMaster) set(t *testing.T, cids, pubs []string, issued int64) {
	t.Helper()
	if cids == nil {
		cids = []string{}
	}
	if pubs == nil {
		pubs = []string{}
	}
	lb, _ := json.Marshal(hubRevList{CIDs: cids, IssuedAt: issued, Publishers: pubs, V: 1})
	list := string(lb)
	body, _ := json.Marshal(map[string]string{"list": list, "sig": hex.EncodeToString(ed25519.Sign(m.ed, []byte(hubRevPrefix+list)))})
	m.mu.Lock()
	m.body = body
	m.mu.Unlock()
}

func TestHubRevocationsApply(t *testing.T) {
	fm := &fakeMaster{ed: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6c}, 32))}
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != hubRevPath {
			http.NotFound(w, r)
			return
		}
		fm.mu.Lock()
		defer fm.mu.Unlock()
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write(fm.body)
	}))
	defer master.Close()
	dir := t.TempDir()
	pub := hex.EncodeToString(fm.ed.Public().(ed25519.PublicKey))
	e := setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.Hub, c.Fabric.HubDir = "on", dir
		c.Fabric.HubRevocationsURL, c.Fabric.HubRevocationsKey = master.URL, pub
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
	if e.gw.hubRev == nil {
		t.Fatal("reader must be on")
	}
	k := e.userKey(-1)
	m := shareVector(t, "manifest-ed25519.json")
	r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": m})
	if r.status != 201 {
		t.Fatalf("list: %d %s", r.status, r.text)
	}
	cid := r.json["cid"].(string)
	publisherEd := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32))
	time.Sleep(2100 * time.Millisecond) // one listing per 2 s per key
	r2 := e.call("POST", "/v1/hub/listings", k, Map{"manifest": goShare(t, publisherEd, "skill", "rev-skill", "1.0.0", nil)})
	if r2.status != 201 {
		t.Fatalf("list 2: %d %s", r2.status, r2.text)
	}
	cid2, pub2 := r2.json["cid"].(string), r2.json["publisher"].(string)

	now := time.Now()
	fm.set(t, []string{cid}, nil, now.UnixMilli())
	if err := e.gw.hubRevPoll(now); err != nil {
		t.Fatal(err)
	}
	if g := e.call("GET", "/v1/hub/listings/"+cid, k, nil); g.status != 404 {
		t.Fatalf("revoked listing must be gone: %d", g.status)
	}
	if _, err := os.Stat(filepath.Join(dir, "manifests", cid+".json")); !os.IsNotExist(err) {
		t.Fatal("revoked manifest file must be removed")
	}
	if p := e.call("POST", "/v1/hub/listings", k, Map{"manifest": m}); p.status != 403 || !strings.Contains(p.text, "revoked") {
		t.Fatalf("revoked relist: %d %s", p.status, p.text)
	}
	if g := e.call("GET", "/v1/hub/listings/"+cid2, k, nil); g.status != 200 {
		t.Fatalf("other listing must stay: %d", g.status)
	}
	// SECURITY: an older list cannot un-revoke (CWE-294).
	fm.set(t, nil, nil, now.Add(-time.Minute).UnixMilli())
	if err := e.gw.hubRevPoll(now); err != nil {
		t.Fatal(err)
	}
	if !e.gw.hubRev.revoked(cid, "") {
		t.Fatal("older list must be ignored")
	}
	// Publisher revoke removes everything it signed.
	fm.set(t, []string{cid}, []string{pub2}, now.Add(time.Second).UnixMilli())
	if err := e.gw.hubRevPoll(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if g := e.call("GET", "/v1/hub/listings/"+cid2, k, nil); g.status != 404 {
		t.Fatalf("revoked publisher's listing must be gone: %d", g.status)
	}
	// A bad signature from the master is refused and the held list kept (CWE-636).
	fm.mu.Lock()
	fm.body = bytes.Replace(fm.body, []byte(`"v\":1`), []byte(`"v\":2`), 1)
	fm.mu.Unlock()
	if err := e.gw.hubRevPoll(now.Add(2 * time.Second)); err == nil {
		t.Fatal("changed list must not verify")
	}
	if !e.gw.hubRev.revoked(cid2, pub2) {
		t.Fatal("held list must be kept")
	}
	// Restart: the stored list is verified and applied; a tampered stored list stops start-up.
	stored := filepath.Join(dir, "revocations.json")
	if _, err := os.Stat(stored); err != nil {
		t.Fatal("list must be stored")
	}
	g2 := &Gateway{share: e.gw.share, hubRev: newHubRevocations(e.gw.Cfg.Fabric)}
	if err := g2.hubRevLoadStored(time.Now()); err != nil || !g2.hubRev.revoked(cid, "") {
		t.Fatalf("stored list: %v", err)
	}
	raw, _ := os.ReadFile(stored)
	if err := os.WriteFile(stored, bytes.Replace(raw, []byte("bafk"), []byte("bafl"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	g3 := &Gateway{share: e.gw.share, hubRev: newHubRevocations(e.gw.Cfg.Fabric)}
	if err := g3.hubRevLoadStored(time.Now()); err == nil {
		t.Fatal("tampered stored list must stop start-up")
	}
}

func TestHubRevocationsConfig(t *testing.T) {
	key := strings.Repeat("ab", 32)
	for i, c := range []struct{ hub, url, key string }{
		{"off", "https://master.example.org", key},
		{"on", "http://master.example.org", key},
		{"on", "https://user:pw@master.example.org", key},
		{"on", "https://master.example.org", "XY"},
		{"on", "", key},
		{"on", "https://master.example.org?x=1", key},
	} {
		f := defaultFabric()
		f.Hub, f.HubRevocationsURL, f.HubRevocationsKey, f.HubRevocationsPollSec = c.hub, c.url, c.key, 300
		if f.validate() == nil {
			t.Errorf("case %d must fail start-up", i)
		}
	}
	f := defaultFabric()
	f.Hub, f.HubRevocationsURL, f.HubRevocationsKey, f.HubRevocationsPollSec = "on", "https://master.example.org", key, 10
	if f.validate() == nil {
		t.Error("poll below 30 s must fail")
	}
	for _, u := range []string{"https://master.example.org", "http://127.0.0.1:" + strconv.Itoa(8080)} {
		f.HubRevocationsURL, f.HubRevocationsPollSec = u, 300
		if err := f.validate(); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}
