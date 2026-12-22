package main

// fleet_test.go -- `p2pnode --fleet-op` (SHP-N1) against a small carrier that keeps a real fleet.Log: genesis, add,
// remove, sync after a gateway restart; nothing signed without "yes"; a swapped, tampered or rolled-back log refused;
// API key handling; offline use.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

const fleetTestKey = "p2p-test-key-0123456789"

// fakeCarrier answers /v1/fleet/log like the gateway; tamper, when set, changes the GET answer.
type fakeCarrier struct {
	mu     sync.Mutex
	log    *fleet.Log
	posts  int
	tamper func([]byte) []byte
}

func (c *fakeCarrier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "message": "\x1b[31mcolour"}})
	}
	switch {
	case r.Header.Get("Authorization") != "Bearer "+fleetTestKey:
		refuse(401, "unauthorized")
	case r.URL.Path != "/v1/fleet/log":
		refuse(404, "not_found")
	case r.Method == "GET":
		b, _ := json.Marshal(map[string]any{"object": "fleet.log", "ops": c.log.Ops(), "state": c.log.State()})
		if c.tamper != nil {
			b = c.tamper(b)
		}
		_, _ = w.Write(b)
	case r.Method == "POST":
		c.posts++
		var body struct {
			Ops []fleet.Op `json:"ops"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{"results": c.log.AddBatch(body.Ops, time.Now(), nil)})
	}
}

// device is one test machine: its key, config and log file.
type device struct {
	key, cfg, log, pub string
}

func newDevice(t *testing.T, gateway string) device {
	t.Helper()
	dir := t.TempDir()
	d := device{key: filepath.Join(dir, "identity.key"), cfg: filepath.Join(dir, "node.json"), log: filepath.Join(dir, "fleet.json")}
	if _, err := node.LoadOrCreateIdentity(d.key); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"node_name": "n", "gateway_url": gateway, "gateway_id": "gw-1",
		"gateway_public_key_hex": strings.Repeat("ab", 32), "identity_key_file": d.key})
	if err := os.WriteFile(d.cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := fleetCall(t, fleetFlags{op: "key", key: d.key}, "", "")
	if code != 0 {
		t.Fatal("key")
	}
	d.pub = out["public_key_hex"].(string)
	return d
}

func fleetCall(t *testing.T, a fleetFlags, cfg, stdin string) (int, map[string]any, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := fleetRun(a, cfg, strings.NewReader(stdin), &out, &errb)
	m := map[string]any{}
	_ = json.Unmarshal(out.Bytes(), &m)
	if strings.Contains(out.String()+errb.String(), fleetTestKey) || strings.Contains(out.String()+errb.String(), "\x1b") {
		t.Fatalf("the API key or the gateway's raw text was printed: %s %s", out.String(), errb.String())
	}
	return code, m, errb.String()
}

func TestFleetOpWithGateway(t *testing.T) {
	t.Setenv(node.FleetAPIKeyEnv, fleetTestKey)
	c := &fakeCarrier{log: fleet.New()}
	srv := httptest.NewServer(c)
	defer srv.Close()
	phone, laptop := newDevice(t, srv.URL), newDevice(t, srv.URL)

	// Shown first; only "yes" signs.
	for _, answer := range []string{"", "y\n", "no\n"} {
		code, _, text := fleetCall(t, fleetFlags{op: "genesis", label: "mobile", log: phone.log}, phone.cfg, answer)
		if code != 1 || c.posts != 0 || !strings.Contains(text, "not signed") {
			t.Fatalf("answer %q: exit %d, %d posts", answer, code, c.posts)
		}
	}
	if _, err := os.Stat(phone.log); !os.IsNotExist(err) {
		t.Fatal("an unsigned op left a log file")
	}
	code, out, text := fleetCall(t, fleetFlags{op: "genesis", label: "mobile", log: phone.log}, phone.cfg, "yes\n")
	if code != 0 || out["result"] != "accepted" {
		t.Fatalf("genesis: %d %v %s", code, out, text)
	}
	id := out["fleet_id"].(string)
	code, out, text = fleetCall(t, fleetFlags{op: "add", device: laptop.pub, label: "work", log: phone.log}, phone.cfg, "yes\n")
	if code != 0 || out["result"] != "accepted" {
		t.Fatalf("add: %d %v", code, out)
	}
	// What was shown is what was signed.
	b, _ := json.Marshal(out["op"])
	var op fleet.Op
	_ = json.Unmarshal(b, &op)
	if !strings.Contains(text, strings.ReplaceAll(string(op.SignedBytes()), "\x00", "|")) || !strings.Contains(text, laptop.pub) || !strings.Contains(text, id) {
		t.Fatalf("the prompt does not show the signed op:\n%s", text)
	}
	// The laptop syncs its copy. Without a local copy or --fleet-id a signer is told the fleet is not pinned.
	if code, out, _ = fleetCall(t, fleetFlags{op: "sync", log: laptop.log, id: id}, laptop.cfg, ""); code != 0 || out["fleet_id"] != id {
		t.Fatalf("sync: %d %v", code, out)
	}
	if _, _, text = fleetCall(t, fleetFlags{op: "label", device: laptop.pub, label: "home"}, laptop.cfg, "no\n"); !strings.Contains(text, "NOT PINNED") {
		t.Fatalf("no pin warning:\n%s", text)
	}
	// The gateway forgets its copy (restart): the next op brings the whole log back.
	c.log = fleet.New()
	code, out, _ = fleetCall(t, fleetFlags{op: "remove", device: laptop.pub, log: phone.log, yes: true}, phone.cfg, "")
	if code != 0 || out["accepted"] != 3.0 || c.log.State().FleetID != id || len(c.log.State().Members) != 1 {
		t.Fatalf("remove after a restart: %d %v", code, out)
	}
	// The removed laptop, which hears of it from the gateway, signs nothing more.
	posts := c.posts
	if code, _, text = fleetCall(t, fleetFlags{op: "add", device: strings.Repeat("0a", 32), log: laptop.log, yes: true}, laptop.cfg, ""); code != 2 ||
		!strings.Contains(text, "signer_removed") || c.posts != posts {
		t.Fatalf("a removed device signed: %d %s", code, text)
	}
	// show: verified state on stdout.
	if code, out, _ = fleetCall(t, fleetFlags{op: "show"}, phone.cfg, ""); code != 0 || out["fleet_id"] != id || len(out["ops"].([]any)) != 3 {
		t.Fatalf("show: %d %v", code, out)
	}
	// Refused key: status and code only.
	t.Setenv(node.FleetAPIKeyEnv, "another-key-0123456789")
	if code, out, _ = fleetCall(t, fleetFlags{op: "show"}, phone.cfg, ""); code != 1 || out["status"] != 401.0 || out["code"] != "unauthorized" {
		t.Fatalf("wrong key: %d %v", code, out)
	}
}

func TestFleetOpRefusesABadCarrierLog(t *testing.T) {
	t.Setenv(node.FleetAPIKeyEnv, fleetTestKey)
	c := &fakeCarrier{log: fleet.New()}
	srv := httptest.NewServer(c)
	defer srv.Close()
	phone, other, evil := newDevice(t, srv.URL), newDevice(t, srv.URL), newDevice(t, srv.URL)
	if code, _, _ := fleetCall(t, fleetFlags{op: "genesis", log: phone.log, yes: true}, phone.cfg, ""); code != 0 {
		t.Fatal("genesis")
	}
	id := c.log.ID()
	add := fleetFlags{op: "add", device: other.pub, log: phone.log, yes: true}
	posts := c.posts
	expect := func(name string, a fleetFlags) {
		t.Helper()
		code, out, text := fleetCall(t, a, phone.cfg, "")
		if code == 0 || c.posts != posts || strings.Contains(text, "about to sign") {
			t.Fatalf("%s: exit %d %v %s", name, code, out, text)
		}
	}
	c.tamper = func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"op":"add"`), []byte(`"op":"add","label":"work"`), 1)
	}
	expect("tampered log", add)
	c.tamper = nil
	// The carrier offers a fleet of its own that lists this phone as a member.
	good := c.log
	c.log = fleet.New()
	if code, _, _ := fleetCall(t, fleetFlags{op: "genesis", yes: true}, evil.cfg, ""); code != 0 {
		t.Fatal("second fleet")
	}
	if code, _, _ := fleetCall(t, fleetFlags{op: "add", device: phone.pub, yes: true}, evil.cfg, ""); code != 0 {
		t.Fatal("second fleet add")
	}
	posts = c.posts
	expect("swapped fleet, own copy", add)
	add.log, add.id = "", id
	expect("swapped fleet, pinned id", add)
	expect("genesis over an existing fleet", fleetFlags{op: "genesis", yes: true})
	c.log = good
}

func TestFleetOpArgumentsAndKeySources(t *testing.T) {
	t.Setenv(node.FleetAPIKeyEnv, "")
	c := &fakeCarrier{log: fleet.New()}
	srv := httptest.NewServer(c)
	defer srv.Close()
	d := newDevice(t, srv.URL)
	pub := strings.Repeat("0a", 32)
	for name, tc := range map[string]struct {
		a   fleetFlags
		cfg string
	}{
		"unknown action":     {fleetFlags{op: "delete", key: d.key, log: d.log}, ""},
		"no log, no config":  {fleetFlags{op: "add", key: d.key, device: pub}, ""},
		"missing log":        {fleetFlags{op: "add", key: d.key, device: pub, log: d.log}, ""},
		"key and config":     {fleetFlags{op: "genesis", key: d.key}, d.cfg},
		"no key file":        {fleetFlags{op: "genesis", key: d.key + ".typo", log: d.log}, ""},
		"offline gateway":    {fleetFlags{op: "genesis", key: d.key, log: d.log, gateway: "https://g.example"}, ""},
		"sync without file":  {fleetFlags{op: "sync"}, d.cfg},
		"device with show":   {fleetFlags{op: "show", log: d.log, device: pub}, ""},
		"bad label":          {fleetFlags{op: "genesis", key: d.key, log: d.log, label: "Work", yes: true}, ""},
		"genesis for other":  {fleetFlags{op: "genesis", key: d.key, log: d.log, device: pub, yes: true}, ""},
		"no API key":         {fleetFlags{op: "show"}, d.cfg},
		"API key over http":  {fleetFlags{op: "show", gateway: "http://gw.example.org:8080", apiKeyFile: writeKey(t, 0o600)}, d.cfg},
		"credentials in URL": {fleetFlags{op: "show", gateway: "https://u:p@gw.example.org", apiKeyFile: writeKey(t, 0o600)}, d.cfg},
	} {
		if code, _, text := fleetCall(t, tc.a, tc.cfg, ""); code != 2 {
			t.Errorf("%s: exit %d %s", name, code, text)
		}
	}
	if _, err := os.Stat(d.key + ".typo"); !os.IsNotExist(err) {
		t.Fatal("a key file was created")
	}
	if code, _, text := fleetCall(t, fleetFlags{op: "show", apiKeyFile: writeKey(t, 0o600)}, d.cfg, ""); code != 0 {
		t.Fatalf("owner-only key file: %s", text)
	}
	if runtime.GOOS != "windows" {
		if code, _, _ := fleetCall(t, fleetFlags{op: "show", apiKeyFile: writeKey(t, 0o644)}, d.cfg, ""); code != 2 {
			t.Fatal("a key file others can read was used")
		}
	}
	t.Setenv(node.FleetAPIKeyEnv, fleetTestKey)
	if code, _, _ := fleetCall(t, fleetFlags{op: "show", apiKeyFile: writeKey(t, 0o600)}, d.cfg, ""); code != 2 {
		t.Fatal("two API keys at once were accepted")
	}
}

func writeKey(t *testing.T, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "api-key")
	if err := os.WriteFile(p, []byte(fleetTestKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFleetOpOffline(t *testing.T) {
	a, b := newDevice(t, "https://unused.example.org"), newDevice(t, "https://unused.example.org")
	code, out, _ := fleetCall(t, fleetFlags{op: "genesis", key: a.key, log: a.log, label: "personal"}, "", "yes\n")
	if code != 0 || len(out["ops"].([]any)) != 1 {
		t.Fatalf("genesis: %d %v", code, out)
	}
	if code, out, _ = fleetCall(t, fleetFlags{op: "add", key: a.key, log: a.log, device: b.pub}, "", "yes\n"); code != 0 {
		t.Fatalf("add: %d %v", code, out)
	}
	// The printed ops are the body of POST /v1/fleet/log; the file holds the whole log, so the next op chains on it.
	l, err := fleet.LoadFile(a.log, time.Now())
	if err != nil || l.Len() != 2 || len(l.State().Members) != 2 || l.State().HeadSeq != 1 {
		t.Fatalf("log file: %v", err)
	}
	// A device that is not a member cannot sign on a copy of the log.
	x := newDevice(t, "https://unused.example.org")
	if code, _, text := fleetCall(t, fleetFlags{op: "remove", key: x.key, log: a.log, device: b.pub, yes: true}, "", ""); code != 2 || !strings.Contains(text, "not_member") {
		t.Fatalf("stranger: %d %s", code, text)
	}
}
