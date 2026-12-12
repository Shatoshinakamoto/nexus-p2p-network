package gateway

// coord_queues_file_test.go — tests for CWF-16 (coord_queues_file.go): resources and live tickets survive a
// restart (holder keeps its turn, the waiter keeps its place and still wakes on release), the file is owner-only
// and holds no key secrets, a deleted key's ticket is dropped on load, a bad or linked file fails closed (503, file
// left untouched), and a relative path is refused at config time.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// restartCoord forgets the in-memory book, so the next coordinator request loads it from the file again.
func restartCoord(e *env) { coordBooks.Delete(e.gw) }

func coordFileCfg(path string) func(*Config) {
	return func(c *Config) { coordOnCfg(c); c.Fabric.CoordQueuesFile = path }
}

func TestCoordQueuesSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coord.json")
	e := setup(t, coordFileCfg(path))
	res := mkCoordResource(t, e, "Owner PC", 1, "fifo")
	a, b := e.userKey(-1), e.userKey(-1)
	ta := coordJoin(t, e, a, res, 1)
	tb := coordJoin(t, e, b, res, 1)
	fi, err := os.Stat(path)
	if err != nil || (!isWindows() && fi.Mode().Perm() != 0o600) { // no Unix mode bits on Windows
		t.Fatalf("file mode: %v %v", fi, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), a) || strings.Contains(string(raw), b) {
		t.Fatal("the file holds a key secret") // CWE-312
	}

	restartCoord(e)
	if r := e.call("GET", "/v1/coord/tickets/"+ta["id"].(string), a, nil); r.status != 200 || r.json["state"] != "held" {
		t.Fatalf("holder after restart: %d %s", r.status, r.text)
	}
	if r := e.call("GET", "/v1/coord/tickets/"+tb["id"].(string), a, nil); r.status != 404 {
		t.Fatalf("owner-only after restart: %d", r.status) // CWE-639 still holds
	}
	// The waiter still wakes the moment the holder releases.
	done := make(chan resp, 1)
	go func() { done <- e.call("GET", "/v1/coord/tickets/"+tb["id"].(string)+"/wait?timeout_s=20", b, nil) }()
	time.Sleep(150 * time.Millisecond)
	if r := e.call("DELETE", "/v1/coord/tickets/"+ta["id"].(string), a, nil); r.status != 200 {
		t.Fatalf("release: %d", r.status)
	}
	select {
	case r := <-done:
		if r.json["state"] != "held" {
			t.Fatalf("waiter after release: %s", r.text)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter did not wake")
	}
	// And that hand-off is itself persisted.
	restartCoord(e)
	if r := e.call("GET", "/v1/coord/tickets/"+tb["id"].(string), b, nil); r.json["state"] != "held" {
		t.Fatalf("hand-off after a second restart: %s", r.text)
	}
	if r := e.call("GET", "/v1/coord/tickets/"+ta["id"].(string), a, nil); r.status != 404 {
		t.Fatalf("ended tickets are not kept: %d", r.status)
	}
}

func TestCoordFileDropsDeletedKeysAndExpiredLeases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coord.json")
	e := setup(t, coordFileCfg(path))
	res := mkCoordResource(t, e, "GPU", 1, "fifo")
	a, b := e.userKey(-1), e.userKey(-1)
	ta := coordJoin(t, e, a, res, 1)
	tb := coordJoin(t, e, b, res, 1)
	// Key a is deleted while the gateway is down: its held ticket must not keep the turn.
	if !e.gw.Keys.Delete(e.gw.Keys.Authenticate(a).ID) {
		t.Fatal("delete key")
	}
	restartCoord(e)
	if r := e.call("GET", "/v1/coord/tickets/"+tb["id"].(string), b, nil); r.json["state"] != "held" {
		t.Fatalf("waiter after its holder's key was deleted: %s", r.text)
	}
	if r := e.call("GET", "/v1/coord/tickets/"+ta["id"].(string), adminKey, nil); r.status != 404 {
		t.Fatalf("deleted key's ticket kept: %d", r.status)
	}
	// A lease that ran out while the gateway was down ends on load.
	raw, _ := os.ReadFile(path)
	var doc coordFileDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for i := range doc.Tickets {
		if doc.Tickets[i].State == "held" {
			doc.Tickets[i].Expires = time.Now().Add(-time.Minute).Unix()
		}
	}
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	restartCoord(e)
	if r := e.call("GET", "/v1/coord/tickets/"+tb["id"].(string), b, nil); r.status != 404 && r.json["state"] != "expired" {
		t.Fatalf("expired lease kept after restart: %d %s", r.status, r.text)
	}
}

func TestCoordFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"not json":      "{",
		"wrong format":  `{"format":2,"resources":[],"tickets":[]}`,
		"unknown field": `{"format":1,"resources":[],"tickets":[],"extra":1}`,
		"bad id":        `{"format":1,"resources":[{"id":"cr_ZZ","name":"PC","order":"fifo","capacity":1,"lease_s":3600,"created":0}],"tickets":[]}`,
		"control char":  `{"format":1,"resources":[{"id":"cr_0123456789ab","name":"P\nC","order":"fifo","capacity":1,"lease_s":3600,"created":0}],"tickets":[]}`,
		"over capacity": `{"format":1,"resources":[{"id":"cr_0123456789ab","name":"PC","order":"fifo","capacity":1,"lease_s":3600,"created":0}],"tickets":[{"id":"ct_0123456789abcdef01234567","key_id":"admin-root","resource":"cr_0123456789ab","units":2,"state":"waiting","joined":1}]}`,
	}
	for name, body := range cases {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		e := setup(t, coordFileCfg(path))
		if r := e.call("GET", "/v1/coord/resources", e.userKey(-1), nil); r.status != 503 {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
		if r := e.call("POST", coordAdminRoute, adminKey, Map{"name": "PC"}); r.status != 503 {
			t.Fatalf("%s: admin create on a bad file: %d", name, r.status)
		}
		if got, _ := os.ReadFile(path); string(got) != body {
			t.Fatalf("%s: the bad file was overwritten", name)
		}
	}
	// A link in place of the file is refused (CWE-59).
	real := filepath.Join(dir, "real.json")
	_ = os.WriteFile(real, []byte(`{"format":1,"resources":[],"tickets":[]}`), 0o600)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err == nil {
		e := setup(t, coordFileCfg(link))
		if r := e.call("GET", "/v1/coord/resources", e.userKey(-1), nil); r.status != 503 {
			t.Fatalf("link: %d", r.status)
		}
	}
	// Config: the path must be absolute.
	f := defaultFabric()
	f.CoordQueuesFile = "coord.json"
	if f.validate() == nil {
		t.Fatal("relative GATEWAY_COORD_QUEUES_FILE accepted")
	}
}
