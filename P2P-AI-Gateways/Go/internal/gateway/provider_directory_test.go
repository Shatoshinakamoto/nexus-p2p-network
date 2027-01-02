// provider_directory_test.go covers the list of providers (provider_directory.go, DSV-91): who may see what, that reach is
// counted by the gateway and only while it runs, that it survives a restart, and that no peer id or address is shown.
package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProviderDirectory(t *testing.T) {
	if r := setup(t, nil).call("GET", "/v1/p2p/directory", adminKey, nil); r.status != 404 {
		t.Fatalf("off: %d", r.status)
	}
	file := filepath.Join(t.TempDir(), "directory.json")
	ae, wn, key, _, _ := webSetup(t, "all", netRecord(), func(c *Config) { c.DirectoryFile = file })
	if err := ae.gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	if r := ae.call("GET", "/v1/p2p/directory", "", nil); r.status != 401 {
		t.Errorf("no key: %d", r.status)
	}
	if r := ae.call("GET", "/v1/p2p/directory?service=horse", key, nil); r.status != 400 {
		t.Errorf("unknown service: %d", r.status)
	}
	rows := func(q string) []any {
		t.Helper()
		return mustStatus(t, ae.call("GET", "/v1/p2p/directory"+q, key, nil), 200, "directory").json["data"].([]any)
	}
	l := rows("?service=web")
	if len(l) != 1 || l[0].(Map)["reach"] != nil || l[0].(Map)["known_since"] != nil { // nothing was measured yet
		t.Fatalf("%v", l)
	}
	d, now := ae.gw.directory, time.Now()
	for range 3 {
		d.look(now)
	}
	// The node goes away for one minute: the gateway sees it, whatever the node says later.
	peer := ae.gw.attach.peers[wn.f.peer]
	ae.gw.attach.mu.Lock()
	node := peer.node
	peer.node = nil
	ae.gw.attach.mu.Unlock()
	d.look(now)
	if len(rows("")) != 0 {
		t.Error("a node that is not there is offered")
	}
	ae.gw.attach.mu.Lock()
	peer.node = node
	ae.gw.attach.mu.Unlock()
	l = rows("")
	x := l[0].(Map)
	if reach := x["reach"].(Map); len(l) != 1 || reach["good"] != 3.0 || reach["of"] != 4.0 || x["known_since"] != float64(now.Unix()) {
		t.Fatalf("%v", x)
	}
	r := ae.call("GET", "/v1/p2p/directory", key, nil)
	if strings.Contains(r.text, wn.f.peer) || strings.Contains(r.text, "127.0.0.1") || strings.Contains(r.text, "score\":") {
		t.Errorf("the list shows too much: %s", r.text) // CWE-200
	}
	if len(rows("?service=storage")) != 0 {
		t.Error("storage without a provider")
	}

	// It is still known after a restart, old days fall out of the count, and a node that stays away is forgotten.
	d.close()
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), wn.f.peer) {
		t.Error("the file holds a peer id")
	}
	if err := ae.gw.initDirectory(); err != nil {
		t.Fatal(err)
	}
	d = ae.gw.directory
	id := x["id"].(string)
	if _, reach := d.reach(id, now); reach == nil || reach.(Map)["of"] != 4 {
		t.Errorf("after a restart: %v", reach)
	}
	if _, reach := d.reach(id, now.AddDate(0, 0, 31)); reach != nil {
		t.Errorf("a month later: %v", reach)
	}
	d.mu.Lock()
	d.data.Nodes["p-gone"] = &dirNode{Seen: now.AddDate(0, 0, -91).Unix()}
	d.mu.Unlock()
	d.look(now)
	if d.data.Nodes["p-gone"] != nil || d.data.Nodes[id] == nil {
		t.Error("the wrong node was forgotten")
	}
	d.close()
	if err := os.WriteFile(file, []byte(`{"format":"other"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ae.gw.initDirectory() == nil { // CWE-636
		t.Error("a damaged file was taken")
	}
	if validDirectoryConfig(&Config{DirectoryFile: "x.json"}) == nil || validDirectoryConfig(&Config{DirectoryFile: file, RedisURL: "redis://x"}) == nil {
		t.Error("wrong settings were taken")
	}
	ae.gw.directory = nil // closed above
}

// Providers of storage are measured by the random checks of the file buckets, not by minutes.
func TestProviderDirectoryStorage(t *testing.T) {
	b := startBuckets(t, func(c *Config) {
		c.DirectoryFile = filepath.Join(c.WorkspaceDir+"-d", "d.json")
		_ = os.MkdirAll(filepath.Dir(c.DirectoryFile), 0o700)
	})
	_, key := b.key("u")
	host := strings.Repeat("ab", 32)
	day := time.Now().UTC().Format(time.DateOnly)
	for name, text := range map[string]string{
		"providers.json": `{"copies":1,"peers":["` + host + `@192.0.2.7:9"]}`,
		"statement.json": `{"days":{"` + host + `":[{"day":"2020-01-02","checks":9,"bytes":1},{"day":"` + day + `","checks":4,"failed":1,"bytes":1}]}}`} {
		if err := os.WriteFile(filepath.Join(b.dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, body := b.do(200, key, "GET", "/v1/p2p/directory?service=storage", nil)
	if s := string(body); !strings.Contains(s, `"good":3`) || !strings.Contains(s, `"of":4`) || !strings.Contains(s, `"known_since":1577923200`) || strings.Contains(s, host) || strings.Contains(s, "192.0.2.7") {
		t.Errorf("%s", s)
	}
}
