package main

// main_test.go -- the command as a person uses it: a provider from a settings file, publish, push, check, preview, private files
// and wrong use. Security: everything stays on the loopback interface and in temporary folders.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

// call runs the command and returns what it printed.
func call(t *testing.T, args ...string) (map[string]any, string, error) {
	t.Helper()
	return printed(t, func() error { return run(t.Context(), args) })
}

func printed(t *testing.T, f func() error) (map[string]any, string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	err = f()
	os.Stdout = old
	_ = w.Close()
	b, _ := io.ReadAll(r)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m, string(b), err
}

func ok(t *testing.T, args ...string) map[string]any {
	t.Helper()
	m, out, err := call(t, args...)
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return m
}

func write(t *testing.T, file, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// background runs a command that keeps running and returns its first output.
func background(t *testing.T, args ...string) map[string]any {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	ctx, cancel := context.WithCancel(t.Context())
	end := make(chan error, 1)
	go func() { end <- run(ctx, args) }()
	var m map[string]any
	_ = r.SetReadDeadline(time.Now().Add(20 * time.Second))
	err = json.NewDecoder(r).Decode(&m)
	os.Stdout = old
	t.Cleanup(func() {
		cancel()
		if err := <-end; err != nil {
			t.Errorf("%v ended with %v", args, err)
		}
		_ = w.Close()
	})
	if err != nil {
		t.Fatalf("%v printed nothing: %v", args, err)
	}
	return m
}

func TestOwnerAndProvider(t *testing.T) {
	d := t.TempDir()
	home := filepath.Join(d, "home")
	owner := ok(t, "init", "--home", home)["owner_key"].(string)
	conf := filepath.Join(d, "provider.json")
	b, _ := json.Marshal(map[string]any{"state": filepath.Join(d, "state"), "listen": "127.0.0.1:0", "keep_free_bytes": 1 << 20,
		"folders": []any{map[string]any{"path": filepath.Join(d, "disk"), "max_bytes": 64 << 20}},
		"owners":  []any{map[string]any{"key": owner, "max_bytes": 32 << 20}}, "web": map[string]any{"listen": "127.0.0.1:0"}})
	write(t, conf, string(b))
	key := ok(t, "key", "--config", conf)["provider_key"].(string)
	up := background(t, "serve", "--config", conf)
	if up["provider_key"] != key {
		t.Fatalf("serve shows another key: %v", up)
	}
	peer := key + "@" + up["listen"].(string)
	ok(t, "provider", "add", peer, "--home", home)
	ok(t, "provider", "copies", "1", "--home", home)
	if m := ok(t, "provider", "--home", home, "list"); len(m["peers"].([]any)) != 1 {
		t.Fatalf("providers: %v", m)
	}
	write(t, filepath.Join(d, "www", "index.html"), "hello")
	site := ok(t, "publish", "--home", home, "--site", "s", "--dir", filepath.Join(d, "www"))
	write(t, filepath.Join(d, "tax.txt"), "private numbers")
	ok(t, "put", "--home", home, "--file", filepath.Join(d, "tax.txt"))
	ok(t, "push", "--home", home)
	ok(t, "check", "--home", home)
	if _, out, err := call(t, "files", "--home", home); err != nil || !strings.Contains(out, "tax.txt") || strings.Contains(out, `"key"`) {
		t.Errorf("files: %v %s", err, out)
	}
	visit := func(addr string) string {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+addr+"/", nil)
		req.Host = site["id"].(string) + ".localhost"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := visit(up["web"].(string)); got != "hello" {
		t.Errorf("the provider shows %q", got)
	}
	if m := ok(t, "status", "--config", conf); m["provider_key"] != key || m["open_now"] != true ||
		m["folders"].([]any)[0].(map[string]any)["used_bytes"].(float64) < 5 {
		t.Errorf("status: %v", m)
	}
	if _, out, err := call(t, "sites", "--home", home); err != nil || !strings.Contains(out, site["id"].(string)) || strings.Contains(out, "head") {
		t.Errorf("sites: %v %s", err, out)
	}
	pre := background(t, "preview", "--home", home, "--site", "s", "--listen", "127.0.0.1:0")["open"].(string)
	if got := visit("127.0.0.1:" + strings.TrimSuffix(pre[strings.LastIndex(pre, ":")+1:], "/")); got != "hello" {
		t.Errorf("the preview shows %q", got)
	}
	write(t, filepath.Join(d, "www", "index.html"), "second")
	ok(t, "publish", "--home", home, "--site", "s", "--dir", filepath.Join(d, "www"))
	ok(t, "rollback", "--home", home, "--site", "s", "--to", "1")
	if m := ok(t, "releases", "--home", home, "--site", "s"); len(m["releases"].([]any)) != 3 {
		t.Errorf("releases: %v", m)
	}
	// Another computer with only the secret.
	home2 := filepath.Join(d, "home2")
	ok(t, "init", "--home", home2)
	b, _ = os.ReadFile(filepath.Join(home, "owner.secret"))
	write(t, filepath.Join(home2, "owner.secret"), string(b))
	ok(t, "provider", "add", peer, "--home", home2)
	ok(t, "recover", "--home", home2)
	out := filepath.Join(d, "back.txt")
	ok(t, "get", "--home", home2, "--name", "tax.txt", "--out", out)
	if b, _ := os.ReadFile(out); !bytes.Equal(b, []byte("private numbers")) {
		t.Errorf("came back as %q", b)
	}
	ok(t, "forget", "--home", home, "--name", "tax.txt")
	ok(t, "provider", "remove", key, "--home", home)
	if _, _, err := call(t, "push", "--home", home); err == nil {
		t.Error("push without a provider succeeded")
	}
}

func TestWrongUseStops(t *testing.T) {
	home := filepath.Join(t.TempDir(), "h")
	ok(t, "init", "--home", home)
	for _, a := range [][]string{{}, {"nothing", "--home", home}, {"publish", "--home", home}, {"publish", "--home", home, "word", "--days", "3"},
		{"push", "--homes", home}, {"get", "--home", home}, {"serve"}, {"provider", "add", "--home", home}, {"provider", "add", "x", "--home", home, "y"},
		{"preview", "--home", home, "--listen", "0.0.0.0:80"}, {"preview", "--home", home, "--listen", "localhost:80"}} {
		if _, _, err := call(t, a...); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", a, err)
		}
	}
	if _, _, err := call(t, "files", "--home", home+"-missing"); err == nil {
		t.Error("a home was made without init")
	}
	if _, _, err := call(t, "provider", "add", "not-a-peer", "--home", home); err == nil {
		t.Error("a wrong provider was kept")
	}
}

func TestStatusRefusesWhatServeRefuses(t *testing.T) {
	d := t.TempDir()
	conf := filepath.Join(d, "p.json")
	base := `{"state": "` + filepath.ToSlash(d) + `/s", "folders": [{"path": "` + filepath.ToSlash(d) + `/f", "max_bytes": 2000000}]`
	write(t, conf, base+"}")
	ok(t, "status", "--config", conf)
	for _, bad := range []string{`"hours": ["never"]`, `"owners": [{"key": "x", "max_bytes": 1}]`, `"relays": ["ftp://x"]`, `"refused_sites": ["x"]`,
		`"follow": [{"site": "x"}]`, `"upload_bytes_per_second": 1`, `"unknown": 1`} {
		write(t, conf, base+", "+bad+"}")
		if _, _, err := call(t, "status", "--config", conf); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestStoppedPublishNamesTheFile(t *testing.T) {
	d := t.TempDir()
	home := filepath.Join(d, "h")
	ok(t, "init", "--home", home)
	secret := "AKIA" + strings.Repeat("Q7", 8) // shaped like a cloud key, not one
	write(t, filepath.Join(d, "www", "index.html"), "aws_access_key_id = "+secret)
	m, out, err := call(t, "publish", "--home", home, "--site", "s", "--dir", filepath.Join(d, "www"))
	rows, _ := m["stopped"].([]any)
	if err == nil || len(rows) == 0 || rows[0].(map[string]any)["file"] != "index.html" || strings.Contains(out, secret) {
		t.Fatalf("%v %s", err, out)
	}
	ok(t, "publish", "--home", home, "--site", "s", "--dir", filepath.Join(d, "www"), "--reviewed", "index.html")
}

func TestEndsWithParent(t *testing.T) {
	r, w := io.Pipe()
	ctx := untilClosed(t.Context(), r)
	_, _ = w.Write([]byte("ignored"))
	if ctx.Err() != nil {
		t.Fatal("it ended too early")
	}
	_ = w.Close()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("it did not end with its parent")
	}
}

func TestRefuseAndAllowByCommand(t *testing.T) {
	d := t.TempDir()
	conf := filepath.Join(d, "p.json")
	write(t, conf, `{"state": "`+filepath.ToSlash(d)+`/s", "folders": [{"path": "`+filepath.ToSlash(d)+`/f", "max_bytes": 2000000}]}`)
	home := filepath.Join(d, "h")
	ok(t, "init", "--home", home)
	write(t, filepath.Join(d, "www", "index.html"), "hello")
	id, _ := ok(t, "publish", "--home", home, "--site", "s", "--dir", filepath.Join(d, "www"))["id"].(string)
	ok(t, "refuse", "--config", conf, "--site", id, "--note", "not here")
	if m := ok(t, "reports", "--config", conf); len(m["refused"].([]any)) != 1 || len(m["reports"].([]any)) != 0 {
		t.Errorf("%v", m)
	}
	ok(t, "dismiss", "--config", conf, "--site", id)
	ok(t, "allow", "--config", conf, "--site", id)
	for _, a := range [][]string{{"allow", "--site", id}, {"refuse", "--site", "x"}, {"refuse"}} {
		if _, _, err := call(t, append(a, "--config", conf)...); err == nil {
			t.Errorf("%v was accepted", a)
		}
	}
}

// TestLimitsCommand (DSV-70, DSV-72): the desktop app checks a new limits file with this command before it replaces the old one.
func TestLimitsCommand(t *testing.T) {
	f := filepath.Join(t.TempDir(), "limits.json")
	t.Setenv(lendlimits.Env, f)
	if _, _, err := call(t, "limits"); err == nil {
		t.Error("a named file that is missing must be an error")
	}
	write(t, f, `{"format":"nexus-lend-limits-v1","off":["web"],"max_jobs":2}`)
	m := ok(t, "limits")
	no := m["refused"].(map[string]any)
	if m["found"] != true || no["web"] != "service_off" || no["storage"] != "" || m["limits"].(map[string]any)["max_jobs"] != 2.0 {
		t.Errorf("%v", m)
	}
	next := filepath.Join(filepath.Dir(f), "limits.new.json")
	write(t, next, `{"format":"nexus-lend-limits-v1","hours":["at night"]}`)
	if _, _, err := call(t, "limits", "--file", next); err == nil || !strings.Contains(err.Error(), "hours") {
		t.Errorf("a wrong file must be refused by name: %v", err)
	}
	write(t, next, `{"format":"nexus-lend-limits-v1","paused":true}`)
	if no := ok(t, "limits", "--file", next)["refused"].(map[string]any); no["storage"] != "paused" || no["web"] != "paused" {
		t.Errorf("%v", no)
	}
}
