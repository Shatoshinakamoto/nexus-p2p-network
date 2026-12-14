// Tests for `p2plab replica` (B5, 2026-12-12). Security exercised: flags are checked before any file is read, the
// address must be loopback (CWE-1327), a symlinked HAR is refused (CWE-59), the server stops at --max-wall-s
// (CWE-400), and the summary carries no query values or cookies (CWE-200, CWE-522).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testHAR = `{"log":{"version":"1.2","entries":[
 {"request":{"method":"GET","url":"https://app.example/?token=Q-SECRET","headers":[{"name":"Authorization","value":"Bearer A-SECRET"}]},
  "response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"},{"name":"Set-Cookie","value":"sid=C-SECRET; HttpOnly"}],
   "content":{"mimeType":"text/html","text":"<p>hi</p>"}}}]}}`

func writeHAR(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "app.har")
	if err := os.WriteFile(p, []byte(testHAR), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReplicaFlagsAreChecked(t *testing.T) {
	har := writeHAR(t)
	link := filepath.Join(t.TempDir(), "link.har")
	if err := os.Symlink(har, link); err != nil {
		t.Skip("no symlinks here")
	}
	cases := []struct {
		args []string
		code int
	}{
		{[]string{}, 2},
		{[]string{"--har", har, "--addr", "0.0.0.0:0"}, 2},
		{[]string{"--har", har, "--addr", "example.com:80"}, 2},
		{[]string{"--har", har, "--max-wall-s", "0"}, 2},
		{[]string{"--har", har, "--max-mb", "999"}, 2},
		{[]string{"--har", har, "--origin", "http://app.example"}, 2},
		{[]string{"--har", har, "extra"}, 2},
		{[]string{"--har", link, "--summary"}, 1},
		{[]string{"--har", filepath.Join(t.TempDir(), "missing.har"), "--summary"}, 1},
		{[]string{"--har", har, "--summary", "--origin", "other.example"}, 1},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		if got := runReplica(c.args, &out, &errb); got != c.code {
			t.Errorf("runReplica(%q) = %d, want %d (stderr %q)", c.args, got, c.code, errb.String())
		}
		if strings.Contains(errb.String(), "SECRET") {
			t.Errorf("stderr leaks capture content: %q", errb.String())
		}
	}
}

func TestReplicaSummaryHasNoSecrets(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runReplica([]string{"--har", writeHAR(t), "--summary"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if strings.Contains(out.String(), "SECRET") {
		t.Fatalf("summary leaks: %s", out.String())
	}
	var s struct {
		Origins   []string `json:"origins"`
		Endpoints []struct {
			Path       string   `json:"path"`
			QueryNames []string `json:"query_names"`
		} `json:"endpoints"`
		CookiesRedacted int `json:"cookies_redacted"`
	}
	if err := json.Unmarshal(out.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Origins) != 1 || s.Origins[0] != "app.example" || len(s.Endpoints) != 1 || s.Endpoints[0].QueryNames[0] != "token" || s.CookiesRedacted != 1 {
		t.Fatalf("summary = %s", out.String())
	}
}

func TestReplicaServesThenStopsAtMaxWall(t *testing.T) {
	pr, pw := io.Pipe()
	done := make(chan int, 1)
	go func() {
		code := runReplica([]string{"--har", writeHAR(t), "--max-wall-s", "2"}, pw, io.Discard)
		pw.Close()
		done <- code
	}()
	line, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	var hello struct {
		Listening string `json:"listening"`
		Entries   int    `json:"entries"`
	}
	if err := json.Unmarshal([]byte(line), &hello); err != nil || !strings.HasPrefix(hello.Listening, "http://127.0.0.1:") || hello.Entries != 1 {
		t.Fatalf("first line = %q (%v)", line, err)
	}
	res, err := (&http.Client{Timeout: 5 * time.Second}).Get(hello.Listening + "/?token=anything-else")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 { // the recorded query value differs, so it is not in the capture
		t.Errorf("status %d", res.StatusCode)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("did not stop at --max-wall-s")
	}
}
