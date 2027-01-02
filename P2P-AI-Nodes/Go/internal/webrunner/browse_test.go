package webrunner

// browse_test.go: web_browse (browse.go) and its route (server.go), against a fake Playwright MCP
// server. The test binary plays that server when P2PWEB_FAKE_MCP=1 (TestMain), so the runner's
// real process handling, JSON-RPC client and parsing are exercised without Node.js or Chromium.
// The fake writes every tools/call it gets to a log file, so the tests can check that the runner
// calls the allow-listed tools only, in order, with the arguments the steps asked for.
//
// SECURITY tests: only allow-listed tools are called; steps outside the grammar are refused; a
// page that leaves the signed site returns its address without its text; huge or endless output
// and a child that never answers end at the limits; the child gets a minimal environment; a
// signed web_fetch cannot be replayed as a browser job.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

func TestMain(m *testing.M) {
	if os.Getenv("P2PWEB_FAKE_MCP") == "1" {
		fakeMCP()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeMCP is a minimal Playwright MCP over stdio. P2PWEB_FAKE_MODE picks its behaviour.
func fakeMCP() {
	mode := os.Getenv("P2PWEB_FAKE_MODE")
	logf, _ := os.OpenFile(os.Getenv("P2PWEB_FAKE_LOG"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	env, _ := json.Marshal(map[string]any{"env": os.Environ()})
	fmt.Fprintln(logf, string(env))
	out := bufio.NewWriter(os.Stdout)
	send := func(v map[string]any) {
		v["jsonrpc"] = "2.0"
		b, _ := json.Marshal(v)
		out.Write(append(b, '\n'))
		out.Flush()
	}
	text := func(id any, s string, isErr bool) {
		send(map[string]any{"id": id, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}, "isError": isErr}})
	}
	page := "### Page\n- Page URL: https://docs.example.org/start\n- Page Title: Start page"
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	for in.Scan() {
		var m map[string]any
		if json.Unmarshal(in.Bytes(), &m) != nil {
			continue
		}
		id, method := m["id"], m["method"]
		switch method {
		case "initialize":
			if mode == "hang" {
				time.Sleep(time.Minute)
			}
			if mode == "request" {
				// A request from the server: the runner must refuse it and go on.
				send(map[string]any{"id": "srv-1", "method": "roots/list"})
				fmt.Fprintln(out, "a stray log line on stdout")
				out.Flush()
			}
			send(map[string]any{"id": id, "result": map[string]any{"protocolVersion": mcpProtocolVersion, "capabilities": map[string]any{"tools": map[string]any{}}}})
		case "tools/list":
			names := []string{"browser_navigate", "browser_click", "browser_type", "browser_snapshot", "browser_close",
				"browser_press_key", "browser_wait_for", "browser_navigate_back", "browser_select_option", "browser_hover",
				"browser_evaluate", "browser_run_code_unsafe", "browser_file_upload"}
			if mode == "notools" {
				names = []string{"browser_click"}
			}
			tools := []any{}
			for _, n := range names {
				tools = append(tools, map[string]any{"name": n})
			}
			send(map[string]any{"id": id, "result": map[string]any{"tools": tools}})
		case "tools/call":
			p, _ := m["params"].(map[string]any)
			b, _ := json.Marshal(p)
			fmt.Fprintln(logf, string(b))
			name, _ := p["name"].(string)
			args, _ := p["arguments"].(map[string]any)
			switch {
			case name == "browser_navigate" && mode == "refused":
				text(id, "### Error\nError: page.goto: net::ERR_TUNNEL_CONNECTION_FAILED at "+fmt.Sprint(args["url"]), true)
			case name == "browser_navigate" && mode == "httprefused":
				text(id, "### Page\n- Page URL: http://docs.example.org/\n- HTTP status: 403 Forbidden", false)
			case name == "browser_snapshot" && mode == "httprefused":
				text(id, "### Page\n- Page URL: http://docs.example.org/\n- HTTP status: 403 Forbidden\n### Snapshot\n```yaml\n- generic [ref=e2]: \"egress proxy refused this request: not_allowed\"\n```", false)
			case name == "browser_navigate" && mode == "offsite":
				text(id, "### Page\n- Page URL: https://evil.example.net/landing?x=1\n- Page Title: Elsewhere", false)
			case name == "browser_navigate":
				text(id, page, false)
			case name == "browser_click" && mode == "stepfail":
				text(id, "### Error\nError: Ref e9 not found in the current page snapshot.\nTry capturing new snapshot.", true)
			case name == "browser_click" && mode == "clickaway":
				text(id, "### Page\n- Page URL: https://other.example.com/\n- Page Title: Other", false)
			case name == "browser_click" && mode == "www":
				text(id, "### Page\n- Page URL: https://www.docs.example.org/next\n- Page Title: Next", false)
			case name == "browser_snapshot" && mode == "huge":
				fmt.Fprint(out, `{"jsonrpc":"2.0","id":`+fmt.Sprint(id)+`,"result":{"content":[{"type":"text","text":"`)
				chunk := strings.Repeat("x", 1<<16)
				for i := 0; i < 200; i++ { // 12.5 MiB on one line
					out.WriteString(chunk)
				}
				out.WriteString("\"}]}}\n")
				out.Flush()
			case name == "browser_snapshot":
				snap := "- heading \"Start\" [level=1] [ref=e1]\n- link \"Next\" [ref=e2]\n- textbox \"Search\" [ref=e3]\x07"
				if mode == "big" {
					snap += "\n" + strings.Repeat("- text: ééé\n", 5000)
				}
				status := ""
				if mode == "404" {
					status = "\n- HTTP status: 404 Not Found"
				}
				text(id, page+status+"\n### Snapshot\n```yaml\n"+snap+"\n```", false)
			default:
				text(id, "### Result\ndone", false)
			}
		}
	}
}

// fakeBrowser returns a Browser whose child is the fake MCP server in mode, and its log path.
func fakeBrowser(t *testing.T, mode string, lim BrowseLimits) (*Browser, string) {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	if lim.Timeout == 0 {
		// The program's own default. A shorter limit ran out on Windows while all node tests ran at once.
		lim.Timeout = 60 * time.Second
	}
	if lim.MaxTextBytes == 0 {
		lim.MaxTextBytes = 64 << 10
	}
	b := &Browser{Limits: lim, MCPVersion: "0.0.83", proxy: "egress:3128", tmpRoot: dir}
	b.command = func(ctx context.Context, home string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0])
		cmd.Env = []string{"P2PWEB_FAKE_MCP=1", "P2PWEB_FAKE_MODE=" + mode, "P2PWEB_FAKE_LOG=" + logPath, "HOME=" + home}
		return cmd
	}
	return b, logPath
}

// calls returns the tools/call names and arguments the fake got.
func calls(t *testing.T, logPath string) (names []string, args []map[string]any) {
	t.Helper()
	data, _ := os.ReadFile(logPath)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil || m["name"] == nil {
			continue
		}
		names = append(names, m["name"].(string))
		a, _ := m["arguments"].(map[string]any)
		args = append(args, a)
	}
	return names, args
}

func TestParseSteps(t *testing.T) {
	good := []any{
		map[string]any{"action": "click", "target": "e12"},
		map[string]any{"action": "type", "target": "f1e3", "text": "playwright mcp", "submit": true},
		map[string]any{"action": "press", "key": "Control+a"},
		map[string]any{"action": "select", "target": "e4", "values": []any{"de", "en"}},
		map[string]any{"action": "wait", "seconds": 2.0},
		map[string]any{"action": "wait", "text": "Results"},
		map[string]any{"action": "back"},
		map[string]any{"action": "hover", "target": "e7"},
	}
	steps, err := ParseSteps(good)
	if err != nil || len(steps) != 8 || steps[1].Text != "playwright mcp" || !steps[1].Submit || steps[4].Seconds != 2 {
		t.Fatalf("good steps: %v %v", steps, err)
	}
	if s, err := ParseSteps(nil); err != nil || s != nil {
		t.Fatalf("no steps: %v %v", s, err)
	}
	// SECURITY: every shape outside the grammar is refused (CWE-20).
	for i, bad := range []any{
		"click e1",
		append(append([]any{}, good...), map[string]any{"action": "back"}), // 9 steps
		[]any{"click"},
		[]any{map[string]any{"action": "evaluate", "target": "e1"}},
		[]any{map[string]any{"action": "run_code_unsafe"}},
		[]any{map[string]any{"action": "file_upload", "paths": []any{"/etc/passwd"}}},
		[]any{map[string]any{"action": "click", "target": "#login"}},               // a selector, not a reference
		[]any{map[string]any{"action": "click", "target": "text=Sign in"}},         // a selector
		[]any{map[string]any{"action": "click", "target": "e1", "button": "left"}}, // a field click does not take
		[]any{map[string]any{"action": "type", "target": "e1", "text": ""}},
		[]any{map[string]any{"action": "type", "target": "e1", "text": strings.Repeat("a", 513)}},
		[]any{map[string]any{"action": "type", "target": "e1", "text": "line\nbreak"}},
		[]any{map[string]any{"action": "type", "target": "e1", "text": "x", "submit": "yes"}},
		[]any{map[string]any{"action": "press", "key": "Enter;rm"}},
		[]any{map[string]any{"action": "select", "target": "e1", "values": []any{}}},
		[]any{map[string]any{"action": "select", "target": "e1", "values": []any{7.0}}},
		[]any{map[string]any{"action": "wait", "seconds": 11.0}},
		[]any{map[string]any{"action": "wait", "seconds": 1.5}},
		[]any{map[string]any{"action": "wait", "seconds": 1.0, "text": "x"}},
		[]any{map[string]any{"action": "wait"}},
		[]any{map[string]any{"action": "back", "target": "e1"}},
	} {
		if _, err := ParseSteps(bad); err == nil || err.Code != "invalid_argument" || strings.Contains(err.Message, "rm") {
			t.Errorf("bad steps %d accepted: %v", i, err)
		}
	}
}

func TestBrowseRunsAllowListedToolsInOrder(t *testing.T) {
	b, logPath := fakeBrowser(t, "ok", BrowseLimits{})
	steps, perr := ParseSteps([]any{
		map[string]any{"action": "type", "target": "e3", "text": "query", "submit": true},
		map[string]any{"action": "click", "target": "e2"},
		map[string]any{"action": "wait", "seconds": 1.0},
	})
	if perr != nil {
		t.Fatal(perr)
	}
	res, err := b.Browse(context.Background(), "https://docs.example.org/start#frag", steps)
	if err != nil {
		t.Fatalf("browse: %v", err)
	}
	if res.URL != "https://docs.example.org/start" || res.Title != "Start page" || res.LeftSite || res.Truncated {
		t.Fatalf("result: %+v", res)
	}
	// The YAML fence is gone and the BEL control character is removed (CWE-116).
	if !strings.HasPrefix(res.Text, "- heading \"Start\"") || strings.Contains(res.Text, "```") || strings.Contains(res.Text, "\x07") {
		t.Fatalf("text: %q", res.Text)
	}
	if len(res.Steps) != 3 || !res.Steps[0].OK || res.Steps[1].Action != "click" {
		t.Fatalf("steps: %+v", res.Steps)
	}
	names, args := calls(t, logPath)
	want := "browser_navigate,browser_type,browser_click,browser_wait_for,browser_snapshot,browser_close"
	if strings.Join(names, ",") != want {
		t.Fatalf("SECURITY: tools called %v, want %s", names, want)
	}
	// The fragment is not sent; the typed text and the wait reach the right tools.
	if args[0]["url"] != "https://docs.example.org/start" || args[1]["text"] != "query" || args[1]["submit"] != true ||
		args[1]["target"] != "e3" || args[3]["time"] != 1.0 {
		t.Fatalf("arguments: %v", args)
	}
	// SECURITY: the fake saw only the environment the runner set, never the test's (CWE-526).
	data, _ := os.ReadFile(logPath)
	var first struct {
		Env []string `json:"env"`
	}
	_ = json.Unmarshal([]byte(strings.SplitN(string(data), "\n", 2)[0]), &first)
	for _, e := range first.Env {
		if strings.HasPrefix(e, "HTTP") || strings.HasPrefix(e, "GO") {
			t.Fatalf("child environment leaked %s", e)
		}
	}
	// The job's temporary folder is removed.
	if left, _ := filepath.Glob(filepath.Join(b.tmpRoot, "browse-*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestBrowseOutcomes(t *testing.T) {
	click := []BrowseStep{{Action: "click", Target: "e9"}, {Action: "back"}}
	t.Run("refused by the proxy", func(t *testing.T) {
		b, _ := fakeBrowser(t, "refused", BrowseLimits{})
		if _, err := b.Browse(context.Background(), "https://docs.example.org/", nil); err == nil || err.Code != CodeRefused {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("refused by the proxy over plain http", func(t *testing.T) {
		b, logPath := fakeBrowser(t, "httprefused", BrowseLimits{})
		_, err := b.Browse(context.Background(), "http://docs.example.org/", click)
		if err == nil || err.Code != CodeRefused || err.Reason != "not_allowed" {
			t.Fatalf("got %v", err)
		}
		// No step runs on the proxy's refusal page.
		if names, _ := calls(t, logPath); strings.Join(names, ",") != "browser_navigate,browser_snapshot" {
			t.Fatalf("calls: %v", names)
		}
	})
	t.Run("redirect to another host", func(t *testing.T) {
		// SECURITY: the other host's address comes back, its content does not (CWE-601).
		b, logPath := fakeBrowser(t, "offsite", BrowseLimits{})
		res, err := b.Browse(context.Background(), "https://docs.example.org/", nil)
		if err != nil || !res.LeftSite || res.RedirectTo != "https://evil.example.net/landing?x=1" || res.Text != "" {
			t.Fatalf("got %+v %v", res, err)
		}
		if names, _ := calls(t, logPath); strings.Join(names, ",") != "browser_navigate" {
			t.Fatalf("SECURITY: the job went on after leaving the site: %v", names)
		}
	})
	t.Run("a click to another host", func(t *testing.T) {
		b, logPath := fakeBrowser(t, "clickaway", BrowseLimits{})
		res, err := b.Browse(context.Background(), "https://docs.example.org/", click)
		if err != nil || !res.LeftSite || res.RedirectTo != "https://other.example.com/" || len(res.Steps) != 1 {
			t.Fatalf("got %+v %v", res, err)
		}
		if names, _ := calls(t, logPath); strings.Join(names, ",") != "browser_navigate,browser_click" {
			t.Fatalf("calls after leaving: %v", names)
		}
	})
	t.Run("www counts as the same site", func(t *testing.T) {
		b, _ := fakeBrowser(t, "www", BrowseLimits{})
		res, err := b.Browse(context.Background(), "https://docs.example.org/", click[:1])
		if err != nil || res.LeftSite {
			t.Fatalf("got %+v %v", res, err)
		}
	})
	t.Run("a failed step stops the steps", func(t *testing.T) {
		b, logPath := fakeBrowser(t, "stepfail", BrowseLimits{})
		res, err := b.Browse(context.Background(), "https://docs.example.org/", click)
		if err != nil || len(res.Steps) != 1 || res.Steps[0].OK || res.Steps[0].Error != "Error: Ref e9 not found in the current page snapshot." {
			t.Fatalf("got %+v %v", res, err)
		}
		if names, _ := calls(t, logPath); strings.Join(names, ",") != "browser_navigate,browser_click,browser_snapshot,browser_close" {
			t.Fatalf("calls: %v", names)
		}
	})
	t.Run("HTTP status and a long page", func(t *testing.T) {
		b, _ := fakeBrowser(t, "404", BrowseLimits{})
		if res, err := b.Browse(context.Background(), "https://docs.example.org/", nil); err != nil || res.Status != 404 {
			t.Fatalf("got %+v %v", res, err)
		}
		b, _ = fakeBrowser(t, "big", BrowseLimits{MaxTextBytes: 4097})
		res, err := b.Browse(context.Background(), "https://docs.example.org/", nil)
		// Cut at the limit on a character boundary (the page is full of two-byte characters).
		if err != nil || !res.Truncated || len(res.Text) > 4097 || len(res.Text) < 4090 || !utf8.ValidString(res.Text) {
			t.Fatalf("cut: %v %d", err, len(res.Text))
		}
	})
	t.Run("requests from the server are refused", func(t *testing.T) {
		b, _ := fakeBrowser(t, "request", BrowseLimits{})
		if res, err := b.Browse(context.Background(), "https://docs.example.org/", nil); err != nil || res.Title != "Start page" {
			t.Fatalf("got %+v %v", res, err)
		}
	})
	t.Run("missing tools fail closed", func(t *testing.T) {
		b, logPath := fakeBrowser(t, "notools", BrowseLimits{})
		if _, err := b.Browse(context.Background(), "https://docs.example.org/", nil); err == nil || err.Code != CodeBrowserUnavailable {
			t.Fatalf("got %v", err)
		}
		if names, _ := calls(t, logPath); len(names) != 0 {
			t.Fatalf("called %v", names)
		}
	})
	t.Run("a child that never answers", func(t *testing.T) {
		b, _ := fakeBrowser(t, "hang", BrowseLimits{Timeout: 1500 * time.Millisecond})
		start := time.Now()
		if _, err := b.Browse(context.Background(), "https://docs.example.org/", nil); err == nil || err.Code != CodeTimeout {
			t.Fatalf("got %v", err)
		}
		if d := time.Since(start); d > 6*time.Second {
			t.Fatalf("took %v", d)
		}
	})
	t.Run("a huge message", func(t *testing.T) {
		// SECURITY: one message is bounded (CWE-770).
		b, _ := fakeBrowser(t, "huge", BrowseLimits{})
		if _, err := b.Browse(context.Background(), "https://docs.example.org/", nil); err == nil || err.Code != CodeBrowserUnavailable {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("bad addresses never start a browser", func(t *testing.T) {
		b, logPath := fakeBrowser(t, "ok", BrowseLimits{})
		for _, u := range []string{"file:///etc/passwd", "http://192.168.1.1/", "https://router.local/", "javascript:alert(1)",
			"https://user:pw@docs.example.org/", "https://docs.example.org:8443/"} {
			if _, err := b.Browse(context.Background(), u, nil); err == nil || err.Code != CodeInvalidURL {
				t.Errorf("%s: %v", u, err)
			}
		}
		if _, err := os.Stat(logPath); err == nil {
			t.Fatal("a browser was started for a refused address")
		}
	})
}

func TestBrowseCommandLine(t *testing.T) {
	// The web runner runs only in its Linux image, whose fixed program paths are POSIX paths; NewBrowser refuses
	// anything else, so a Windows temp folder cannot stand for them (found on the PC, 2026-11-12).
	if runtime.GOOS == "windows" {
		t.Skip("the web runner runs only in its Linux image (POSIX program paths)")
	}
	dir := t.TempDir()
	for _, n := range []string{"node", "cli.js", "chromium"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"@playwright/mcp","version":"0.0.83"}`), 0o644)
	b, err := NewBrowser(filepath.Join(dir, "node"), filepath.Join(dir, "cli.js"), filepath.Join(dir, "chromium"), "egress:3128", BrowseLimits{})
	if err != nil || b.MCPVersion != "0.0.83" || b.Limits.Timeout != 60*time.Second {
		t.Fatalf("NewBrowser: %+v %v", b, err)
	}
	cmd := b.command(context.Background(), "/tmp/browse-x")
	args := strings.Join(cmd.Args, " ")
	for _, want := range []string{"--headless", "--isolated", "--proxy-server http://egress:3128", "--image-responses omit",
		"--block-service-workers", "--no-webmcp", "--snapshot-mode none", "--codegen none", "--output-dir /tmp/browse-x/out",
		"--executable-path " + filepath.Join(dir, "chromium"), "--timeout-navigation 30000"} {
		if !strings.Contains(args, want) {
			t.Errorf("command line lacks %q: %s", want, args)
		}
	}
	// SECURITY: nothing that widens what the browser may do (OWASP LLM06).
	for _, never := range []string{"--allow-unrestricted-file-access", "--ignore-https-errors", "--caps", "--port", "--host",
		"--extension", "--cdp-endpoint", "--grant-permissions", "--secrets", "--init-script", "--init-page", "--shared-browser-context"} {
		if strings.Contains(args, never) {
			t.Errorf("command line has %s", never)
		}
	}
	if strings.Join(cmd.Env, " ") != "PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp/browse-x TMPDIR=/tmp/browse-x PLAYWRIGHT_BROWSERS_PATH=/tmp/browse-x/no-browsers" {
		t.Errorf("environment: %v", cmd.Env)
	}
	for _, bad := range [][4]string{
		{"node", filepath.Join(dir, "cli.js"), filepath.Join(dir, "chromium"), "egress:3128"},
		{filepath.Join(dir, "node"), filepath.Join(dir, "missing.js"), filepath.Join(dir, "chromium"), "egress:3128"},
		{filepath.Join(dir, "node"), filepath.Join(dir, "cli.js"), dir, "egress:3128"},
		{filepath.Join(dir, "node"), filepath.Join(dir, "cli.js"), filepath.Join(dir, "chromium"), "http://egress:3128"},
	} {
		if _, err := NewBrowser(bad[0], bad[1], bad[2], bad[3], BrowseLimits{}); err == nil {
			t.Errorf("NewBrowser accepted %v", bad)
		}
	}
}

func browseCmd(url string, steps any) map[string]any {
	body := map[string]any{"request_id": "wb_0123456789abcdef", "url": url, "origin": "owner"}
	if steps != nil {
		body["steps"] = steps
	}
	return map[string]any{"type": "web_browse", "command_id": "c2", "web_browse": body}
}

func postTo(t *testing.T, url string, env *node.Envelope) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"envelope": env})
	res, err := http.Post(url, "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	return res.StatusCode, m
}

func TestServerBrowse(t *testing.T) {
	w := newWorld(t, "", Limits{})
	g := newSigner(t)
	srv := NewServer(w.f, node.NewEnvelopeVerifier(g.id, g.pub), "internal", 2)
	var logs []string
	srv.Logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }

	// Without a browser: not listed, and the route does not exist.
	plain := httptest.NewServer(srv)
	if status, _ := postTo(t, plain.URL+"/v1/web/browse", g.envelope(browseCmd("https://docs.example.org/", nil))); status != 404 {
		t.Fatalf("browse without a browser: %d", status)
	}
	plain.Close()
	if fmt.Sprint(srv.Info()["tools"]) != "[web_fetch]" || srv.Info()["browser"] != nil {
		t.Fatalf("info without a browser: %v", srv.Info())
	}

	b, _ := fakeBrowser(t, "ok", BrowseLimits{})
	srv.SetBrowser(b, 9) // clamped to 4
	ts := httptest.NewServer(srv)
	defer ts.Close()
	info := srv.Info()
	br, _ := info["browser"].(map[string]any)
	if fmt.Sprint(info["tools"]) != "[web_fetch web_browse]" || br["engine"] != "playwright-mcp" || br["engine_version"] != "0.0.83" ||
		br["max_concurrent"] != 4 || br["max_steps"] != BrowseMaxSteps {
		t.Fatalf("info: %v", info)
	}
	steps := []any{map[string]any{"action": "type", "target": "e3", "text": "secret project words"}}
	status, m := postTo(t, ts.URL+"/v1/web/browse", g.envelope(browseCmd("https://docs.example.org/start?q=private", steps)))
	r, _ := m["result"].(map[string]any)
	if status != 200 || m["ok"] != true || r["title"] != "Start page" || !strings.Contains(fmt.Sprint(r["text"]), "[ref=e3]") {
		t.Fatalf("browse: %d %v", status, m)
	}
	// SECURITY: the log names the host and the step count, never the query or typed text (CWE-532).
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "host=docs.example.org steps=1 outcome=ok") || strings.Contains(joined, "private") || strings.Contains(joined, "secret") {
		t.Fatalf("log: %s", joined)
	}
	// SECURITY: a signed web_fetch is not a browser job, and a browser command is not a fetch (CWE-345).
	if status, m = postTo(t, ts.URL+"/v1/web/browse", g.envelope(fetchCmd("https://docs.example.org/", false))); status != 400 || errCode(m) != "invalid_argument" {
		t.Fatalf("fetch as browse: %d %v", status, m)
	}
	if status, m = postTo(t, ts.URL+"/v1/web/fetch", g.envelope(browseCmd("https://docs.example.org/", nil))); status != 400 || errCode(m) != "invalid_argument" {
		t.Fatalf("browse as fetch: %d %v", status, m)
	}
	// Bad steps and bad ids are refused before a browser starts; a replay is refused.
	if status, m = postTo(t, ts.URL+"/v1/web/browse", g.envelope(browseCmd("https://docs.example.org/", []any{map[string]any{"action": "evaluate"}}))); status != 400 || errCode(m) != "invalid_argument" {
		t.Fatalf("bad step: %d %v", status, m)
	}
	bad := browseCmd("https://docs.example.org/", nil)
	bad["web_browse"].(map[string]any)["request_id"] = "wf_0123456789abcdef"
	if status, m = postTo(t, ts.URL+"/v1/web/browse", g.envelope(bad)); status != 400 {
		t.Fatalf("bad id: %d %v", status, m)
	}
	env := g.envelope(browseCmd("http://router.local/", nil))
	if status, m = postTo(t, ts.URL+"/v1/web/browse", env); status != 400 || errCode(m) != CodeInvalidURL {
		t.Fatalf("local name: %d %v", status, m)
	}
	if status, m = postTo(t, ts.URL+"/v1/web/browse", env); status != 403 || errCode(m) != "replay" {
		t.Fatalf("replay: %d %v", status, m)
	}

	// Busy: every slot taken answers 429.
	for i := 0; i < cap(srv.bsem); i++ {
		srv.bsem <- struct{}{}
	}
	if status, m = postTo(t, ts.URL+"/v1/web/browse", g.envelope(browseCmd("https://docs.example.org/", nil))); status != 429 || errCode(m) != "resource_exhausted" {
		t.Fatalf("busy: %d %v", status, m)
	}
}
