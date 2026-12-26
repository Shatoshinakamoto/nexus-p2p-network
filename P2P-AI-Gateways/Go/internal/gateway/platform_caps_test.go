package gateway

// platform_caps_test.go -- tests for capability record v1 and requirements routing
// (platform_caps.go, docs/platform-roadmap.md phase 2).
//
// Security coverage: malformed, oversized and injection-shaped records are dropped whole
// (CWE-20, CWE-770, CWE-79/117); unknown requirement keys are refused; a node without a record
// never matches requirements (deny by default); a request whose requirements no peer meets is
// refused with 503 instead of falling back to an arbitrary peer.

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// samplePlatform is a valid record like deploy/probe-platform.sh writes.
func samplePlatform() Map {
	return Map{
		"capabilities_version": 1.0,
		"os":                   Map{"family": "linux", "distro": "debian", "version": "12", "arch": "amd64"},
		"node_language":        "go",
		"image":                Map{"name": "p2p-node", "tag": "go-dev-debian12"},
		"toolchains": []any{
			Map{"language": "python", "version": "3.13.1", "tools": []any{"pip", "pytest"}},
			Map{"language": "javascript", "runtime": "node", "version": "22.11.0", "tools": []any{"npm"}},
		},
	}
}

func TestParsePlatformValid(t *testing.T) {
	p, err := ParsePlatform(samplePlatform())
	if err != nil {
		t.Fatal(err)
	}
	eq(t, p.OS.Distro, "debian", "distro")
	eq(t, len(p.Toolchains), 2, "toolchains")
	eq(t, p.Verification, "self_reported", "verification is never node-controlled")
	if p, err := ParsePlatform(nil); p != nil || err != nil {
		t.Fatal("nil platform must parse to nil, nil")
	}
}

func TestParsePlatformRejectsBadRecords(t *testing.T) {
	mut := func(f func(Map)) Map { m := samplePlatform(); f(m); return m }
	many := []any{}
	for i := 0; i < maxToolchains+1; i++ {
		many = append(many, Map{"language": "python", "version": "3"})
	}
	cases := map[string]Map{
		"wrong version":     mut(func(m Map) { m["capabilities_version"] = 2.0 }),
		"no os":             mut(func(m Map) { delete(m, "os") }),
		"unknown os family": mut(func(m Map) { m["os"].(Map)["family"] = "plan9" }),
		"html in distro":    mut(func(m Map) { m["os"].(Map)["distro"] = "<script>" }),
		"newline in arch":   mut(func(m Map) { m["os"].(Map)["arch"] = "amd64\nfake log line" }),
		"bad version text":  mut(func(m Map) { m["toolchains"].([]any)[0].(Map)["version"] = "3.13; rm -rf" }),
		"too many chains":   mut(func(m Map) { m["toolchains"] = many }),
		"bad digest":        mut(func(m Map) { m["image"].(Map)["digest"] = "md5:abc" }),
		"tool not a string": mut(func(m Map) { m["toolchains"].([]any)[0].(Map)["tools"] = []any{1.0} }),
		"version too long":  mut(func(m Map) { m["toolchains"].([]any)[0].(Map)["version"] = "1.2.3.4.5" }),
	}
	for name, rec := range cases {
		if _, err := ParsePlatform(rec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseRequirements(t *testing.T) {
	r, e := ParseRequirements(Map{"languages": []any{"python>=3.12", "node"}, "os": "linux", "tools": []any{"pytest"}})
	if e != nil {
		t.Fatal(e.msg)
	}
	p, _ := ParsePlatform(samplePlatform())
	if !r.Meets(p) {
		t.Fatal("matching platform rejected")
	}
	for _, bad := range []Map{
		{"language": []any{"python"}},           // unknown key (typo) must fail loudly
		{"languages": []any{"python>=3.12; x"}}, // not a constraint
		{"languages": "python"},                 // not a list
		{"os": "<b>"},
		{"languages": []any{"a", "b", "c", "d", "e", "f", "g", "h", "i"}}, // over the bound
	} {
		if _, e := ParseRequirements(bad); e == nil || e.status != 400 {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestRequirementsMeets(t *testing.T) {
	p, _ := ParsePlatform(samplePlatform())
	req := func(m Map) *Requirements {
		r, e := ParseRequirements(m)
		if e != nil {
			t.Fatal(e.msg)
		}
		return r
	}
	yes := []Map{
		{"languages": []any{"python>=3.13"}}, {"languages": []any{"python==3.13.1"}}, {"languages": []any{"python<4"}},
		{"languages": []any{"javascript>22"}}, {"languages": []any{"node=22.11"}}, {"arch": "amd64"}, {},
	}
	no := []Map{
		{"languages": []any{"python>3.13.1"}}, {"languages": []any{"rust"}}, {"os": "windows"}, {"distro": "ubuntu"},
		{"tools": []any{"cargo"}}, {"mcp_toolkit": "dev-core"},
	}
	for _, m := range yes {
		if !req(m).Meets(p) {
			t.Errorf("%v should match", m)
		}
	}
	for _, m := range no {
		if req(m).Meets(p) {
			t.Errorf("%v should not match", m)
		}
	}
	// SECURITY: deny by default: a node without a record meets no requirements.
	if req(Map{}).Meets(nil) {
		t.Fatal("node without a platform record matched requirements")
	}
	var none *Requirements
	if !none.Meets(nil) {
		t.Fatal("no requirements must match every node")
	}
}

// sendCapsWithPlatform re-sends capabilities carrying plat.
func (f *fakeNode) sendCapsWithPlatform(plat any) {
	f.t.Helper()
	caps := Map{"peer_id": f.peer, "node_name": "docker-live-node", "cpu_cores": 4, "system_ram_bytes": 16 << 30,
		"devices":  []Map{{"index": 0, "vendor": "", "model": "cpu", "vram_total_bytes": 0, "backend": "cpu"}},
		"loaded":   []Map{{"name": "m", "digest": strings.Repeat("a", 64), "vram_bytes": 0}},
		"platform": plat}
	if st, m := f.post("/v1/node/capabilities", f.token, caps); st != 200 {
		f.t.Fatalf("capabilities = %d %v", st, m)
	}
}

func TestRequirementsRoutingEndToEnd(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	withReq := func(req Map) Map { b := chat("hi", nil); b["requirements"] = req; return b }

	// No record yet: plain chat works, requirements find no peer (503, not a random peer).
	eq(t, ae.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 200, "plain chat")
	r := ae.call("POST", "/v1/chat/completions", k, withReq(Map{"languages": []any{"python>=3.12"}}))
	eq(t, r.status, 503, r.text)
	// encoding/json escapes ">" as \u003e, so match on the decoded message.
	if msg, _ := r.json["error"].(Map)["message"].(string); !strings.Contains(msg, "python>=3.12") {
		t.Fatalf("503 should name the requirements: %s", r.text)
	}

	// GET /v1/models?requirements=...: same filter as routing, so no record lists nothing.
	models := func(q string) resp {
		return ae.call("GET", "/v1/models?requirements="+url.QueryEscape(q), k, nil)
	}
	if r := models(`{"os":"linux"}`); r.status != 200 || len(r.json["data"].([]any)) != 0 {
		t.Fatalf("no record: models with requirements should be empty: %d %s", r.status, r.text)
	}
	all := ae.call("GET", "/v1/models", k, nil)
	if all.status != 200 || len(all.json["data"].([]any)) == 0 {
		t.Fatalf("plain /v1/models should list the node's model: %s", all.text)
	}

	f.sendCapsWithPlatform(samplePlatform())
	eq(t, ae.call("POST", "/v1/chat/completions", k, withReq(Map{"languages": []any{"python>=3.12"}})).status, 200, "met")
	if r := models(`{"languages":["python>=3.12"],"tools":["pytest"]}`); r.status != 200 || len(r.json["data"].([]any)) != len(all.json["data"].([]any)) {
		t.Fatalf("met: models should match the plain list: %d %s", r.status, r.text)
	}
	if r := models(`{"languages":["rust"]}`); r.status != 200 || len(r.json["data"].([]any)) != 0 {
		t.Fatalf("unmet: models should be empty: %s", r.text)
	}
	// Malformed filters are a 400, never a silently unfiltered list (CWE-20).
	for _, q := range []string{`{"bogus":1}`, `[]`, `null`, `{}x`, `{"os":"linux"}{}`, `{`, strings.Repeat(" ", 2049) + "{}"} {
		eq(t, models(q).status, 400, "bad filter "+q[:min(len(q), 20)])
	}
	eq(t, ae.call("GET", "/v1/models?requirements=%7B%7D&requirements=%7B%7D", k, nil).status, 400, "repeated parameter")
	eq(t, models(`{}`).status, 200, "empty filter")
	eq(t, ae.call("POST", "/api/chat", k, withReq(Map{"os": "linux"})).status, 200, "met on ollama route")
	eq(t, ae.call("POST", "/v1/chat/completions", k, withReq(Map{"languages": []any{"rust"}})).status, 503, "unmet")
	eq(t, ae.call("POST", "/v1/chat/completions", k, withReq(Map{"bogus": 1.0})).status, 400, "unknown key")

	// Listing: visible to a user key, with the record and its verification level.
	l := ae.call("GET", "/v1/peers/capabilities", k, nil)
	eq(t, l.status, 200, l.text)
	data := l.json["data"].([]any)
	eq(t, len(data), 1, "one peer")
	plat := data[0].(Map)["platform"].(Map)
	eq(t, plat["verification"], "self_reported", "verification")
	if strings.Contains(l.text, f.peer) {
		t.Fatal("listing leaks the peer id (admin-only)")
	}
	eq(t, ae.call("GET", "/v1/peers/capabilities", "", nil).status, 401, "listing needs a key")

	// An invalid record is dropped whole: the node stays routable for plain chat only.
	bad := samplePlatform()
	bad["os"].(Map)["distro"] = "<img src=x>"
	f.sendCapsWithPlatform(bad)
	eq(t, ae.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 200, "plain chat after bad record")
	eq(t, ae.call("POST", "/v1/chat/completions", k, withReq(Map{"os": "linux"})).status, 503, "bad record matches nothing")
	if l := ae.call("GET", "/v1/peers/capabilities", k, nil); strings.Contains(l.text, "img") {
		t.Fatal("rejected record content reached the listing")
	}
}

// The probe the node images run (deploy/probe-platform.sh) must always write a record this
// gateway accepts, whatever the host it runs on has installed.
func TestProbePlatformScriptOutputIsAccepted(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}
	out, err := exec.Command(sh, "../../../../deploy/probe-platform.sh").Output()
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	var rec Map
	if err := json.Unmarshal(out, &rec); err != nil {
		t.Fatalf("probe output is not JSON: %v\n%s", err, out)
	}
	if _, err := ParsePlatform(rec); err != nil {
		t.Fatalf("gateway refuses the probe output: %v\n%s", err, out)
	}
}

// TestParsePlatformToolkits covers the mcp_toolkits list (ADR-019): both spellings describe the
// same toolkits, the list is bounded and allow-listed, and a requirement matches any listed
// toolkit.
func TestParsePlatformToolkits(t *testing.T) {
	m := samplePlatform()
	m["mcp_toolkits"] = []any{Map{"name": "fs-workspace", "version": "1.1.0"}, Map{"name": "git", "version": "0.1.0"}}
	p, err := ParsePlatform(m)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, p.MCPToolkit.Name, "fs-workspace", "the first entry doubles as mcp_toolkit")
	eq(t, len(p.MCPToolkits), 2, "list kept")
	// Only the single key: a one-entry list.
	m = samplePlatform()
	m["mcp_toolkit"] = Map{"name": "dev-core", "version": "1.0.0"}
	if p, err = ParsePlatform(m); err != nil {
		t.Fatal(err)
	}
	eq(t, len(p.MCPToolkits), 1, "single toolkit becomes a list")
	eq(t, p.HasToolkit("dev-core"), true, "hasToolkit")
	// Both keys, the single one missing from the list: it is added, so one list is checked.
	m["mcp_toolkits"] = []any{Map{"name": "git", "version": "0.1.0"}}
	if p, err = ParsePlatform(m); err != nil {
		t.Fatal(err)
	}
	eq(t, len(p.MCPToolkits), 2, "single toolkit appended to the list")
	eq(t, p.MCPToolkit.Name, "dev-core", "explicit mcp_toolkit kept")
	b, _ := json.Marshal(p)
	if !strings.Contains(string(b), `"mcp_toolkits"`) || !strings.Contains(string(b), `"mcp_toolkit"`) {
		t.Fatalf("both keys must be written: %s", b)
	}
	// Requirements match any listed toolkit, and a nil record matches none.
	for _, c := range []struct {
		name string
		want bool
	}{{"git", true}, {"dev-core", true}, {"fs-workspace", false}} {
		r, e := ParseRequirements(Map{"mcp_toolkit": c.name})
		if e != nil {
			t.Fatal(e.msg)
		}
		eq(t, r.Meets(p), c.want, "requirement "+c.name)
		eq(t, r.Meets(nil), false, "nil record for "+c.name)
	}
	// SECURITY: hostile lists are dropped whole (CWE-20, CWE-770).
	many := make([]any, 17)
	for i := range many {
		many[i] = Map{"name": "k" + strings.Repeat("x", i), "version": "1"}
	}
	for _, bad := range []any{
		[]any{Map{"name": "git", "version": "0.1"}, Map{"name": "git", "version": "0.2"}}, // repeated name
		many,                  // over the bound
		"fs-workspace:1.1.0",  // not a list
		[]any{"fs-workspace"}, // entry not an object
		[]any{Map{"name": "Git", "version": "1"}},                   // upper case
		[]any{Map{"name": "git<b>", "version": "1"}},                // markup
		[]any{Map{"name": "git", "version": "1.0.0-beta"}},          // not a dotted number
		[]any{Map{"name": "git"}},                                   // version missing
		[]any{Map{"version": "1"}},                                  // name missing
		[]any{Map{"name": strings.Repeat("a", 33), "version": "1"}}, // too long
	} {
		m = samplePlatform()
		m["mcp_toolkits"] = bad
		if _, err := ParsePlatform(m); err == nil {
			t.Errorf("mcp_toolkits %v was accepted", bad)
		}
	}
}

// TestProbePlatformScriptToolkits runs the probe with both toolkit variables: the list is
// written once per name in order, bad entries are left out, and the gateway accepts the record.
func TestProbePlatformScriptToolkits(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}
	cmd := exec.Command(sh, "../../../../deploy/probe-platform.sh")
	cmd.Env = append(os.Environ(), "P2P_NODE_MCP_TOOLKIT=fs-workspace:1.1.0",
		"P2P_NODE_MCP_TOOLKITS=fs-workspace:1.1.0, git:0.1.0,bad entry:1,git:0.2.0,noversion,UPPER:1,x:1.0.0-rc")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	var rec Map
	if err := json.Unmarshal(out, &rec); err != nil {
		t.Fatalf("probe output is not JSON: %v\n%s", err, out)
	}
	p, err := ParsePlatform(rec)
	if err != nil {
		t.Fatalf("gateway refuses the probe output: %v\n%s", err, out)
	}
	eq(t, p.MCPToolkit.Name, "fs-workspace", "mcp_toolkit")
	var names []string
	for _, k := range p.MCPToolkits {
		names = append(names, k.Name+":"+k.Tag)
	}
	eq(t, strings.Join(names, ","), "fs-workspace:1.1.0,git:0.1.0", "mcp_toolkits")
}
