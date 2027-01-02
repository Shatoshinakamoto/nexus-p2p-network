// flow_api_test.go covers the flow routes (flow_api.go, ADR-035 U5b): reading the effective flow from the main
// version only, flow_ambiguous, named flows, instructions files, secret refusal, validate and convert, the owner's
// settings narrowing the gateway ceiling, and start-up checks of GATEWAY_FLOW_*.
// SECURITY: these pin CWE-15 / CWE-269 (flow read from main only, narrow-only policy), CWE-798 (secrets refused),
// CWE-20 (allow-listed settings) and NIST CM-6 (fail-closed start-up).
package gateway

import (
	"strings"
	"testing"
)

const testFlowMD = "---\np2p_flow: 1\npreset: universal-first\ntargets:\n  required: [linux]\n---\n# Notes\nNever edit vendor/.\n"

func flowGet(e *env, key, pid, query string) resp {
	return e.call("GET", "/v1/projects/"+pid+"/flow"+query, key, nil)
}

func flowErrCode(r resp) string {
	if m, isMap := r.json["error"].(map[string]any); isMap {
		s, _ := m["code"].(string)
		return s
	}
	return ""
}

func TestFlowRouteReadsMainOnly(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, ownerID := projectKey(t, e)
	vw, vwID := projectKey(t, e)
	out, _ := projectKey(t, e)
	_ = ownerID
	pid := newProject(t, e, owner, "Flow")
	mustStatus(t, e.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{vwID: "viewer"}}), 200, "members")

	// No flow file: the default preset with safe defaults.
	r := mustStatus(t, flowGet(e, vw, pid, ""), 200, "no file")
	f := r.json["flow"].(map[string]any)
	if r.json["source"] != "" || f["preset"] != "universal-first" || f["network"] != "none" {
		t.Fatalf("default flow: %s", r.text)
	}
	if a := f["approvals"].(map[string]any); a["writes"] != "ask" || a["exec"] != "ask" {
		t.Fatalf("default approvals not ask: %s", r.text)
	}
	mustStatus(t, flowGet(e, out, pid, ""), 404, "outsider")
	mustStatus(t, flowGet(e, vw, pid, "?preset=nope"), 422, "unknown preset")
	if r := mustStatus(t, flowGet(e, vw, pid, "?preset=review"), 200, "preview preset"); r.json["flow"].(map[string]any)["preset"] != "review" {
		t.Fatalf("preset preview: %s", r.text)
	}

	// P2P-AI.md on main is read, with its notes marked untrusted.
	fm := simpleUpload(t, e, owner, "P2P-AI.md", []byte(testFlowMD))
	mustStatus(t, commitFlowTo(e, owner, pid, 0, Map{"path": "P2P-AI.md", "file_id": fm}), 200, "commit flow")
	r = mustStatus(t, flowGet(e, vw, pid, ""), 200, "file")
	ins, _ := r.json["instructions"].(map[string]any)
	if r.json["source"] != "P2P-AI.md" || r.json["format"] != "md-yaml" || ins == nil || ins["untrusted"] != true ||
		!strings.Contains(ins["text"].(string), "vendor/") {
		t.Fatalf("file flow: %s", r.text)
	}
	if r.json["sources"].(map[string]any)["preset"] != "file" {
		t.Fatalf("sources: %s", r.text)
	}

	// A draft that rewrites P2P-AI.md does not change the flow until it is promoted.
	d := mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/drafts", owner, Map{}), 201, "draft")
	did := d.json["id"].(string)
	wide := simpleUpload(t, e, owner, "P2P-AI.md", []byte("---\np2p_flow: 1\npreset: review\n---\n"))
	mustStatus(t, draftCommit(e, owner, pid, did, 1, Map{"path": "P2P-AI.md", "file_id": wide}), 200, "draft flow edit")
	if r := mustStatus(t, flowGet(e, vw, pid, ""), 200, "still main"); r.json["flow"].(map[string]any)["preset"] != "universal-first" {
		t.Fatalf("flow read from a draft: %s", r.text)
	}

	// A second flow source is flow_ambiguous and names both files.
	fy := simpleUpload(t, e, owner, "flow.yaml", []byte("p2p_flow: 1\n"))
	mustStatus(t, commitFlowTo(e, owner, pid, 1, Map{"path": ".p2p-ai/flow.yaml", "file_id": fy}), 200, "second source")
	r = mustStatus(t, flowGet(e, vw, pid, ""), 422, "ambiguous")
	if flowErrCode(r) != "flow_ambiguous" || !strings.Contains(r.text, ".p2p-ai/flow.yaml") {
		t.Fatalf("ambiguous: %s", r.text)
	}
}

func TestFlowRouteNamedFlowsInstructionsAndSecrets(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, _ := projectKey(t, e)
	pid := newProject(t, e, owner, "Named")
	fy := simpleUpload(t, e, owner, "x.yaml", []byte("p2p_flow: 1\npreset: matrix-test\ninstructions: .p2p-ai/notes.md\n"))
	fn := simpleUpload(t, e, owner, "notes.md", []byte("Use MSVC on Windows.\n"))
	mustStatus(t, commitFlowTo(e, owner, pid, 0, Map{"path": ".p2p-ai/flows/ci.yaml", "file_id": fy}), 200, "named without notes")
	// The instructions file is missing: refused, not ignored.
	if r := mustStatus(t, flowGet(e, owner, pid, "?name=ci"), 422, "missing notes"); flowErrCode(r) != "flow_invalid" {
		t.Fatalf("missing notes: %s", r.text)
	}
	mustStatus(t, commitFlowTo(e, owner, pid, 1, Map{"path": ".p2p-ai/notes.md", "file_id": fn}), 200, "notes")
	r := mustStatus(t, flowGet(e, owner, pid, "?name=ci"), 200, "named")
	if r.json["flow"].(map[string]any)["preset"] != "matrix-test" || !strings.Contains(r.text, "MSVC") {
		t.Fatalf("named flow: %s", r.text)
	}
	if r := mustStatus(t, flowGet(e, owner, pid, "?name=nope"), 422, "unknown name"); flowErrCode(r) != "flow_not_found" {
		t.Fatalf("unknown name: %s", r.text)
	}
	mustStatus(t, flowGet(e, owner, pid, "?name=../x"), 422, "bad name")

	// Notes holding a credential are refused and never echoed.
	secret := "AKIA" + "ABCDEFGHIJKLMNOP"
	fs := simpleUpload(t, e, owner, "P2P-AI.md", []byte("---\np2p_flow: 1\n---\nkey "+secret+"\n"))
	mustStatus(t, commitFlowTo(e, owner, pid, 2, Map{"path": "P2P-AI.md", "file_id": fs}), 200, "secret notes")
	r = mustStatus(t, flowGet(e, owner, pid, ""), 422, "secret")
	if flowErrCode(r) != "flow_secret_refused" || strings.Contains(r.text, secret) {
		t.Fatalf("secret: %s", r.text)
	}

	// AGENTS.md is passed along as untrusted text.
	fc := simpleUpload(t, e, owner, "P2P-AI.md", []byte(testFlowMD))
	fa := simpleUpload(t, e, owner, "AGENTS.md", []byte("Run make test.\n"))
	mustStatus(t, commitFlowTo(e, owner, pid, 3, Map{"path": "P2P-AI.md", "file_id": fc}, Map{"path": "AGENTS.md", "file_id": fa}), 200, "agents")
	r = mustStatus(t, flowGet(e, owner, pid, ""), 200, "agents read")
	if a, _ := r.json["agents_md"].(map[string]any); a == nil || a["untrusted"] != true || a["text"] != "Run make test.\n" {
		t.Fatalf("agents_md: %s", r.text)
	}
}

func TestFlowValidateAndConvert(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, _ := projectKey(t, e)
	out, _ := projectKey(t, e)
	pid := newProject(t, e, owner, "Validate")
	v := func(key string, body Map) resp {
		return e.call("POST", "/v1/projects/"+pid+"/flow/validate", key, body)
	}

	mustStatus(t, v(out, Map{"text": testFlowMD}), 404, "outsider")
	mustStatus(t, v(owner, Map{}), 400, "no text")
	r := mustStatus(t, v(owner, Map{"text": testFlowMD, "convert_to": "json"}), 200, "valid + convert")
	conv, _ := r.json["converted"].(map[string]any)
	if r.json["valid"] != true || conv == nil || conv["path"] != ".p2p-ai/flow.json" || conv["instructions_path"] == "" {
		t.Fatalf("convert: %s", r.text)
	}
	// The converted text validates as the new form.
	mustStatus(t, v(owner, Map{"text": conv["text"], "path": ".p2p-ai/flow.json"}), 200, "converted parses")

	// Errors carry code, key path and line.
	r = mustStatus(t, v(owner, Map{"text": "---\np2p_flow: 1\nsync:\n  method: rsync\n---\n"}), 422, "bad method")
	er := r.json["error"].(map[string]any)
	if er["code"] != "flow_invalid" || er["path"] != "sync.method" || er["line"] != float64(4) {
		t.Fatalf("error detail: %s", r.text)
	}
	// Narrow-only against this project's policy: auto exec is not allowed by default.
	r = mustStatus(t, v(owner, Map{"text": "---\np2p_flow: 1\napprovals:\n  exec: auto-in-sandbox\n---\n"}), 422, "auto exec")
	if flowErrCode(r) != "policy_narrow_only" {
		t.Fatalf("narrow: %s", r.text)
	}
	// Windows is not offered by this gateway's default ceiling.
	r = mustStatus(t, v(owner, Map{"text": "---\np2p_flow: 1\ntargets:\n  required: [windows]\n---\n"}), 422, "windows")
	if flowErrCode(r) != "policy_narrow_only" {
		t.Fatalf("windows: %s", r.text)
	}
	mustStatus(t, v(owner, Map{"text": "p2p_flow: 1\n", "path": "../flow.yaml"}), 422, "bad path")
	mustStatus(t, v(owner, Map{"text": "p2p_flow: 1\n", "format": "xml"}), 422, "bad format")
	mustStatus(t, v(owner, Map{"text": testFlowMD, "convert_to": "xml"}), 422, "bad convert")
	if r := v(owner, Map{"text": strings.Repeat("a", 300<<10)}); r.status != 422 && r.status != 413 {
		t.Fatalf("huge text: %d %s", r.status, r.text)
	}
}

func TestFlowSettingsNarrowTheGateway(t *testing.T) {
	e, _ := uploadTestEnv(t, func(c *Config) {
		c.FlowCopyKinds = []string{"universal", "linux", "windows"}
		c.FlowSyncMethods = []string{"drafts", "shared-volume"}
	})
	owner, _ := projectKey(t, e)
	ed, edID := projectKey(t, e)
	pid := newProject(t, e, owner, "Settings")
	mustStatus(t, e.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{edID: "editor"}}), 200, "members")
	put := func(key string, body Map) resp { return e.call("PUT", "/v1/projects/"+pid+"/flow/settings", key, body) }
	v := func(text string) resp {
		return e.call("POST", "/v1/projects/"+pid+"/flow/validate", owner, Map{"text": text})
	}

	r := mustStatus(t, e.call("GET", "/v1/projects/"+pid+"/flow/settings", ed, nil), 200, "editor reads")
	if eff := r.json["effective"].(map[string]any); len(eff["sync_methods"].([]any)) != 1 || eff["auto_exec"] != false {
		t.Fatalf("default effective: %s", r.text)
	}
	mustStatus(t, put(ed, Map{"auto_writes": true}), 403, "editor cannot change")
	mustStatus(t, put(owner, Map{"sync_methods": []any{"git"}}), 400, "method the gateway does not offer")
	mustStatus(t, put(owner, Map{"copy_kinds": []any{"macos"}}), 400, "kind the gateway does not offer")
	mustStatus(t, put(owner, Map{"auto_exec": true}), 400, "exec off on the gateway")
	mustStatus(t, put(owner, Map{"allow_registries": true}), 400, "registries off on the gateway")
	mustStatus(t, put(owner, Map{"default_preset": "nope"}), 400, "unknown preset")
	mustStatus(t, put(owner, Map{"surprise": true}), 400, "unknown key")
	mustStatus(t, put(owner, Map{"public": "yes"}), 400, "not a bool")

	// shared-volume is refused until the owner opts in, and again once the project is public.
	if r := mustStatus(t, v("---\np2p_flow: 1\nsync:\n  method: shared-volume\n---\n"), 422, "no opt in"); flowErrCode(r) != "policy_narrow_only" {
		t.Fatalf("shared-volume without owner: %s", r.text)
	}
	mustStatus(t, put(owner, Map{"sync_methods": []any{"drafts", "shared-volume"}, "auto_writes": true, "default_preset": "os-direct"}), 200, "owner opts in")
	mustStatus(t, v("---\np2p_flow: 1\nsync:\n  method: shared-volume\napprovals:\n  writes: auto-in-copy\n---\n"), 200, "allowed now")
	if r := mustStatus(t, flowGet(e, ed, pid, ""), 200, "owner default preset"); r.json["flow"].(map[string]any)["preset"] != "os-direct" {
		t.Fatalf("owner default preset: %s", r.text)
	}
	mustStatus(t, put(owner, Map{"sync_methods": []any{"drafts", "shared-volume"}, "public": true}), 200, "public")
	mustStatus(t, v("---\np2p_flow: 1\nsync:\n  method: shared-volume\n---\n"), 422, "public refuses shared-volume")
	// Owner narrows copy kinds below the gateway.
	mustStatus(t, put(owner, Map{"copy_kinds": []any{"universal", "linux"}}), 200, "narrow kinds")
	mustStatus(t, v("---\np2p_flow: 1\ntargets:\n  required: [windows]\n---\n"), 422, "windows narrowed away")
}

func TestFlowConfigFailsClosed(t *testing.T) {
	for name, mod := range map[string]func(*Config){
		"kind":   func(c *Config) { c.FlowCopyKinds = []string{"linux", "solaris"} },
		"method": func(c *Config) { c.FlowSyncMethods = []string{"rsync"} },
		"preset": func(c *Config) { c.FlowDefaultPreset = "everything" },
		"steps":  func(c *Config) { c.FlowMaxSteps = 5000 },
		"wall":   func(c *Config) { c.FlowWallMinutes = -1 },
		"image":  func(c *Config) { c.FlowImages = map[string][]string{"linux": {"evil.example/x:latest"}} },
		"ikind":  func(c *Config) { c.FlowImages = map[string][]string{"bsd": {"ok"}} },
	} {
		c := &Config{}
		mod(c)
		if err := validateFlowConfig(c); err == nil {
			t.Errorf("%s: bad flow config accepted", name)
		}
	}
	c := &Config{}
	if err := validateFlowConfig(c); err != nil || len(c.FlowCopyKinds) != 2 || c.FlowSyncMethods[0] != "drafts" {
		t.Fatalf("defaults: %v %+v", err, c.FlowCopyKinds)
	}
}
