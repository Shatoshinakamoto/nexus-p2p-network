package gateway

// windows_backends_test.go -- Windows sandbox backends (ADR-035 with the Codex Windows sandbox
// helper, docs/features/node-workspace-sync.md "Windows sandbox backends"): the sandbox record's
// backend and backends fields are allow-lists that must agree with the isolation; a Codex
// restricted-token runner never gets code; a Windows copy goes only to a runner whose backend the
// gateway ceiling, the owner's settings and the flow file of main all allow, in preference order,
// and never falls back to another backend; /copies and the sync state show the backend.

import (
	"strings"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
)

// backendRecord is a Windows sandbox record with the given isolation and backend fields.
func backendRecord(iso string, backend any, backends any) Map {
	m := windowsSandbox()
	if iso != "" {
		m["isolation"] = iso
	}
	if backend != nil {
		m["backend"] = backend
	}
	if backends != nil {
		m["backends"] = backends
	}
	return m
}

func TestSandboxBackendParse(t *testing.T) {
	for _, c := range []struct {
		name string
		rec  Map
		want string // "" = invalid record
	}{
		{"vm in the VM", backendRecord("", "vm", nil), "vm"},
		{"older VM record", backendRecord("", nil, nil), "vm"},
		{"older AppContainer record", backendRecord("host-os", nil, nil), "appcontainer"},
		{"appcontainer", backendRecord("host-os", "appcontainer", nil), "appcontainer"},
		{"codex elevated", backendRecord("host-os", "codex-elevated", []any{"codex-elevated", "appcontainer"}), "codex-elevated"},
		{"codex restricted parses (and is then never accepted)", backendRecord("host-os", "codex-restricted", nil), "codex-restricted"},
		// SECURITY: allow-lists and consistency rules; any break makes the record invalid (CWE-20).
		{"unknown backend", backendRecord("host-os", "wsl", nil), ""},
		{"wrong type", backendRecord("host-os", 1, nil), ""},
		{"case", backendRecord("host-os", "Codex-Elevated", nil), ""},
		{"vm on the host", backendRecord("host-os", "vm", nil), ""},
		{"codex in a container", backendRecord("container", "codex-elevated", nil), ""},
		{"restricted in a container", backendRecord("", "codex-restricted", nil), ""},
		{"list without the one in use", backendRecord("host-os", "appcontainer", []any{"codex-elevated"}), ""},
		{"list without backend", backendRecord("host-os", nil, []any{"appcontainer"}), ""},
		{"list twice", backendRecord("host-os", "appcontainer", []any{"appcontainer", "appcontainer"}), ""},
		{"list unknown", backendRecord("host-os", "appcontainer", []any{"appcontainer", "x"}), ""},
		{"list mixes vm and host", backendRecord("host-os", "appcontainer", []any{"appcontainer", "vm"}), ""},
		{"list not a list", backendRecord("host-os", "appcontainer", "appcontainer"), ""},
		{"list empty", backendRecord("host-os", "appcontainer", []any{}), ""},
		// ADR-057 built-in native sandbox.
		{"windows-mxc", backendRecord("host-os", "windows-mxc", []any{"windows-mxc", "codex-elevated"}), "windows-mxc"},
		{"windows-mxc in a container", backendRecord("container", "windows-mxc", nil), ""},
		{"linux-native on Windows", backendRecord("host-os", "linux-native", nil), ""},
		{"codex-linux on Windows", backendRecord("host-os", "codex-linux", nil), ""},
	} {
		s, err := parseSandboxCaps(c.rec)
		switch {
		case c.want == "" && err == nil:
			t.Errorf("%s: accepted (%+v)", c.name, s)
		case c.want != "" && (err != nil || s.Backend != c.want):
			t.Errorf("%s: %v %+v, want %s", c.name, err, s, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "Codex-Elevated") {
			t.Errorf("%s: error echoes node text: %v", c.name, err)
		}
	}
	// A backend on a non-Windows runner is invalid; a Linux record without one has none.
	lin := Map{"version": "0.4.0", "network": "none", "limits": Map{"max_wall_s": 600.0, "max_steps": 16.0},
		"platform": Map{"capabilities_version": 1.0, "os": Map{"family": "linux", "arch": "amd64"}}}
	if s, err := parseSandboxCaps(lin); err != nil || s.Backend != "" {
		t.Fatalf("linux record: %v %+v", err, s)
	}
	lin["backend"] = "vm"
	if _, err := parseSandboxCaps(lin); err == nil {
		t.Fatal("a backend on a Linux runner was accepted")
	}
	// linux-native: only on a Linux runner, only with isolation host-os (ADR-057).
	lin["backend"], lin["isolation"] = "linux-native", "host-os"
	if s, err := parseSandboxCaps(lin); err != nil || s.Backend != flow.BackendLinuxNative || s.Isolation != isoHostOS {
		t.Fatalf("linux-native record: %v %+v", err, s)
	}
	lin["isolation"] = "container"
	if _, err := parseSandboxCaps(lin); err == nil {
		t.Fatal("linux-native claiming container isolation was accepted")
	}
	lin["isolation"], lin["backend"] = "host-os", "windows-mxc"
	if _, err := parseSandboxCaps(lin); err == nil {
		t.Fatal("a Windows backend on a Linux runner was accepted")
	}
	// codex-linux (ADR-039 M11): the same rules as linux-native.
	lin["isolation"], lin["backend"] = "host-os", "codex-linux"
	if s, err := parseSandboxCaps(lin); err != nil || s.Backend != flow.BackendCodexLinux || linuxBackendName(s.Backend) != "codex-linux" {
		t.Fatalf("codex-linux record: %v %+v", err, s)
	}
	lin["isolation"] = "container"
	if _, err := parseSandboxCaps(lin); err == nil {
		t.Fatal("codex-linux claiming container isolation was accepted")
	}
	if linuxBackendName("") != "container" || linuxBackendName("vm") != "container" {
		t.Fatal("linuxBackendName maps other runners to container")
	}

	// SECURITY: a restricted-token runner never gets code, whatever the switches (NIST AC-6).
	cfg := DefaultConfig()
	cfg.AcceptHostRunners, cfg.AcceptPolicyOnlyRunners, cfg.PublicHostCode = true, true, true
	if runnerAccepted(&cfg, &sandboxCaps{Isolation: isoHostOS, Backend: flow.BackendCodexRestricted}) {
		t.Fatal("codex-restricted runner accepted")
	}
	if !runnerAccepted(&cfg, &sandboxCaps{Isolation: isoHostOS, Backend: flow.BackendCodexElevated}) {
		t.Fatal("codex-elevated runner refused with host runners on")
	}
	cfg.AcceptHostRunners = false
	if runnerAccepted(&cfg, &sandboxCaps{Isolation: isoHostOS, Backend: flow.BackendCodexElevated}) {
		t.Fatal("codex-elevated runner accepted without GATEWAY_ACCEPT_HOST_RUNNERS")
	}
	// SECURITY: native runners get code only where the operator accepts host runners (decision N3).
	for _, b := range []string{flow.BackendLinuxNative, flow.BackendWindowsMXC} {
		if runnerAccepted(&cfg, &sandboxCaps{Isolation: isoHostOS, Backend: b}) {
			t.Fatalf("%s runner accepted without GATEWAY_ACCEPT_HOST_RUNNERS", b)
		}
	}
}

func TestFlowConfigWindowsBackends(t *testing.T) {
	for _, bad := range [][]string{{"codex-restricted"}, {"vm", "codex-restricted"}, {"wsl"}, {"VM"}} {
		c := DefaultConfig()
		c.FlowWindowsBackends = bad
		if err := validateFlowConfig(&c); err == nil {
			t.Fatalf("GATEWAY_FLOW_WINDOWS_BACKENDS=%v accepted", bad)
		}
	}
	c := DefaultConfig()
	c.FlowWindowsBackends = nil
	if err := validateFlowConfig(&c); err != nil || strings.Join(c.FlowWindowsBackends, ",") != "vm,appcontainer,codex-elevated,windows-mxc" {
		t.Fatalf("default: %v %v", err, c.FlowWindowsBackends)
	}
}

// backendCopyNode is winCopyNode with a sandbox record for the given isolation and backend.
func backendCopyNode(t *testing.T, ae *attachEnv, iso, backend string) *fakeNode {
	t.Helper()
	f := newFakeNode(t, ae)
	sn := &sandboxToolNode{tn: &toolNode{m: &materializer{f: f}}, f: f}
	sn.reply = func(body Map) Map {
		if strings.HasPrefix(body["job_id"].(string), "probe-") {
			return probeEvidence(body, winAnswers("Win32NT\r\nX64\r\n"))
		}
		sn.mu.Lock()
		manifest := sn.manifest
		sn.mu.Unlock()
		return honestToolAnswer(body, "Microsoft Windows\r\n", manifest)
	}
	rec := windowsWorkspaceRecord()
	if iso != "" {
		rec["isolation"] = iso
	}
	rec["backend"] = backend
	caps := toolCaps(false)
	caps["sandbox"] = rec
	f.extraCaps, f.onCmd = caps, sn.handle
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	return f
}

func TestWindowsCopyBackends(t *testing.T) {
	ae := toolsEnv(t, func(c *Config) { c.Exec, c.AgentRuns, c.AcceptHostRunners = "all", true, true })
	vm := backendCopyNode(t, ae, "", "vm")
	cx := backendCopyNode(t, ae, "host-os", "codex-elevated")
	rs := backendCopyNode(t, ae, "host-os", "codex-restricted")
	owner, _, pid := winProject(t, ae)
	waitProbesDone(t, ae, ae.userKey(-1), 2) // the restricted runner is never probed: it gets no code
	copiesOf := func() []any {
		return mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/copies", owner, nil), 200, "copies").json["data"].([]any)
	}

	// Default ceiling vm, appcontainer, codex-elevated: the first allowed backend online wins.
	r := mustStatus(t, ae.call("POST", syncPath(pid), owner, Map{"os": "windows"}), 202, "windows copy")
	if r.json["peer_id"] != vm.peer || r.json["backend"] != "vm" {
		t.Fatalf("default preference: %v", r.json)
	}
	if st := waitSync(t, ae, owner, pid); st["state"] != "ready" || st["backend"] != "vm" {
		t.Fatalf("vm copy: %v", st)
	}
	if c := copiesOf()[0].(map[string]any); c["kind"] != "windows" || c["backend"] != "vm" {
		t.Fatalf("copies: %v", c)
	}

	// The owner allows only codex-elevated: the copy moves to that runner, never to restricted.
	sp := "/v1/projects/" + pid + "/flow/settings"
	mustStatus(t, ae.call("PUT", sp, owner, Map{"windows_backends": []any{"codex-elevated"}}), 200, "owner settings")
	// SECURITY: codex-restricted is not a value an owner can pick (the gateway never offers it).
	if r := ae.call("PUT", sp, owner, Map{"windows_backends": []any{"codex-restricted"}}); r.status != 400 {
		t.Fatalf("owner picks codex-restricted: %d %s", r.status, r.text)
	}
	r = mustStatus(t, ae.call("POST", syncPath(pid), owner, Map{"os": "windows"}), 202, "windows copy moves")
	if r.json["peer_id"] != cx.peer || r.json["backend"] != "codex-elevated" {
		t.Fatalf("owner narrowed: %v", r.json)
	}
	if st := waitSync(t, ae, owner, pid); st["state"] != "ready" || st["peer_id"] == rs.peer {
		t.Fatalf("codex copy: %v", st)
	}
	eff := mustStatus(t, ae.call("GET", sp, owner, nil), 200, "settings").json["effective"].(map[string]any)
	if got := eff["windows_backends"].([]any); len(got) != 1 || got[0] != "codex-elevated" {
		t.Fatalf("effective: %v", eff)
	}

	// A flow file that asks for vm while the owner allows only codex-elevated stops the copy.
	commitFlow := func(text string) {
		t.Helper()
		ver := int(mustStatus(t, ae.call("GET", "/v1/projects/"+pid, owner, nil), 200, "project").json["version"].(float64))
		fid := simpleUpload(t, ae.env, owner, "P2P-AI.md", []byte(text))
		mustStatus(t, commitFlowTo(ae.env, owner, pid, ver, Map{"path": "P2P-AI.md", "file_id": fid}), 200, "commit flow")
	}
	commitFlow("---\np2p_flow: 1\nwindows:\n  backends: [vm]\n---\n")
	r = ae.call("POST", syncPath(pid), owner, Map{"os": "windows"})
	if r.status != 422 || errCode(r) != "policy_narrow_only" {
		t.Fatalf("flow wider than owner: %d %s", r.status, r.text)
	}
	// SECURITY: a flow naming codex-restricted is invalid, and so is the copy request.
	commitFlow("---\np2p_flow: 1\nwindows:\n  backends: [codex-restricted]\n---\n")
	if r := ae.call("POST", syncPath(pid), owner, Map{"os": "windows"}); r.status != 422 || errCode(r) != "flow_invalid" {
		t.Fatalf("flow naming codex-restricted: %d %s", r.status, r.text)
	}

	// Owner allows all again; the flow narrows to appcontainer, which no node offers: no_capacity,
	// never a fall back to vm or codex-elevated.
	mustStatus(t, ae.call("PUT", sp, owner, Map{}), 200, "owner settings reset")
	commitFlow("---\np2p_flow: 1\nwindows:\n  backends: [appcontainer]\n---\n")
	r = ae.call("POST", syncPath(pid), owner, Map{"os": "windows"})
	if r.status != 503 || errCode(r) != "no_capacity" || !strings.Contains(r.text, "appcontainer") {
		t.Fatalf("no allowed backend online: %d %s", r.status, r.text)
	}
	// Flow prefers codex-elevated over vm: that order is used.
	commitFlow("---\np2p_flow: 1\nwindows:\n  backends: [codex-elevated, vm]\n---\n")
	r = mustStatus(t, ae.call("POST", syncPath(pid), owner, Map{"os": "windows"}), 202, "flow preference")
	if r.json["peer_id"] != cx.peer {
		t.Fatalf("flow preference: %v", r.json)
	}
	waitSync(t, ae, owner, pid)
	commitFlow("---\np2p_flow: 1\nwindows:\n  backends: [vm, codex-elevated]\n---\n")
	r = mustStatus(t, ae.call("POST", syncPath(pid), owner, Map{"os": "windows"}), 202, "flow preference vm first")
	// The copy on codex-elevated is still allowed, so the slot keeps its peer (stable placement).
	if r.json["peer_id"] != cx.peer {
		t.Fatalf("stable placement: %v", r.json)
	}
}
