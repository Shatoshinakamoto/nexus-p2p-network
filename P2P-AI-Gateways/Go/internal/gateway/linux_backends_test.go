package gateway

// linux_backends_test.go -- Linux sandbox backends for the default (Linux) copy (ADR-057 follow-up,
// docs/features/node-workspace-sync.md "Linux sandbox backends"): GATEWAY_FLOW_LINUX_BACKENDS is an
// allow-list; the owner's linux_backends and the flow file's linux.backends only narrow it; a copy
// goes to the first allowed backend online, never to one the project does not allow.

import (
	"strings"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
)

// linuxCopyNode attaches a Linux node that holds copies: the container runner (native=false) or the
// built-in native sandbox (native=true, isolation host-os, backend linux-native).
func linuxCopyNode(t *testing.T, ae *attachEnv, native bool) *fakeNode {
	t.Helper()
	f := newFakeNode(t, ae)
	sn := &sandboxToolNode{tn: &toolNode{m: &materializer{f: f}}, f: f}
	rec := workspaceRecord()
	if native {
		rec["isolation"], rec["backend"] = "host-os", flow.BackendLinuxNative
		rec["platform"] = Map{"capabilities_version": 1.0, "os": Map{"family": "linux", "arch": "amd64"}}
	}
	caps := toolCaps(false)
	caps["sandbox"] = rec
	f.extraCaps, f.onCmd = caps, sn.handle
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	return f
}

func TestFlowConfigLinuxBackends(t *testing.T) {
	// SECURITY: allow-list (CWE-20): unknown names and other OSes' backends are refused.
	for _, bad := range [][]string{{"vm"}, {"windows-mxc"}, {"Container"}, {"container", "bwrap"}} {
		c := DefaultConfig()
		c.FlowLinuxBackends = bad
		if err := validateFlowConfig(&c); err == nil {
			t.Fatalf("GATEWAY_FLOW_LINUX_BACKENDS=%v accepted", bad)
		}
	}
	c := DefaultConfig()
	c.FlowLinuxBackends = nil
	if err := validateFlowConfig(&c); err != nil || strings.Join(c.FlowLinuxBackends, ",") != "container,linux-native,codex-linux" {
		t.Fatalf("default: %v %v", err, c.FlowLinuxBackends)
	}
	if linuxBackendName("") != flow.BackendContainer || linuxBackendName(flow.BackendLinuxNative) != flow.BackendLinuxNative {
		t.Fatal("linuxBackendName mapping")
	}
}

func TestLinuxCopyBackends(t *testing.T) {
	ae := toolsEnv(t, func(c *Config) { c.Exec, c.AgentRuns, c.AcceptHostRunners = "all", true, true })
	ct := linuxCopyNode(t, ae, false)
	nb := linuxCopyNode(t, ae, true)
	owner, _, pid := winProject(t, ae)
	sp := "/v1/projects/" + pid + "/flow/settings"

	// Default ceiling container, linux-native, codex-linux: the container runner is preferred.
	r := mustStatus(t, ae.call("POST", syncPath(pid), owner, Map{}), 202, "linux copy")
	if r.json["peer_id"] != ct.peer {
		t.Fatalf("default preference: %v", r.json)
	}
	waitSync(t, ae, owner, pid)
	eff := mustStatus(t, ae.call("GET", sp, owner, nil), 200, "settings").json
	if g := eff["gateway"].(map[string]any)["linux_backends"].([]any); len(g) != 3 {
		t.Fatalf("gateway list: %v", eff)
	}

	// The owner allows only linux-native: the copy moves to the native runner.
	mustStatus(t, ae.call("PUT", sp, owner, Map{"linux_backends": []any{"linux-native"}}), 200, "owner settings")
	// SECURITY: an owner cannot pick a name the gateway does not offer (CWE-20).
	if r := ae.call("PUT", sp, owner, Map{"linux_backends": []any{"vm"}}); r.status != 400 {
		t.Fatalf("owner picks vm: %d %s", r.status, r.text)
	}
	r = mustStatus(t, ae.call("POST", syncPath(pid), owner, Map{}), 202, "linux copy moves")
	if r.json["peer_id"] != nb.peer || r.json["backend"] != flow.BackendLinuxNative {
		t.Fatalf("owner narrowed: %v", r.json)
	}
	waitSync(t, ae, owner, pid)

	commitFlow := func(text string) {
		t.Helper()
		ver := int(mustStatus(t, ae.call("GET", "/v1/projects/"+pid, owner, nil), 200, "project").json["version"].(float64))
		fid := simpleUpload(t, ae.env, owner, "P2P-AI.md", []byte(text))
		mustStatus(t, commitFlowTo(ae.env, owner, pid, ver, Map{"path": "P2P-AI.md", "file_id": fid}), 200, "commit flow")
	}
	// SECURITY: a flow file wider than the owner stops the copy (narrow only, NIST AC-6).
	commitFlow("---\np2p_flow: 1\nlinux:\n  backends: [container]\n---\n")
	if r := ae.call("POST", syncPath(pid), owner, Map{}); r.status != 422 || errCode(r) != "policy_narrow_only" {
		t.Fatalf("flow wider than owner: %d %s", r.status, r.text)
	}
	// An unknown name is an invalid flow file.
	commitFlow("---\np2p_flow: 1\nlinux:\n  backends: [bwrap]\n---\n")
	if r := ae.call("POST", syncPath(pid), owner, Map{}); r.status != 422 || errCode(r) != "flow_invalid" {
		t.Fatalf("flow naming bwrap: %d %s", r.status, r.text)
	}

	// Owner allows all again; the flow picks container only: the copy goes back, never to native.
	mustStatus(t, ae.call("PUT", sp, owner, Map{}), 200, "owner reset")
	commitFlow("---\np2p_flow: 1\nlinux:\n  backends: [container]\n---\n")
	r = mustStatus(t, ae.call("POST", syncPath(pid), owner, Map{}), 202, "flow container only")
	if r.json["peer_id"] != ct.peer {
		t.Fatalf("flow container only: %v", r.json)
	}
	waitSync(t, ae, owner, pid)

	// The container node leaves: no_capacity naming the allowed list, never a fall back to native.
	ct.shutdown()
	ae.gw.attach.mu.Lock()
	delete(ae.gw.attach.peers, ct.peer)
	ae.gw.attach.mu.Unlock()
	commitFlow("---\np2p_flow: 1\nlinux:\n  backends: [container]\n---\n\nagain\n")
	r = ae.call("POST", syncPath(pid), owner, Map{})
	if r.status != 503 || errCode(r) != "no_capacity" || !strings.Contains(r.text, "container") {
		t.Fatalf("no allowed backend online: %d %s", r.status, r.text)
	}
}
