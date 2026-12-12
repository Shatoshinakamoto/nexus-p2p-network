// gateway_sandbox_test.go tests GATEWAY_SANDBOX=local (gateway_sandbox.go, ADR-037 P3b): the settings' allow-lists,
// and a real built-in tools node (package builtin) attaching to a gateway's own node listener on loopback, listed
// as a local tools node (trust private, no approval) by the peer id of its own key.
// Security exercised: CWE-20 (strict settings), CWE-319 (plain HTTP only on loopback), NIST AC-6 (the built-in node
// is a tools node: no models, private trust only because its key is the gateway's own).
package gateway

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sandboxBase(t *testing.T) Config {
	tmp := t.TempDir()
	c := DefaultConfig()
	c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
	// SECURITY: keep tests isolated from production /data paths so non-root runs work (CWE-276).
	c.AttachmentDir, c.WorkspaceDir = filepath.Join(tmp, "attachments"), filepath.Join(tmp, "workspaces")
	c.NodeListen, c.NodeKeyFile = "127.0.0.1:8090", filepath.Join(t.TempDir(), "node.key")
	c.Sandbox, c.SandboxSocket = "local", "/run/p2p-sandbox/sandbox.sock"
	// The data folder is an absolute path of this OS (the built-in node writes there); the socket is always a slash
	// path (a Unix socket, as the node requires).
	c.SandboxDataDir, c.SandboxNodeURL = filepath.Join(t.TempDir(), "sandbox-node"), "https://gateway:8090"
	return c
}

func TestSandboxConfig(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"local":                   func(c *Config) {},
		"local with CA":           func(c *Config) { c.SandboxNodeCAFile = filepath.Join(t.TempDir(), "ca.pem") },
		"loopback http":           func(c *Config) { c.SandboxNodeURL = "http://127.0.0.1:8090" },
		"tool host gateway alone": func(c *Config) { c.ToolHost = "gateway" },
		"off":                     func(c *Config) { *c = DefaultConfig(); c.AdminKey, c.SigningKey = adminKey, signKey },
	} {
		c := sandboxBase(t)
		mutate(&c)
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: refused: %v", name, err)
		}
	}
	for name, mutate := range map[string]func(*Config){
		"unknown mode":        func(c *Config) { c.Sandbox = "remote" },
		"settings while off":  func(c *Config) { c.Sandbox = "off" },
		"no node listener":    func(c *Config) { c.NodeListen = "" },
		"relative socket":     func(c *Config) { c.SandboxSocket = "sandbox.sock" },
		"long socket":         func(c *Config) { c.SandboxSocket = "/" + strings.Repeat("s", 99) },
		"unclean socket":      func(c *Config) { c.SandboxSocket = "/run/../tmp/s.sock" },
		"relative data":       func(c *Config) { c.SandboxDataDir = "data" },
		"root data":           func(c *Config) { c.SandboxDataDir = "/" },
		"plain http over LAN": func(c *Config) { c.SandboxNodeURL = "http://gateway:8090" },
		"user in url":         func(c *Config) { c.SandboxNodeURL = "https://u:p@gateway:8090" },
		"path in url":         func(c *Config) { c.SandboxNodeURL = "https://gateway:8090/x" },
		"other scheme":        func(c *Config) { c.SandboxNodeURL = "ftp://gateway:8090" },
		"relative CA":         func(c *Config) { c.SandboxNodeCAFile = "ca.pem" },
		"CA with plain http":  func(c *Config) { c.SandboxNodeURL, c.SandboxNodeCAFile = "http://127.0.0.1:8090", "/ca.pem" },
		"gateway host, no own": func(c *Config) {
			c.Sandbox, c.SandboxSocket, c.SandboxDataDir, c.SandboxNodeURL, c.ToolHost = "off", "", "", "", "gateway"
		},
	} {
		c := sandboxBase(t)
		mutate(&c)
		if c.Validate() == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestBuiltinNodeName(t *testing.T) {
	if got := builtinNodeName("home-gw"); got != "home-gw-sandbox" {
		t.Fatal(got)
	}
	if got := builtinNodeName(strings.Repeat("g", 64)); len(got) != 64 || !strings.HasSuffix(got, "-sandbox") {
		t.Fatal(got)
	}
}

// TestBuiltinSandboxAttaches starts a gateway with GATEWAY_SANDBOX=local on loopback and waits for its built-in node
// to attach: listed in LocalToolPeers, routed at trust private with approval on, role tools, no models.
func TestBuiltinSandboxAttaches(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeAddr := ln.Addr().String()
	_ = ln.Close()
	c := sandboxBase(t)
	c.Listen, c.NodeListen = "127.0.0.1:0", nodeAddr
	c.SandboxDataDir = filepath.Join(t.TempDir(), "sandbox-node")
	// No runner listens there: the node attaches without one. A slash path, so the test runs on Windows too.
	c.SandboxSocket = "/nonexistent-p2p-sandbox/s.sock"
	c.SandboxNodeURL = "http://" + nodeAddr
	c.NodeRequireApproval, c.NodeApprovalsFile = true, filepath.Join(t.TempDir(), "approvals.json")
	c.ToolHost = "gateway"
	g := New(c)
	if err := g.InitErr(); err != nil {
		t.Fatal(err)
	}
	if g.sandbox == nil || len(g.Cfg.LocalToolPeers) != 1 || g.Cfg.LocalToolPeers[0] != g.sandbox.peerID {
		t.Fatalf("built-in node not listed: %+v", g.Cfg.LocalToolPeers)
	}
	done := make(chan error, 1)
	go func() { done <- g.ListenAndServe() }()
	defer func() {
		g.Close()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("gateway did not stop")
		}
	}()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		a := g.attach
		a.mu.Lock()
		p := a.peers[g.sandbox.peerID]
		ok := p != nil && p.node != nil && p.role == roleTools
		var trust Trust
		if ok {
			trust = p.node.Trust()
		}
		a.mu.Unlock()
		if ok {
			if trust != TrustPrivate {
				t.Fatalf("built-in node trust %v, want private", trust)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the built-in node did not attach")
}
