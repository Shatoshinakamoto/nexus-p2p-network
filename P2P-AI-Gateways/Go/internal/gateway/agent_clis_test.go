// agent_clis_test.go: end-to-end check of the B2 dialects with the real coding agents, configured exactly as the
// desktop app's Coding agents page configures them (P2P-AI-Desktop/core/src/agents.rs, B4).
//
// The test starts an in-process gateway on 127.0.0.1 with a mock node, writes the agents' files with the desktop
// core's own code (the agents_config example binary), then runs the real Claude Code and Codex CLI through the
// launchers the app writes and checks that each one printed the mock node's answer. It is skipped unless both
// variables are set, so the ordinary test run needs no Node, no CLI and no network:
//
//	npm i --prefix /tmp/agentclis @anthropic-ai/claude-code @openai/codex
//	(cd P2P-AI-Desktop/core && cargo build --example agents_config)
//	P2P_AGENT_CLI_BIN=/tmp/agentclis/node_modules/.bin \
//	P2P_AGENT_CONFIG_BIN=$PWD/P2P-AI-Desktop/core/target/debug/examples/agents_config \
//	go test ./internal/gateway/ -run TestAgentCLIsThroughGateway -v
//
// Security: each CLI runs with a minimal environment (PATH with the CLI folder, a throwaway HOME, TERM), so no
// credential or proxy setting of the machine running the test reaches it; the key is a throwaway key of the
// in-process gateway and reaches the config helper through its environment, not its arguments (CWE-214).
package gateway

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentCLIsThroughGateway(t *testing.T) {
	bin, cfgBin := os.Getenv("P2P_AGENT_CLI_BIN"), os.Getenv("P2P_AGENT_CONFIG_BIN")
	if bin == "" || cfgBin == "" {
		t.Skip("set P2P_AGENT_CLI_BIN (folder with claude and codex) and P2P_AGENT_CONFIG_BIN (agents_config example)")
	}
	const answer = "p2p-agents-e2e-ok"
	e := setup(t, nil)
	e.addNode("n1", 24, nil).reply = answer
	// A fast key: an agent sends several requests at start (title, main turn).
	key := mustStatus(t, e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "agents", "rps": 100}), 201, "key").json["key"].(string)

	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	codexHome := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := exec.Command(cfgBin, filepath.Join(dir, "data"), codexHome, e.srv.URL, "m", "off", "claude-code", "codex")
	cfg.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "P2P_AGENT_KEY=" + key}
	out, err := cfg.CombinedOutput()
	if err != nil {
		t.Fatalf("agents_config: %v\n%s", err, out)
	}
	launchers := strings.Fields(string(out))
	if len(launchers) != 2 {
		t.Fatalf("launchers: %q", out)
	}
	env := []string{"PATH=" + bin + string(os.PathListSeparator) + "/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "TERM=dumb"}
	for i, args := range [][]string{{"-p", "say hi"}, {"exec", "--skip-git-repo-check", "say hi"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		cmd := exec.CommandContext(ctx, launchers[i], args...)
		cmd.Env, cmd.Dir, cmd.Stdin = env, dir, nil
		out, err := cmd.CombinedOutput()
		cancel()
		t.Logf("%s:\n%s", filepath.Base(launchers[i]), out)
		if err != nil || !strings.Contains(string(out), answer) {
			t.Fatalf("%s did not get the node's answer through the gateway: %v", filepath.Base(launchers[i]), err)
		}
		if strings.Contains(string(out), key) {
			t.Fatalf("%s printed the key", filepath.Base(launchers[i]))
		}
	}
}
