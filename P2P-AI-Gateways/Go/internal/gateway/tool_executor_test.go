//go:build linux && (amd64 || arm64)

package gateway

// tool_executor_test.go -- the compose reader in the confined process (tool_executor.go, R-023): the same verdicts as in
// the gateway process on ordinary and hostile files, fail-closed start and calls, and the setting's allow-list.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/toolexec"
)

// TestMain lets the test program be its own confined child, like the gateway program.
func TestMain(m *testing.M) {
	if code, child := ToolExecutorChild(); child {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func TestToolExecutorSameVerdicts(t *testing.T) {
	r, err := toolexec.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	inside, outside := &Gateway{}, &Gateway{toolExec: r}
	files := map[string]string{
		"backdoors": "services:\n  app:\n    image: busybox:1.37\n    privileged: true\n    volumes: ['/:/host', '/var/run/docker.sock:/s', 'data:/data']\n    ports: ['8080:80']\n    environment: {A: 1, B: true, C: $SECRET, D: 1.5}\n    command: [sh, -c, 5]\nvolumes: {data: {}}\n",
		"numbers":   "services: {a: {image: x, mem_limit: 268435456, cpus: 0.5, healthcheck: {test: [CMD, 'true'], retries: 3, interval: 5s}}}",
		"odd keys":  "services:\n  a:\n    image: x\n    environment: {1: one, 2020-01-01: date}\n  7: {image: y}\n",
		"date":      "services: {a: {image: x, command: 2020-01-01}}",
		"infinity":  "services: {a: {image: x, cpus: .inf}}",
		"merge key": "x: &b {image: busybox, network_mode: host}\nservices: {a: {<<: *b}}\n",
		"aliases":   "services: {a: &a {image: x}, b: *a}",
		"repeated":  "services:\n  a: {image: x}\n  a: {image: y}\n",
		"list":      "- a\n", "scalar": "text", "broken": "services: {a: [\n", "empty": "", "no services": "services: {}\n",
		"json":     `{"services":{"a":{"image":"busybox"}}}`,
		"not utf8": "services: {a: {image: \"\xff\xfe\"}}",
	}
	for name, text := range files {
		view := func(g *Gateway) string {
			doc, problem := g.readComposeText(context.Background(), text)
			if problem != "" {
				return "problem: " + problem
			}
			safe, f, verdict := sanitizeCompose(doc)
			b, _ := json.Marshal(Map{"safe": safe, "findings": f.list, "verdict": verdict})
			return string(b)
		}
		if a, b := view(inside), view(outside); a != b {
			t.Errorf("%s:\n in the gateway: %s\n confined:       %s", name, a, b)
		}
	}
	// SECURITY: references that multiply (CWE-776) end as a refusal, not as memory use in the gateway.
	bomb := "a: &a [x, x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n" +
		"d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\nservices: {a: {image: x, command: [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]}}\n"
	if _, problem := outside.readComposeText(context.Background(), bomb); problem == "" {
		t.Error("a document that multiplies through references was accepted")
	}
}

func TestToolExecutorFailsClosed(t *testing.T) {
	r, err := toolexec.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{toolExec: r}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if doc, problem := g.readComposeText(ctx, "services: {a: {image: x}}"); doc != nil || !strings.HasPrefix(problem, "the file could not be read safely") {
		t.Fatalf("a failed child must be an error: %v %q", doc, problem)
	}
	for v, ok := range map[string]bool{"": true, "off": true, "readonly": true, "all": false, "on": false} {
		if err := validExecGatewayConfig(&Config{ExecGateway: v}); (err == nil) != ok {
			t.Errorf("GATEWAY_EXEC_GATEWAY=%q: %v", v, err)
		}
	}
	// The whole route with the setting on.
	e := setup(t, func(c *Config) { c.ExecGateway = "readonly" })
	if e.gw.toolExec == nil || e.gw.initErr != nil {
		t.Fatalf("not started: %v", e.gw.initErr)
	}
}
