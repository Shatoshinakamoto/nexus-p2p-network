// api_dialects_sdk_test.go: conformance of the Anthropic Messages and OpenAI Responses dialects (api_dialects.go,
// api_dialects_out.go) with the vendors' official Python SDKs.
//
// The test starts two in-process gateways on 127.0.0.1 (one with the standard mock node, one whose node returns
// reasoning) and runs testdata/dialects/sdk_check.py against them. It is skipped unless P2P_DIALECT_SDK_PYTHON names
// a Python interpreter that has the anthropic and openai packages, so the ordinary test run needs no Python and no
// network. Run it with:
//
//	python3 -m venv /tmp/sdkvenv && /tmp/sdkvenv/bin/pip install anthropic openai
//	P2P_DIALECT_SDK_PYTHON=/tmp/sdkvenv/bin/python go test ./internal/gateway/ -run TestDialectsWithOfficialSDKs -v
//
// Security: the interpreter runs in isolated mode (-I) with a minimal environment (PATH, HOME, the four test
// variables); the keys are throwaway keys of the in-process test gateways.
package gateway

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDialectsWithOfficialSDKs(t *testing.T) {
	py := os.Getenv("P2P_DIALECT_SDK_PYTHON")
	if py == "" {
		t.Skip("set P2P_DIALECT_SDK_PYTHON to a Python with the anthropic and openai packages")
	}
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	// A fast key: the SDK run sends about 30 requests in a few seconds, more than a default key's rate limit.
	user := mustStatus(t, e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "sdk", "rps": 100}), 201, "sdk key").json["key"].(string)
	ae, _, _ := thinkNode(t)
	thinkKey := mustStatus(t, ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "sdk", "rps": 100}), 201, "sdk key").json["key"].(string)
	script, err := filepath.Abs(filepath.Join("testdata", "dialects", "sdk_check.py"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", script)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(),
		"P2P_DIALECT_BASE=" + e.srv.URL, "P2P_DIALECT_KEY=" + user,
		"P2P_DIALECT_THINK_BASE=" + ae.srv.URL, "P2P_DIALECT_THINK_KEY=" + thinkKey}
	out, err := cmd.CombinedOutput()
	t.Log("\n" + string(out))
	if err != nil || !strings.Contains(string(out), "PASS ") {
		t.Fatalf("SDK conformance failed: %v", err)
	}
}
