package attach

import (
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
)

func TestWorkspaceHelpers(t *testing.T) {
	if got := NodeWorkspaceID("p123"); got != "prj-p123" {
		t.Fatalf("NodeWorkspaceID = %q", got)
	}
	if CopyKey("p123", "") != "p123" || CopyKey("p123", "windows") != "p123/windows" {
		t.Fatalf("unexpected CopyKey")
	}
	if LinuxBackendName(flow.BackendLinuxNative) != flow.BackendLinuxNative ||
		LinuxBackendName(flow.BackendCodexLinux) != flow.BackendCodexLinux ||
		LinuxBackendName("other") != flow.BackendContainer {
		t.Fatalf("unexpected LinuxBackendName")
	}
	if NodeFailure(map[string]any{"ok": true}) != "" {
		t.Fatalf("expected empty failure for ok=true")
	}
	if got := NodeFailure(map[string]any{"ok": false, "error": map[string]any{"code": "permission_denied"}}); got != "permission_denied" {
		t.Fatalf("NodeFailure allowed = %q", got)
	}
	if got := NodeFailure(map[string]any{"ok": false, "error": map[string]any{"code": "secret stack trace"}}); got != "node_error" {
		t.Fatalf("NodeFailure unknown = %q, want node_error", got)
	}
	if got := NodeFailure(map[string]any{}); got != "node_error" {
		t.Fatalf("NodeFailure empty = %q, want node_error", got)
	}
}
