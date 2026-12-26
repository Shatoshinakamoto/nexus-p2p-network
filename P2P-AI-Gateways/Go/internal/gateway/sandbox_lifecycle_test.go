package gateway

import (
	"strings"
	"testing"
)

func TestSandboxLifecycleTenantCapabilityAndDestroyBoundaries(t *testing.T) {
	m := NewSandboxLifecycleManager()
	spec := SandboxLifecycleSpec{
		SessionID: "session-1", WorkspaceID: "workspace-1", TenantID: "tenant-a", CapabilityToken: "capability-secret",
		Template: SandboxTemplateSpec{TemplateID: "python", Kind: SandboxKindLanguage, Runtime: "python3.12", ReqRAMMB: 512},
	}
	created, err := m.Create(spec)
	if err != nil || created.Status != SandboxLifecycleCreated {
		t.Fatalf("Create: %+v, %v", created, err)
	}
	auth := SandboxLifecycleAuth{SessionID: spec.SessionID, TenantID: spec.TenantID, CapabilityToken: spec.CapabilityToken}
	if err := m.PutFile(SandboxFileRequest{SandboxLifecycleAuth: auth, Path: "src/main.py"}, []byte("print('ok')")); err != nil {
		t.Fatalf("PutFile: %v", err)
	}
	if got, err := m.ReadFile(SandboxFileRequest{SandboxLifecycleAuth: auth, Path: "src/main.py"}); err != nil || string(got) != "print('ok')" {
		t.Fatalf("ReadFile: %q, %v", got, err)
	}
	if _, err := m.Exec(SandboxExecRequest{SandboxLifecycleAuth: auth, Command: []string{"python", "src/main.py"}}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if _, err := m.ReadFile(SandboxFileRequest{SandboxLifecycleAuth: SandboxLifecycleAuth{SessionID: spec.SessionID, TenantID: "tenant-b", CapabilityToken: spec.CapabilityToken}, Path: "src/main.py"}); err == nil {
		t.Fatal("expected cross-tenant read denial")
	}
	if _, err := m.Inspect(SandboxLifecycleAuth{SessionID: spec.SessionID, TenantID: spec.TenantID, CapabilityToken: "wrong"}); err == nil {
		t.Fatal("expected invalid token denial")
	}
	destroyed, err := m.Destroy(auth)
	if err != nil || destroyed.Status != SandboxLifecycleDestroyed || destroyed.FileCount != 0 {
		t.Fatalf("Destroy: %+v, %v", destroyed, err)
	}
	if _, err := m.Exec(SandboxExecRequest{SandboxLifecycleAuth: auth, Command: []string{"echo", "no"}}); err == nil {
		t.Fatal("expected exec denial after destroy")
	}
}

func TestSandboxLifecycleRejectsHostExposureTraversalAndUnsafeEgress(t *testing.T) {
	base := SandboxLifecycleSpec{
		SessionID: "session-safe", WorkspaceID: "workspace-safe", TenantID: "tenant-a", CapabilityToken: "capability-secret",
		Template:    SandboxTemplateSpec{TemplateID: "compose", Kind: SandboxKindDockerCompose, Runtime: "compose", ReqRAMMB: 1024, AllowNetwork: true},
		EgressHosts: []string{"registry.example.test:443"},
	}
	hostPorts := base
	hostPorts.ExposeHostPorts = true
	if err := hostPorts.Validate(); err == nil {
		t.Fatal("expected host port exposure rejection")
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("safe spec rejected: %v", err)
	}
	m := NewSandboxLifecycleManager()
	if _, err := m.Create(base); err != nil {
		t.Fatalf("Create: %v", err)
	}
	auth := SandboxLifecycleAuth{SessionID: base.SessionID, TenantID: base.TenantID, CapabilityToken: base.CapabilityToken}
	for _, req := range []SandboxFileRequest{{SandboxLifecycleAuth: auth, Path: "../escape"}, {SandboxLifecycleAuth: auth, Path: "/absolute"}, {SandboxLifecycleAuth: auth, Path: "dir//file"}} {
		if err := m.PutFile(req, []byte("no")); err == nil {
			t.Fatalf("expected unsafe path rejection for %q", req.Path)
		}
	}
	if _, err := m.AuthorizeEgress(SandboxEgressRequest{SandboxLifecycleAuth: auth, Host: "169.254.169.254"}); err == nil {
		t.Fatal("expected metadata IP rejection")
	}
	if _, err := m.AuthorizeEgress(SandboxEgressRequest{SandboxLifecycleAuth: auth, Host: "other.example.test"}); err == nil {
		t.Fatal("expected non-allow-listed host rejection")
	}
	if got, err := m.AuthorizeEgress(SandboxEgressRequest{SandboxLifecycleAuth: auth, Host: "registry.example.test:443"}); err != nil || got != "registry.example.test:443" {
		t.Fatalf("allow-listed egress: %q, %v", got, err)
	}
}

func TestSandboxLifecycleSnapshotIsStableAndBounded(t *testing.T) {
	m := NewSandboxLifecycleManager()
	spec := SandboxLifecycleSpec{
		SessionID: "session-snap", WorkspaceID: "workspace-snap", TenantID: "tenant-a", CapabilityToken: "capability-secret",
		Template: SandboxTemplateSpec{TemplateID: "go", Kind: SandboxKindLanguage, Runtime: "go1.27", ReqRAMMB: 512},
	}
	if _, err := m.Create(spec); err != nil {
		t.Fatalf("Create: %v", err)
	}
	auth := SandboxLifecycleAuth{SessionID: spec.SessionID, TenantID: spec.TenantID, CapabilityToken: spec.CapabilityToken}
	if err := m.PutFile(SandboxFileRequest{SandboxLifecycleAuth: auth, Path: "b.txt"}, []byte("b")); err != nil {
		t.Fatalf("PutFile b: %v", err)
	}
	if err := m.PutFile(SandboxFileRequest{SandboxLifecycleAuth: auth, Path: "a.txt"}, []byte("a")); err != nil {
		t.Fatalf("PutFile a: %v", err)
	}
	one, err := m.Snapshot(auth)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	two, err := m.Snapshot(auth)
	if err != nil || one.SnapshotID != two.SnapshotID || one.DigestSHA256 != two.DigestSHA256 || len(one.DigestSHA256) != 64 {
		t.Fatalf("snapshot stability: %+v / %+v / %v", one, two, err)
	}
	if strings.Contains(one.DigestSHA256, spec.CapabilityToken) {
		t.Fatal("snapshot leaked capability token")
	}
}

func TestSandboxLifecyclePauseResumeAndWorkspaceQuota(t *testing.T) {
	m := NewSandboxLifecycleManager()
	spec := SandboxLifecycleSpec{
		SessionID: "session-q", WorkspaceID: "ws-q", TenantID: "tenant-a", CapabilityToken: "capability-secret",
		Template:          SandboxTemplateSpec{TemplateID: "node", Kind: SandboxKindLanguage, Runtime: "node22", ReqRAMMB: 512},
		MaxWorkspaceBytes: 10,
	}
	if _, err := m.Create(spec); err != nil {
		t.Fatalf("Create: %v", err)
	}
	auth := SandboxLifecycleAuth{SessionID: spec.SessionID, TenantID: spec.TenantID, CapabilityToken: spec.CapabilityToken}
	if err := m.PutFile(SandboxFileRequest{SandboxLifecycleAuth: auth, Path: "a.txt"}, []byte("123456")); err != nil {
		t.Fatalf("PutFile initial: %v", err)
	}
	if err := m.PutFile(SandboxFileRequest{SandboxLifecycleAuth: auth, Path: "b.txt"}, []byte("12345")); err == nil {
		t.Fatal("expected workspace quota rejection")
	}
	if err := m.PutFile(SandboxFileRequest{SandboxLifecycleAuth: auth, Path: "a.txt"}, []byte("12345678")); err != nil {
		t.Fatalf("PutFile overwrite: %v", err)
	}
	sess, err := m.Inspect(auth)
	if err != nil || sess.UsedBytes != 8 {
		t.Fatalf("expected UsedBytes=8, got %+v err=%v", sess, err)
	}
	if _, err := m.Exec(SandboxExecRequest{SandboxLifecycleAuth: auth, Command: []string{"echo", "run"}}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	paused, err := m.Pause(auth)
	if err != nil || paused.Status != SandboxLifecyclePaused {
		t.Fatalf("Pause: %+v err=%v", paused, err)
	}
	if _, err := m.Exec(SandboxExecRequest{SandboxLifecycleAuth: auth, Command: []string{"echo", "blocked"}}); err == nil {
		t.Fatal("expected exec blocked while paused")
	}
	if err := m.PutFile(SandboxFileRequest{SandboxLifecycleAuth: auth, Path: "c.txt"}, []byte("x")); err == nil {
		t.Fatal("expected write blocked while paused")
	}
	resumed, err := m.Resume(auth)
	if err != nil || resumed.Status != SandboxLifecycleRunning {
		t.Fatalf("Resume: %+v err=%v", resumed, err)
	}
	destroyed, err := m.Destroy(auth)
	if err != nil || destroyed.UsedBytes != 0 {
		t.Fatalf("Destroy: %+v err=%v", destroyed, err)
	}
	if _, err := m.Pause(auth); err == nil {
		t.Fatal("expected pause rejected after destroy")
	}
}
