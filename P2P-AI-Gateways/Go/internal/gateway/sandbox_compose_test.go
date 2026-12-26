package gateway

import "testing"

func TestComposeWorkspaceRunnerTwoServicesLifecycleAndTeardown(t *testing.T) {
	runner := NewComposeWorkspaceRunner()
	spec := ComposeWorkspaceSpec{
		WorkspaceID: "ws-compose-1",
		TenantID:    "tenant-alpha",
		Backend:     SandboxKindPodmanCompose,
		Rootless:    true,
		MaxMemoryMB: 2048,
		Services: []ComposeServiceSpec{
			{Name: "api", Image: "node:22-alpine", Ports: []int{8080}, Volumes: []string{"workspace:/app"}},
			{Name: "db", Image: "postgres:16-alpine", Ports: []int{5432}, Volumes: []string{"pgdata:/var/lib/postgresql/data"}},
		},
	}

	st, err := runner.Start(spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if st.Status != "running" || len(st.Services) != 2 {
		t.Fatalf("unexpected start state: %+v", st)
	}
	if err := runner.AppendLog("ws-compose-1", "tenant-alpha", "api", "listening on :8080"); err != nil {
		t.Fatalf("AppendLog: %v", err)
	}
	if err := runner.AppendLog("ws-compose-1", "tenant-beta", "api", "hijack"); err == nil {
		t.Fatal("expected cross-tenant log append denial")
	}
	down, err := runner.Teardown("ws-compose-1", "tenant-alpha")
	if err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if down.Status != "torn_down" || len(down.Logs) < 4 {
		t.Fatalf("unexpected teardown state: %+v", down)
	}
}

func TestComposeWorkspaceRejectsPrivilegedHostNetAndSocketMount(t *testing.T) {
	base := ComposeWorkspaceSpec{
		WorkspaceID: "ws-bad",
		TenantID:    "tenant-alpha",
		Backend:     SandboxKindDockerCompose,
		Rootless:    true,
		MaxMemoryMB: 1024,
		Services: []ComposeServiceSpec{
			{Name: "app", Image: "alpine:3.20"},
		},
	}

	nonRootless := base
	nonRootless.Rootless = false
	if err := nonRootless.Validate(); err == nil {
		t.Fatal("expected non-rootless compose to be rejected")
	}

	priv := base
	priv.Services = []ComposeServiceSpec{{Name: "app", Image: "alpine:3.20", Privileged: true}}
	if err := priv.Validate(); err == nil {
		t.Fatal("expected privileged container to be rejected")
	}

	hostNet := base
	hostNet.Services = []ComposeServiceSpec{{Name: "app", Image: "alpine:3.20", HostNetwork: true}}
	if err := hostNet.Validate(); err == nil {
		t.Fatal("expected host_network container to be rejected")
	}

	sock := base
	sock.Services = []ComposeServiceSpec{{Name: "app", Image: "alpine:3.20", Volumes: []string{"/var/run/docker.sock:/var/run/docker.sock"}}}
	if err := sock.Validate(); err == nil {
		t.Fatal("expected docker.sock mount to be rejected")
	}
}
