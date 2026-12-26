package gateway

import (
	"slices"
	"testing"
)

func TestBuildRootlessSandboxPlanHardeningAndRefusals(t *testing.T) {
	spec := SandboxLifecycleSpec{
		SessionID:       "sess-1",
		WorkspaceID:     "ws-1",
		TenantID:        "tenant-a",
		CapabilityToken: "cap-secret-1",
		Template: SandboxTemplateSpec{
			TemplateID:   "tmpl-go",
			Kind:         SandboxKindLanguage,
			Runtime:      "go-1.25",
			AllowNetwork: false,
			ReqRAMMB:     512,
		},
	}
	req := SandboxExecRequest{
		Command:    []string{"go", "test", "; rm -rf /"},
		WorkingDir: "/workspace/app",
	}

	podman, err := BuildRootlessSandboxPlan(spec, SandboxBackendPodman, "docker.io/library/golang:1.25", req)
	if err != nil {
		t.Fatalf("podman plan failed: %v", err)
	}
	if !podman.Rootless || podman.AllowNetwork || podman.Binary != "podman" {
		t.Fatalf("unexpected podman plan: %+v", podman)
	}
	for _, want := range []string{"--read-only", "--security-opt=no-new-privileges", "--cap-drop=ALL", "--network=none", "--userns=keep-id"} {
		if !slices.Contains(podman.Args, want) {
			t.Fatalf("podman args missing %q: %v", want, podman.Args)
		}
	}
	// Shell metacharacters remain inert single argv elements, never interpreted.
	if podman.Args[len(podman.Args)-1] != "; rm -rf /" {
		t.Fatalf("expected literal argv tail, got %v", podman.Args)
	}

	docker, err := BuildRootlessSandboxPlan(spec, SandboxBackendDocker, "docker.io/library/golang:1.25", req)
	if err != nil || !slices.Contains(docker.Args, "--user=65534:65534") {
		t.Fatalf("unexpected docker plan: %+v err=%v", docker, err)
	}

	bwrap, err := BuildRootlessSandboxPlan(spec, SandboxBackendBubblewrap, "rootfs/go", req)
	if err != nil || bwrap.Binary != "bwrap" || !slices.Contains(bwrap.Args, "--unshare-all") {
		t.Fatalf("unexpected bwrap plan: %+v err=%v", bwrap, err)
	}

	// Kernel template MUST refuse non-microVM backends and enforce -netdev none on QEMU.
	kernelSpec := spec
	kernelSpec.Template.Kind = SandboxKindKernelMicroVM
	for _, wrong := range []string{SandboxBackendPodman, SandboxBackendDocker, SandboxBackendBubblewrap} {
		if _, err := BuildRootlessSandboxPlan(kernelSpec, wrong, "vmlinuz", req); err == nil {
			t.Fatalf("expected kernel-microvm to refuse backend %q", wrong)
		}
	}
	qemu, err := BuildRootlessSandboxPlan(kernelSpec, SandboxBackendQemuMicro, "images/bzImage", req)
	if err != nil || !slices.Contains(qemu.Args, "none,id=n0") || qemu.AllowNetwork {
		t.Fatalf("unexpected qemu plan: %+v err=%v", qemu, err)
	}

	// Traversal working_dir and flag-prefixed image must fail closed.
	badReq := req
	badReq.WorkingDir = "/workspace/../etc"
	if _, err := BuildRootlessSandboxPlan(spec, SandboxBackendPodman, "golang:1.25", badReq); err == nil {
		t.Fatal("expected traversal working_dir rejection")
	}
	if _, err := BuildRootlessSandboxPlan(spec, SandboxBackendPodman, "--privileged", req); err == nil {
		t.Fatal("expected flag-prefixed image rejection")
	}
	// bwrap refuses allow_network=true.
	netSpec := spec
	netSpec.Template.AllowNetwork = true
	netSpec.EgressHosts = []string{"api.example.org"}
	if _, err := BuildRootlessSandboxPlan(netSpec, SandboxBackendBubblewrap, "rootfs/go", req); err == nil {
		t.Fatal("expected bwrap with allow_network=true to fail closed")
	}
}

func TestTransitionSandboxLifecycleState(t *testing.T) {
	okPairs := [][2]string{
		{SandboxLifecycleCreated, SandboxLifecycleRunning},
		{SandboxLifecycleRunning, SandboxLifecyclePaused},
		{SandboxLifecyclePaused, SandboxLifecycleRunning},
		{SandboxLifecyclePaused, SandboxLifecycleDestroyed},
		{SandboxLifecycleCreated, SandboxLifecycleDestroyed},
	}
	for _, p := range okPairs {
		if err := TransitionSandboxLifecycleState(p[0], p[1]); err != nil {
			t.Fatalf("expected %s -> %s allowed, got %v", p[0], p[1], err)
		}
	}
	badPairs := [][2]string{
		{SandboxLifecycleCreated, SandboxLifecyclePaused},
		{SandboxLifecycleDestroyed, SandboxLifecycleRunning},
		{SandboxLifecycleDestroyed, SandboxLifecyclePaused},
		{SandboxLifecyclePaused, SandboxLifecycleCreated},
	}
	for _, p := range badPairs {
		if err := TransitionSandboxLifecycleState(p[0], p[1]); err == nil {
			t.Fatalf("expected %s -> %s rejected", p[0], p[1])
		}
	}
}
