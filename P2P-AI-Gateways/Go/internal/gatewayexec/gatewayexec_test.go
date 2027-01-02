package gatewayexec

import (
	"errors"
	"testing"
	"time"
)

const (
	testManifestDigest = "1111111111111111111111111111111111111111111111111111111111111111"
	testStagingDigest  = "2222222222222222222222222222222222222222222222222222222222222222"
	testApprovalDigest = "3333333333333333333333333333333333333333333333333333333333333333"
	testImagePin       = "ghcr.io/example/p2psandbox@sha256:4444444444444444444444444444444444444444444444444444444444444444"
)

func samplePolicyAndSpec() (ExecutorPolicy, JobSpec) {
	policy := DefaultExecutorPolicy()
	policy.GateMode = GateAdmin
	policy.PinnedManifest = map[string]ManifestEntry{
		"context_search": {
			ToolID:         "context_search",
			Version:        "1.0.0",
			Class:          ClassReadOnly,
			ManifestDigest: testManifestDigest,
			FixedArgv:      []string{"/usr/bin/ctxtool", "--mode=search"},
		},
	}
	policy.AllowedImagePins = map[string]struct{}{
		testImagePin: {},
	}
	spec := JobSpec{
		JobID:          "job-1",
		TenantID:       "tenant-a",
		KeyID:          "key-a",
		RunID:          "run-a",
		CallerIsAdmin:  true,
		ToolID:         "context_search",
		ToolVersion:    "1.0.0",
		ToolClass:      ClassReadOnly,
		ManifestDigest: testManifestDigest,
		ImageRef:       testImagePin,
		NetworkMode:    NetworkModeNone,
		LoopbackOnly:   true,
		CapDropAll:     true,
		NoNewPrivs:     true,
		ReadOnlyRootFS: true,
		RunAsUID:       65532,
		SeccompMode:    SeccompDefault,
		LandlockActive: true,
		Argv:           []string{"/usr/bin/ctxtool", "--mode=search"},
		Env:            map[string]string{"LANG": "C.UTF-8"},
		ArgPayloadSize: 1024,
		CPUMilli:       500,
		MemoryMiB:      256,
		PIDsLimit:      64,
		WallTime:       30 * time.Second,
		OutputCapBytes: 64 << 10,
		Staging: StagingSpec{
			Enabled:      true,
			OwnerTenant:  "tenant-a",
			OwnerKeyID:   "key-a",
			OwnerRunID:   "run-a",
			RelativePath: "runs/tenant-a/run-a",
			DirMode:      RequiredStagingDirMode,
			ReadOnly:     true,
			DigestSHA256: testStagingDigest,
		},
	}
	return policy, spec
}

func TestValidateJobSpecHappyAndDefaultOff(t *testing.T) {
	policy, spec := samplePolicyAndSpec()
	res, err := ValidateJobSpec(policy, spec)
	if err != nil {
		t.Fatalf("ValidateJobSpec failed: %v", err)
	}
	if res.NetworkMode != NetworkModeNone || !res.StagingBound || res.TenantID != "tenant-a" {
		t.Fatalf("unexpected validation result: %+v", res)
	}

	offPolicy := DefaultExecutorPolicy()
	if _, err := ValidateJobSpec(offPolicy, spec); !errors.Is(err, ErrExecDisabled) {
		t.Fatalf("expected ErrExecDisabled by default, got %v", err)
	}
}

func TestValidateJobSpecSecurityRefusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ExecutorPolicy, *JobSpec)
		want   error
	}{
		{"net_not_none", func(_ *ExecutorPolicy, s *JobSpec) { s.NetworkMode = "bridge" }, ErrInvalidSandbox},
		{"extra_interface", func(_ *ExecutorPolicy, s *JobSpec) { s.LoopbackOnly = false }, ErrInvalidSandbox},
		{"dns_enabled", func(_ *ExecutorPolicy, s *JobSpec) { s.AllowDNS = true }, ErrInvalidSandbox},
		{"cap_add", func(_ *ExecutorPolicy, s *JobSpec) { s.CapAdd = []string{"NET_RAW"} }, ErrInvalidSandbox},
		{"caps_kept", func(_ *ExecutorPolicy, s *JobSpec) { s.CapDropAll = false }, ErrInvalidSandbox},
		{"writable_root", func(_ *ExecutorPolicy, s *JobSpec) { s.ReadOnlyRootFS = false }, ErrInvalidSandbox},
		{"root_uid", func(_ *ExecutorPolicy, s *JobSpec) { s.RunAsUID = 0 }, ErrInvalidSandbox},
		{"unconfined_seccomp", func(_ *ExecutorPolicy, s *JobSpec) { s.SeccompMode = "unconfined" }, ErrInvalidSandbox},
		{"missing_landlock", func(_ *ExecutorPolicy, s *JobSpec) { s.LandlockActive = false }, ErrInvalidSandbox},
		{"use_shell", func(_ *ExecutorPolicy, s *JobSpec) { s.UseShell = true }, ErrShellRefused},
		{"shell_argv0", func(p *ExecutorPolicy, s *JobSpec) {
			entry := p.PinnedManifest[s.ToolID]
			entry.FixedArgv = []string{"/bin/sh", "-c", "echo"}
			p.PinnedManifest[s.ToolID] = entry
			s.Argv = []string{"/bin/sh", "-c", "echo"}
		}, ErrShellRefused},
		{"argv_mismatch", func(_ *ExecutorPolicy, s *JobSpec) { s.Argv = []string{"/usr/bin/ctxtool", "--extra"} }, ErrInvalidArgv},
		{"ld_preload_env", func(_ *ExecutorPolicy, s *JobSpec) { s.Env = map[string]string{"LD_PRELOAD": "/tmp/x.so"} }, ErrInvalidEnv},
		{"cpu_bound", func(_ *ExecutorPolicy, s *JobSpec) { s.CPUMilli = 2000 }, ErrResourceBoundExceeded},
		{"ram_bound", func(_ *ExecutorPolicy, s *JobSpec) { s.MemoryMiB = 1024 }, ErrResourceBoundExceeded},
		{"wall_bound", func(_ *ExecutorPolicy, s *JobSpec) { s.WallTime = 299 * time.Second }, ErrResourceBoundExceeded},
		{"cross_tenant_staging", func(_ *ExecutorPolicy, s *JobSpec) { s.Staging.OwnerTenant = "tenant-b" }, ErrTenantIsolation},
		{"writable_staging", func(_ *ExecutorPolicy, s *JobSpec) { s.Staging.ReadOnly = false }, ErrTenantIsolation},
		{"traversal_staging", func(_ *ExecutorPolicy, s *JobSpec) { s.Staging.RelativePath = "runs/../other" }, ErrTenantIsolation},
		{"bad_mode_staging", func(_ *ExecutorPolicy, s *JobSpec) { s.Staging.DirMode = 0o755 }, ErrTenantIsolation},
		{"symlink_staging", func(_ *ExecutorPolicy, s *JobSpec) { s.Staging.Symlinked = true }, ErrTenantIsolation},
		{"unpinned_image", func(_ *ExecutorPolicy, s *JobSpec) { s.ImageRef = "ghcr.io/example/p2psandbox:latest" }, ErrInvalidTool},
		{"mcp_exec_blocked", func(p *ExecutorPolicy, s *JobSpec) {
			entry := p.PinnedManifest[s.ToolID]
			entry.Class = ClassExec
			p.PinnedManifest[s.ToolID] = entry
			s.ToolClass = ClassExec
			s.FromMCP = true
			s.ApprovalDigest = testApprovalDigest
		}, ErrAccessDenied},
		{"non_admin_denied", func(_ *ExecutorPolicy, s *JobSpec) { s.CallerIsAdmin = false }, ErrAccessDenied},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, s := samplePolicyAndSpec()
			tc.mutate(&p, &s)
			if _, err := ValidateJobSpec(p, s); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}
