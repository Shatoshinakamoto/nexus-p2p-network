// sandbox_backend_adapters.go - SBX-CLOUD-06: Pure argv-only rootless backend command planners
// for podman, docker, bubblewrap (bwrap), and qemu-system-x86_64 microVM execution boundaries, plus
// pause/resume lifecycle state transitions. Never invokes os/exec or shells (CWE-78, CWE-250, CWE-636).
package gateway

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	SandboxBackendPodman     = "podman"
	SandboxBackendDocker     = "docker"
	SandboxBackendBubblewrap = "bwrap"
	SandboxBackendQemuMicro  = "qemu-microvm"

	SandboxLifecyclePaused = "paused"
)

var (
	sandboxImageRefRe = regexp.MustCompile(`^[A-Za-z0-9._/:@-]{1,256}$`)
	sandboxLabelRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

// RootlessAdapterPlan is a validated, shell-free argv specification ready for a supervised runner.
type RootlessAdapterPlan struct {
	Backend      string   `json:"backend"`
	Binary       string   `json:"binary"`
	Args         []string `json:"args"`
	Rootless     bool     `json:"rootless"`
	AllowNetwork bool     `json:"allow_network"`
}

// BuildRootlessSandboxPlan maps a validated SandboxLifecycleSpec + exec request onto a hardened,
// shell-free backend argv vector. Host networking, privileged flags, and host socket mounts are impossible.
func BuildRootlessSandboxPlan(spec SandboxLifecycleSpec, backend string, imageOrKernel string, req SandboxExecRequest) (RootlessAdapterPlan, error) {
	if err := spec.Validate(); err != nil {
		return RootlessAdapterPlan{}, fmt.Errorf("spec: %w", err)
	}
	if !sandboxLabelRe.MatchString(spec.SessionID) || !sandboxLabelRe.MatchString(spec.TenantID) {
		return RootlessAdapterPlan{}, errors.New("invalid session_id or tenant_id characters")
	}
	imageOrKernel = strings.TrimSpace(imageOrKernel)
	if !sandboxImageRefRe.MatchString(imageOrKernel) || strings.HasPrefix(imageOrKernel, "-") || strings.Contains(imageOrKernel, "..") {
		return RootlessAdapterPlan{}, errors.New("invalid image or kernel reference")
	}
	if len(req.Command) == 0 || len(req.Command) > MaxSandboxLifecycleCommandArgs {
		return RootlessAdapterPlan{}, errors.New("command must contain 1..64 arguments")
	}
	for _, a := range req.Command {
		if len(a) > MaxSandboxLifecycleArgBytes || strings.ContainsRune(a, '\x00') {
			return RootlessAdapterPlan{}, errors.New("invalid command argument")
		}
	}
	workDir := strings.TrimSpace(req.WorkingDir)
	if workDir == "" {
		workDir = "/workspace"
	}
	if !strings.HasPrefix(workDir, "/") || strings.Contains(workDir, "..") || strings.ContainsRune(workDir, '\x00') {
		return RootlessAdapterPlan{}, errors.New("working_dir must be an absolute path without '..'")
	}
	// Kernel/OS audit labs ALWAYS require the isolated microVM boundary (AUDIT-SEC-02).
	if spec.Template.Kind == SandboxKindKernelMicroVM && backend != SandboxBackendQemuMicro {
		return RootlessAdapterPlan{}, errors.New("kernel-microvm template requires qemu-microvm backend")
	}

	netFlag := "none"
	if spec.Template.AllowNetwork && len(spec.EgressHosts) > 0 {
		netFlag = "slirp4netns:enable_ipv6=false"
	}
	memArg := strconv.Itoa(spec.Template.ReqRAMMB) + "m"

	switch backend {
	case SandboxBackendPodman, SandboxBackendDocker:
		args := []string{
			"run", "--rm", "--read-only",
			"--security-opt=no-new-privileges",
			"--cap-drop=ALL",
			"--pids-limit=256",
			"--memory=" + memArg,
			"--cpus=2",
			"--network=" + netFlag,
			"--label=nexus.session=" + spec.SessionID,
			"--label=nexus.tenant=" + spec.TenantID,
			"--workdir=" + workDir,
			"--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
		}
		if backend == SandboxBackendPodman {
			args = append(args, "--userns=keep-id")
		} else {
			args = append(args, "--user=65534:65534")
		}
		args = append(args, imageOrKernel)
		args = append(args, req.Command...)
		return RootlessAdapterPlan{
			Backend:      backend,
			Binary:       backend,
			Args:         args,
			Rootless:     true,
			AllowNetwork: netFlag != "none",
		}, nil

	case SandboxBackendBubblewrap:
		if spec.Template.AllowNetwork {
			return RootlessAdapterPlan{}, errors.New("bubblewrap adapter enforces --unshare-net; use rootless podman/docker for explicit egress")
		}
		args := []string{
			"--unshare-all",
			"--die-with-parent",
			"--new-session",
			"--ro-bind", imageOrKernel, "/rootfs",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--chdir", workDir,
			"--",
		}
		args = append(args, req.Command...)
		return RootlessAdapterPlan{
			Backend:      SandboxBackendBubblewrap,
			Binary:       "bwrap",
			Args:         args,
			Rootless:     true,
			AllowNetwork: false,
		}, nil

	case SandboxBackendQemuMicro:
		if spec.Template.AllowNetwork {
			return RootlessAdapterPlan{}, errors.New("qemu-microvm audit labs keep allow_network=false")
		}
		args := []string{
			"-machine", "microvm,x-option-roms=off,pit=off,pic=off,rtc=off",
			"-nographic",
			"-no-reboot",
			"-m", strconv.Itoa(spec.Template.ReqRAMMB),
			"-smp", "2",
			"-netdev", "none,id=n0",
			"-kernel", imageOrKernel,
			"-append", "console=ttyS0 panic=1 quiet",
		}
		return RootlessAdapterPlan{
			Backend:      SandboxBackendQemuMicro,
			Binary:       "qemu-system-x86_64",
			Args:         args,
			Rootless:     true,
			AllowNetwork: false,
		}, nil

	default:
		return RootlessAdapterPlan{}, fmt.Errorf("unsupported sandbox backend %q", backend)
	}
}

// TransitionSandboxLifecycleState validates allowed created/running/paused/destroyed transitions.
func TransitionSandboxLifecycleState(current, target string) error {
	switch current {
	case SandboxLifecycleCreated:
		if target == SandboxLifecycleRunning || target == SandboxLifecycleDestroyed {
			return nil
		}
	case SandboxLifecycleRunning:
		if target == SandboxLifecyclePaused || target == SandboxLifecycleDestroyed {
			return nil
		}
	case SandboxLifecyclePaused:
		if target == SandboxLifecycleRunning || target == SandboxLifecycleDestroyed {
			return nil
		}
	case SandboxLifecycleDestroyed:
		return errors.New("destroyed sandbox cannot transition to another state")
	}
	return fmt.Errorf("invalid sandbox lifecycle transition %q -> %q", current, target)
}
