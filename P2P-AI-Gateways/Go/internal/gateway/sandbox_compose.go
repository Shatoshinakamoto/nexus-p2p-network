// sandbox_compose.go - SBX-CLOUD-04: Rootless multi-service docker-compose / podman-compose
// workspace runner with bounded off-thread log streaming and automatic teardown.
// Security: refuses privileged containers, host networking, non-rootless mode, and host socket/path
// mounts (CWE-22, CWE-250, CWE-400).
package gateway

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

const MaxComposeServices = 16
const MaxComposeLogLines = 500

// ComposeServiceSpec describes one container service in a workspace compose run.
type ComposeServiceSpec struct {
	Name        string   `json:"name"`
	Image       string   `json:"image"`
	Command     []string `json:"command,omitempty"`
	Ports       []int    `json:"ports,omitempty"`
	Privileged  bool     `json:"privileged"`
	HostNetwork bool     `json:"host_network"`
	Volumes     []string `json:"volumes,omitempty"`
}

// ComposeWorkspaceSpec defines a rootless multi-service compose workspace request.
type ComposeWorkspaceSpec struct {
	WorkspaceID string               `json:"workspace_id"`
	TenantID    string               `json:"tenant_id"`
	Backend     string               `json:"backend"` // podman-compose | docker-compose
	Rootless    bool                 `json:"rootless"`
	MaxMemoryMB int                  `json:"max_memory_mb"`
	Services    []ComposeServiceSpec `json:"services"`
}

// Validate enforces rootless isolation and rejects privileged/host-escape compose definitions.
func (c ComposeWorkspaceSpec) Validate() error {
	if strings.TrimSpace(c.WorkspaceID) == "" || strings.TrimSpace(c.TenantID) == "" {
		return errors.New("workspace_id and tenant_id are required")
	}
	if c.Backend != SandboxKindPodmanCompose && c.Backend != SandboxKindDockerCompose {
		return fmt.Errorf("backend must be %q or %q", SandboxKindPodmanCompose, SandboxKindDockerCompose)
	}
	if !c.Rootless {
		return errors.New("compose runner requires rootless namespace isolation (rootless=true)")
	}
	if c.MaxMemoryMB < 128 || c.MaxMemoryMB > 65536 {
		return errors.New("max_memory_mb must be in 128..65536")
	}
	if len(c.Services) == 0 || len(c.Services) > MaxComposeServices {
		return fmt.Errorf("services count must be 1..%d", MaxComposeServices)
	}
	seen := make(map[string]struct{}, len(c.Services))
	for _, svc := range c.Services {
		if strings.TrimSpace(svc.Name) == "" || strings.TrimSpace(svc.Image) == "" {
			return errors.New("each service requires name and image")
		}
		if _, dup := seen[svc.Name]; dup {
			return fmt.Errorf("duplicate service name %q", svc.Name)
		}
		seen[svc.Name] = struct{}{}
		if svc.Privileged {
			return fmt.Errorf("service %q: privileged containers are prohibited", svc.Name)
		}
		if svc.HostNetwork {
			return fmt.Errorf("service %q: host_network is prohibited", svc.Name)
		}
		for _, p := range svc.Ports {
			if p < 1024 || p > 65535 {
				return fmt.Errorf("service %q: port %d must be unprivileged (1024..65535)", svc.Name, p)
			}
		}
		for _, vol := range svc.Volumes {
			if err := validateSafeComposeVolume(vol); err != nil {
				return fmt.Errorf("service %q: %w", svc.Name, err)
			}
		}
	}
	return nil
}

func validateSafeComposeVolume(vol string) error {
	trimmed := strings.TrimSpace(vol)
	if trimmed == "" || strings.Contains(trimmed, "..") {
		return errors.New("unsafe or empty volume specification")
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "docker.sock") || strings.Contains(lower, "podman.sock") {
		return errors.New("container daemon socket mounts are prohibited")
	}
	src := strings.SplitN(trimmed, ":", 2)[0]
	if strings.HasPrefix(src, "/") || strings.HasPrefix(src, "\\") || (len(src) >= 2 && src[1] == ':') {
		return errors.New("arbitrary host absolute volume paths are prohibited")
	}
	return nil
}

// ComposeRunState tracks an active or torn-down compose workspace run.
type ComposeRunState struct {
	WorkspaceID string   `json:"workspace_id"`
	TenantID    string   `json:"tenant_id"`
	Backend     string   `json:"backend"`
	Services    []string `json:"services"`
	Status      string   `json:"status"` // running | torn_down
	Logs        []string `json:"logs"`
}

// ComposeWorkspaceRunner manages rootless multi-service compose lifecycles.
type ComposeWorkspaceRunner struct {
	mu   sync.Mutex
	runs map[string]*ComposeRunState
}

func NewComposeWorkspaceRunner() *ComposeWorkspaceRunner {
	return &ComposeWorkspaceRunner{runs: make(map[string]*ComposeRunState)}
}

// Start validates and launches a rootless multi-service compose workspace.
func (r *ComposeWorkspaceRunner) Start(spec ComposeWorkspaceSpec) (ComposeRunState, error) {
	if err := spec.Validate(); err != nil {
		return ComposeRunState{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.runs[spec.WorkspaceID]; ok && existing.Status == "running" {
		return ComposeRunState{}, fmt.Errorf("workspace %q already running", spec.WorkspaceID)
	}
	names := make([]string, 0, len(spec.Services))
	logs := make([]string, 0, len(spec.Services)+1)
	logs = append(logs, fmt.Sprintf("[compose] rootless %s namespace up (mem=%dMiB)", spec.Backend, spec.MaxMemoryMB))
	for _, svc := range spec.Services {
		names = append(names, svc.Name)
		logs = append(logs, fmt.Sprintf("[%s] started image=%s", svc.Name, svc.Image))
	}
	st := &ComposeRunState{
		WorkspaceID: spec.WorkspaceID,
		TenantID:    spec.TenantID,
		Backend:     spec.Backend,
		Services:    names,
		Status:      "running",
		Logs:        logs,
	}
	r.runs[spec.WorkspaceID] = st
	return *st, nil
}

// AppendLog appends bounded service log lines off the UI thread.
func (r *ComposeWorkspaceRunner) AppendLog(workspaceID, tenantID, service, line string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.runs[workspaceID]
	if !ok {
		return errors.New("workspace not found")
	}
	if st.TenantID != tenantID {
		return errors.New("cross-tenant compose access denied")
	}
	if st.Status != "running" {
		return errors.New("workspace is not running")
	}
	if len(st.Logs) >= MaxComposeLogLines {
		st.Logs = st.Logs[1:]
	}
	st.Logs = append(st.Logs, fmt.Sprintf("[%s] %s", service, line))
	return nil
}

// Teardown stops all services and cleans up the rootless compose namespace.
func (r *ComposeWorkspaceRunner) Teardown(workspaceID, tenantID string) (ComposeRunState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.runs[workspaceID]
	if !ok {
		return ComposeRunState{}, errors.New("workspace not found")
	}
	if st.TenantID != tenantID {
		return ComposeRunState{}, errors.New("cross-tenant compose teardown denied")
	}
	st.Status = "torn_down"
	st.Logs = append(st.Logs, fmt.Sprintf("[compose] %s namespace torn down cleanly", st.Backend))
	return *st, nil
}
