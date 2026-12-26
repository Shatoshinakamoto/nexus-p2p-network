// sandbox_lifecycle.go - SBX-CLOUD-05: provider-neutral sandbox lifecycle contract.
//
// This is a control-plane implementation for the OpenSandbox-style lifecycle. It deliberately
// does not launch host processes or publish peer ports. A backend adapter may consume the
// accepted operations, but it must keep the tenant/capability checks and the rootless policy
// represented here. Keeping the contract pure also lets the gateway test security invariants
// without requiring Docker, Podman, or a privileged CI runner (CWE-284, CWE-22, CWE-918).
package gateway

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
)

const (
	SandboxLifecycleCreated   = "created"
	SandboxLifecycleRunning   = "running"
	SandboxLifecycleDestroyed = "destroyed"
	SandboxLifecycleAccepted  = "accepted"

	MaxSandboxLifecycleFiles       = 1024
	MaxSandboxLifecycleFileBytes   = 4 << 20
	DefaultSandboxWorkspaceBytes   = 16 << 20
	MaxSandboxWorkspaceBytes       = 64 << 20
	MaxSandboxLifecycleEgressRules = 32
	MaxSandboxLifecycleCommandArgs = 64
	MaxSandboxLifecycleArgBytes    = 4096
	MaxSandboxLifecycleOutputBytes = 1 << 20
)

// SandboxLifecycleSpec is the provider-neutral request sent to a sandbox backend.
// Host ports are intentionally not part of this contract: web previews must use the
// authenticated proxy in AuthorizeWebviewPreview instead of exposing a peer listener.
type SandboxLifecycleSpec struct {
	SessionID         string              `json:"session_id"`
	WorkspaceID       string              `json:"workspace_id"`
	TenantID          string              `json:"tenant_id"`
	CapabilityToken   string              `json:"capability_token"`
	Template          SandboxTemplateSpec `json:"template"`
	ExposeHostPorts   bool                `json:"expose_host_ports"`
	EgressHosts       []string            `json:"egress_hosts,omitempty"`
	MaxWorkspaceBytes int64               `json:"max_workspace_bytes,omitempty"`
}

func (s SandboxLifecycleSpec) Validate() error {
	for name, value := range map[string]string{
		"session_id": s.SessionID, "workspace_id": s.WorkspaceID, "tenant_id": s.TenantID,
	} {
		if err := validateSandboxLifecycleID(name, value); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.CapabilityToken) == "" {
		return errors.New("capability_token is required")
	}
	if s.ExposeHostPorts {
		return errors.New("host port exposure is prohibited; use the authenticated webview proxy")
	}
	if s.MaxWorkspaceBytes < 0 || s.MaxWorkspaceBytes > MaxSandboxWorkspaceBytes {
		return fmt.Errorf("max_workspace_bytes must be in 0..%d", MaxSandboxWorkspaceBytes)
	}
	if err := s.Template.Validate(); err != nil {
		return fmt.Errorf("template: %w", err)
	}
	if len(s.EgressHosts) > MaxSandboxLifecycleEgressRules {
		return fmt.Errorf("egress_hosts must contain at most %d entries", MaxSandboxLifecycleEgressRules)
	}
	seen := make(map[string]struct{}, len(s.EgressHosts))
	for _, raw := range s.EgressHosts {
		host, err := normalizeSandboxEgressHost(raw)
		if err != nil {
			return err
		}
		if _, ok := seen[host]; ok {
			return fmt.Errorf("duplicate egress host %q", host)
		}
		seen[host] = struct{}{}
	}
	if len(s.EgressHosts) > 0 && !s.Template.AllowNetwork {
		return errors.New("egress_hosts require template.allow_network=true")
	}
	return nil
}

// SandboxLifecycleAuth is required for every operation, including cleanup and inspection.
type SandboxLifecycleAuth struct {
	SessionID       string `json:"session_id"`
	TenantID        string `json:"tenant_id"`
	CapabilityToken string `json:"capability_token"`
}

type SandboxLifecycleSession struct {
	SessionID         string `json:"session_id"`
	WorkspaceID       string `json:"workspace_id"`
	TenantID          string `json:"tenant_id"`
	TemplateID        string `json:"template_id"`
	Kind              string `json:"kind"`
	Status            string `json:"status"`
	AllowNetwork      bool   `json:"allow_network"`
	FileCount         int    `json:"file_count"`
	UsedBytes         int64  `json:"used_bytes"`
	MaxWorkspaceBytes int64  `json:"max_workspace_bytes"`
	LastSnapshotID    string `json:"last_snapshot_id,omitempty"`
	OperationCount    int    `json:"operation_count"`
}

type SandboxExecRequest struct {
	SandboxLifecycleAuth
	Command    []string `json:"command"`
	WorkingDir string   `json:"working_dir,omitempty"`
	MaxOutput  int      `json:"max_output_bytes,omitempty"`
}

type SandboxExecResult struct {
	OperationID string `json:"operation_id"`
	SessionID   string `json:"session_id"`
	Status      string `json:"status"`
	MaxOutput   int    `json:"max_output_bytes"`
}

type SandboxFileRequest struct {
	SandboxLifecycleAuth
	Path string `json:"path"`
}

type SandboxEgressRequest struct {
	SandboxLifecycleAuth
	Host string `json:"host"`
}

type SandboxSnapshot struct {
	SnapshotID   string `json:"snapshot_id"`
	SessionID    string `json:"session_id"`
	TenantID     string `json:"tenant_id"`
	DigestSHA256 string `json:"digest_sha256"`
	FileCount    int    `json:"file_count"`
}

type sandboxLifecycleRecord struct {
	session     SandboxLifecycleSession
	tokenDigest [32]byte
	egressHosts map[string]struct{}
	files       map[string][]byte
	operations  int
}

// SandboxLifecycleManager is an in-memory control plane. A durable adapter can persist the
// session and snapshot records, but must not persist the bearer token itself.
type SandboxLifecycleManager struct {
	mu       sync.Mutex
	sessions map[string]*sandboxLifecycleRecord
}

func NewSandboxLifecycleManager() *SandboxLifecycleManager {
	return &SandboxLifecycleManager{sessions: make(map[string]*sandboxLifecycleRecord)}
}

func (m *SandboxLifecycleManager) Create(spec SandboxLifecycleSpec) (SandboxLifecycleSession, error) {
	if err := spec.Validate(); err != nil {
		return SandboxLifecycleSession{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.sessions[spec.SessionID]; ok && existing.session.Status != SandboxLifecycleDestroyed {
		return SandboxLifecycleSession{}, fmt.Errorf("sandbox session %q already exists", spec.SessionID)
	}
	egress := make(map[string]struct{}, len(spec.EgressHosts))
	for _, raw := range spec.EgressHosts {
		host, _ := normalizeSandboxEgressHost(raw)
		egress[host] = struct{}{}
	}
	maxBytes := spec.MaxWorkspaceBytes
	if maxBytes == 0 {
		maxBytes = DefaultSandboxWorkspaceBytes
	}
	digest := sha256.Sum256([]byte(spec.CapabilityToken))
	rec := &sandboxLifecycleRecord{
		session: SandboxLifecycleSession{
			SessionID: spec.SessionID, WorkspaceID: spec.WorkspaceID, TenantID: spec.TenantID,
			TemplateID: spec.Template.TemplateID, Kind: spec.Template.Kind,
			Status: SandboxLifecycleCreated, AllowNetwork: spec.Template.AllowNetwork,
			MaxWorkspaceBytes: maxBytes,
		},
		tokenDigest: digest, egressHosts: egress, files: make(map[string][]byte),
	}
	m.sessions[spec.SessionID] = rec
	return rec.session, nil
}

func (m *SandboxLifecycleManager) Inspect(auth SandboxLifecycleAuth) (SandboxLifecycleSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(auth)
	if err != nil {
		return SandboxLifecycleSession{}, err
	}
	return rec.session, nil
}

// Exec accepts a bounded command for a backend adapter. It never invokes a host shell itself.
func (m *SandboxLifecycleManager) Exec(req SandboxExecRequest) (SandboxExecResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(req.SandboxLifecycleAuth)
	if err != nil {
		return SandboxExecResult{}, err
	}
	if rec.session.Status == SandboxLifecycleDestroyed {
		return SandboxExecResult{}, errors.New("sandbox session is destroyed")
	}
	if rec.session.Status == SandboxLifecyclePaused {
		return SandboxExecResult{}, errors.New("sandbox session is paused")
	}
	if len(req.Command) == 0 || len(req.Command) > MaxSandboxLifecycleCommandArgs {
		return SandboxExecResult{}, fmt.Errorf("command must contain 1..%d arguments", MaxSandboxLifecycleCommandArgs)
	}
	for _, arg := range req.Command {
		if arg == "" || len([]byte(arg)) > MaxSandboxLifecycleArgBytes || strings.IndexByte(arg, 0) >= 0 {
			return SandboxExecResult{}, errors.New("command arguments must be non-empty and bounded")
		}
	}
	if req.WorkingDir != "" {
		if _, err := validateSandboxRelativePath(req.WorkingDir); err != nil {
			return SandboxExecResult{}, fmt.Errorf("working_dir: %w", err)
		}
	}
	maxOutput := req.MaxOutput
	if maxOutput == 0 {
		maxOutput = MaxSandboxLifecycleOutputBytes
	}
	if maxOutput < 1 || maxOutput > MaxSandboxLifecycleOutputBytes {
		return SandboxExecResult{}, fmt.Errorf("max_output_bytes must be in 1..%d", MaxSandboxLifecycleOutputBytes)
	}
	rec.operations++
	rec.session.OperationCount = rec.operations
	rec.session.Status = SandboxLifecycleRunning
	return SandboxExecResult{OperationID: fmt.Sprintf("op-%06d", rec.operations), SessionID: rec.session.SessionID,
		Status: SandboxLifecycleAccepted, MaxOutput: maxOutput}, nil
}

func (m *SandboxLifecycleManager) PutFile(req SandboxFileRequest, content []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(req.SandboxLifecycleAuth)
	if err != nil {
		return err
	}
	if rec.session.Status == SandboxLifecycleDestroyed {
		return errors.New("sandbox session is destroyed")
	}
	if rec.session.Status == SandboxLifecyclePaused {
		return errors.New("sandbox session is paused")
	}
	clean, err := validateSandboxRelativePath(req.Path)
	if err != nil {
		return err
	}
	if len(content) > MaxSandboxLifecycleFileBytes {
		return fmt.Errorf("file exceeds %d bytes", MaxSandboxLifecycleFileBytes)
	}
	prev, exists := rec.files[clean]
	if !exists && len(rec.files) >= MaxSandboxLifecycleFiles {
		return fmt.Errorf("sandbox file limit %d exceeded", MaxSandboxLifecycleFiles)
	}
	nextUsed := rec.session.UsedBytes - int64(len(prev)) + int64(len(content))
	if nextUsed > rec.session.MaxWorkspaceBytes {
		return fmt.Errorf("workspace quota %d bytes exceeded", rec.session.MaxWorkspaceBytes)
	}
	rec.files[clean] = append([]byte(nil), content...)
	rec.session.FileCount = len(rec.files)
	rec.session.UsedBytes = nextUsed
	return nil
}

func (m *SandboxLifecycleManager) ReadFile(req SandboxFileRequest) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(req.SandboxLifecycleAuth)
	if err != nil {
		return nil, err
	}
	if rec.session.Status == SandboxLifecycleDestroyed {
		return nil, errors.New("sandbox session is destroyed")
	}
	clean, err := validateSandboxRelativePath(req.Path)
	if err != nil {
		return nil, err
	}
	content, ok := rec.files[clean]
	if !ok {
		return nil, errors.New("sandbox file not found")
	}
	return append([]byte(nil), content...), nil
}

// AuthorizeEgress returns the normalized host only when it is explicitly allow-listed.
func (m *SandboxLifecycleManager) AuthorizeEgress(req SandboxEgressRequest) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(req.SandboxLifecycleAuth)
	if err != nil {
		return "", err
	}
	if rec.session.Status == SandboxLifecycleDestroyed {
		return "", errors.New("sandbox session is destroyed")
	}
	if !rec.session.AllowNetwork {
		return "", errors.New("sandbox network egress is disabled")
	}
	host, err := normalizeSandboxEgressHost(req.Host)
	if err != nil {
		return "", err
	}
	if _, ok := rec.egressHosts[host]; !ok {
		return "", fmt.Errorf("egress host %q is not allow-listed", host)
	}
	return host, nil
}

func (m *SandboxLifecycleManager) Snapshot(auth SandboxLifecycleAuth) (SandboxSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(auth)
	if err != nil {
		return SandboxSnapshot{}, err
	}
	if rec.session.Status == SandboxLifecycleDestroyed {
		return SandboxSnapshot{}, errors.New("sandbox session is destroyed")
	}
	keys := make([]string, 0, len(rec.files))
	for key := range rec.files {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, key := range keys {
		_, _ = h.Write([]byte(key))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(rec.files[key])
		_, _ = h.Write([]byte{0})
	}
	digest := h.Sum(nil)
	digestHex := hex.EncodeToString(digest)
	snapshotID := "snap-" + digestHex[:16]
	rec.session.LastSnapshotID = snapshotID
	return SandboxSnapshot{SnapshotID: snapshotID, SessionID: rec.session.SessionID, TenantID: rec.session.TenantID,
		DigestSHA256: digestHex, FileCount: len(keys)}, nil
}

func (m *SandboxLifecycleManager) Pause(auth SandboxLifecycleAuth) (SandboxLifecycleSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(auth)
	if err != nil {
		return SandboxLifecycleSession{}, err
	}
	if err := TransitionSandboxLifecycleState(rec.session.Status, SandboxLifecyclePaused); err != nil {
		return SandboxLifecycleSession{}, err
	}
	rec.session.Status = SandboxLifecyclePaused
	rec.operations++
	rec.session.OperationCount = rec.operations
	return rec.session, nil
}

func (m *SandboxLifecycleManager) Resume(auth SandboxLifecycleAuth) (SandboxLifecycleSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(auth)
	if err != nil {
		return SandboxLifecycleSession{}, err
	}
	if rec.session.Status != SandboxLifecyclePaused {
		return SandboxLifecycleSession{}, errors.New("only paused sandbox sessions can be resumed")
	}
	if err := TransitionSandboxLifecycleState(rec.session.Status, SandboxLifecycleRunning); err != nil {
		return SandboxLifecycleSession{}, err
	}
	rec.session.Status = SandboxLifecycleRunning
	rec.operations++
	rec.session.OperationCount = rec.operations
	return rec.session, nil
}

func (m *SandboxLifecycleManager) Destroy(auth SandboxLifecycleAuth) (SandboxLifecycleSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.authorizeLocked(auth)
	if err != nil {
		return SandboxLifecycleSession{}, err
	}
	rec.files = make(map[string][]byte)
	rec.egressHosts = make(map[string]struct{})
	rec.session.FileCount = 0
	rec.session.UsedBytes = 0
	rec.session.Status = SandboxLifecycleDestroyed
	return rec.session, nil
}

func (m *SandboxLifecycleManager) authorizeLocked(auth SandboxLifecycleAuth) (*sandboxLifecycleRecord, error) {
	if strings.TrimSpace(auth.SessionID) == "" || strings.TrimSpace(auth.TenantID) == "" || strings.TrimSpace(auth.CapabilityToken) == "" {
		return nil, errors.New("session_id, tenant_id and capability_token are required")
	}
	rec, ok := m.sessions[auth.SessionID]
	if !ok {
		return nil, errors.New("sandbox session not found")
	}
	if rec.session.TenantID != auth.TenantID {
		return nil, errors.New("cross-tenant sandbox access denied")
	}
	digest := sha256.Sum256([]byte(auth.CapabilityToken))
	if subtle.ConstantTimeCompare(digest[:], rec.tokenDigest[:]) != 1 {
		return nil, errors.New("invalid sandbox capability token")
	}
	return rec, nil
}

func validateSandboxLifecycleID(name, value string) error {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 || strings.ContainsAny(value, "/\\\x00") {
		return fmt.Errorf("%s must be a bounded identifier without path separators", name)
	}
	return nil
}

func validateSandboxRelativePath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" || strings.ContainsRune(raw, 0) {
		return "", errors.New("path is required")
	}
	normalized := strings.ReplaceAll(raw, "\\", "/")
	clean := path.Clean(normalized)
	if clean == "." || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(normalized, "//") {
		return "", errors.New("path must remain relative to the sandbox workspace")
	}
	return clean, nil
}

func normalizeSandboxEgressHost(raw string) (string, error) {
	host := strings.TrimSpace(strings.ToLower(raw))
	if host == "" || strings.ContainsAny(host, "/\\@*?#\x00") {
		return "", errors.New("egress host must be a hostname without URL paths, wildcards, or credentials")
	}
	if strings.Contains(host, "://") {
		return "", errors.New("egress allow-list accepts hostnames, not URLs")
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".local") || host == "localhost" {
		return "", errors.New("local or ambiguous egress host refused")
	}
	if strings.Contains(host, ":") {
		parsed, err := url.Parse("https://" + host)
		if err != nil || parsed.Hostname() == "" || parsed.Port() == "" {
			return "", errors.New("invalid egress host or port")
		}
		host = parsed.Host
	}
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	if ip := net.ParseIP(hostname); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()) {
		return "", errors.New("loopback, private, link-local, multicast, or unspecified egress host refused")
	}
	if strings.TrimSpace(hostname) == "" || strings.Contains(hostname, "..") {
		return "", errors.New("invalid egress hostname")
	}
	return host, nil
}
