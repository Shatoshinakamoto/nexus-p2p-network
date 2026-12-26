// deploy_preview.go - A10.4: Vercel/Render/Sites-like immutable build artifact & authenticated
// relay preview deployment contract. Never binds an inbound listener or exposes raw peer host ports;
// preview routes must pass AuthorizeWebviewPreview and carry SHA-256 artifact digests + rollback pointers
// (CWE-20, CWE-284, CWE-345, CWE-798, CWE-918; NIST CM-7/SC-7/SI-7).
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

const (
	DeployPreviewSchema = "nexus-deploy-preview/v1"
	maxDeployReleases   = 5000
	maxDeployPerTenant  = 200
	// declaredGates is what every record says about the scan fields: the publisher set them, nobody here looked.
	declaredGates      = "declared by the publisher, not checked by this gateway"
	maxDeployArtifactB = int64(2 << 30) // 2 GiB cap per static/app bundle
)

var (
	deployIDRe     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	deployDigestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// DeployArtifactSpec describes an immutable build output ready to serve through an approved relay.
type DeployArtifactSpec struct {
	Schema         string `json:"schema"`
	DeploymentID   string `json:"deployment_id"`
	ProjectID      string `json:"project_id"`
	TenantID       string `json:"tenant_id"`
	ProviderID     string `json:"provider_id"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	ArtifactBytes  int64  `json:"artifact_bytes"`
	RelayBaseURL   string `json:"relay_base_url"`
	HealthPath     string `json:"health_path"`
	SecretScanOK   bool   `json:"secret_scan_ok"`
	LicenseGateOK  bool   `json:"license_gate_ok"`
}

// Validate enforces immutable digest, SSRF-safe public relay URL, and secret/license scan gates.
func (d DeployArtifactSpec) Validate() error {
	if d.Schema != DeployPreviewSchema {
		return errors.New("bad_schema: expected nexus-deploy-preview/v1")
	}
	for k, v := range map[string]string{
		"deployment_id": d.DeploymentID,
		"project_id":    d.ProjectID,
		"tenant_id":     d.TenantID,
		"provider_id":   d.ProviderID,
	} {
		if !deployIDRe.MatchString(v) {
			return fmt.Errorf("invalid %s", k)
		}
	}
	if !deployDigestRe.MatchString(strings.ToLower(d.ArtifactSHA256)) {
		return errors.New("artifact_sha256 must be 64 hex chars")
	}
	if d.ArtifactBytes < 1 || d.ArtifactBytes > maxDeployArtifactB {
		return errors.New("artifact_bytes out of bounds (1..2GiB)")
	}
	if !isPublicProviderURL(d.RelayBaseURL, false) {
		return errors.New("relay_base_url must be a public https:// URL with no userinfo, query, or fragment")
	}
	if !strings.HasPrefix(d.HealthPath, "/") || strings.Contains(d.HealthPath, "..") || strings.ContainsAny(d.HealthPath, "?# \r\n\t") {
		return errors.New("health_path must be a clean relative path starting with '/'")
	}
	if !d.SecretScanOK {
		return errors.New("secret scan must pass before publishing a preview deployment")
	}
	if !d.LicenseGateOK {
		return errors.New("license gate must pass before publishing a preview deployment")
	}
	return nil
}

// DeployPreviewRecord holds an immutable release and its authenticated relay preview URL.
type DeployPreviewRecord struct {
	Spec         DeployArtifactSpec `json:"spec"`
	PreviewURL   string             `json:"preview_url"`
	PreviousID   string             `json:"previous_id,omitempty"`
	Active       bool               `json:"active"`
	RecordDigest string             `json:"record_digest"`
	Gates        string             `json:"gates"` // what secret_scan_ok and license_gate_ok are worth
}

// DeployPreviewRegistry manages tenant-scoped immutable preview releases with instant rollback.
type DeployPreviewRegistry struct {
	mu      sync.Mutex
	byID    map[string]*DeployPreviewRecord // tenant_id + "/" + deployment_id: ids of others are neither blocked nor revealed
	current map[string]string               // tenant_id + ":" + project_id -> active deployment_id
}

func NewDeployPreviewRegistry() *DeployPreviewRegistry {
	return &DeployPreviewRegistry{
		byID:    make(map[string]*DeployPreviewRecord),
		current: make(map[string]string),
	}
}

func (r *DeployPreviewRegistry) Publish(spec DeployArtifactSpec) (DeployPreviewRecord, error) {
	if err := spec.Validate(); err != nil {
		return DeployPreviewRecord{}, err
	}
	spec.ArtifactSHA256 = strings.ToLower(spec.ArtifactSHA256)
	base := strings.TrimRight(spec.RelayBaseURL, "/")
	previewURL := base + "/preview/" + spec.TenantID + "/" + spec.DeploymentID + "/"
	// Re-check through the shared webview authorization boundary (token placeholder is caller-supplied at request time).
	if err := AuthorizeWebviewPreview(WebviewPreviewRequest{
		TenantID:        spec.TenantID,
		SessionTenantID: spec.TenantID,
		CapabilityToken: "publish-time-check",
		TargetURL:       previewURL,
	}); err != nil {
		return DeployPreviewRecord{}, fmt.Errorf("preview URL refused: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := spec.TenantID + "/" + spec.DeploymentID
	if _, dup := r.byID[key]; dup {
		return DeployPreviewRecord{}, errors.New("immutable deployment_id already exists")
	}
	if len(r.byID) >= maxDeployReleases {
		return DeployPreviewRecord{}, errors.New("deploy preview registry full")
	}
	held := 0
	for _, rec := range r.byID {
		if rec.Spec.TenantID == spec.TenantID {
			held++
		}
	}
	if held >= maxDeployPerTenant { // SECURITY: one key cannot fill the table for everybody (CWE-770)
		return DeployPreviewRecord{}, errors.New("this API key has too many previews")
	}
	projKey := spec.TenantID + ":" + spec.ProjectID
	prevID := r.current[projKey]
	if prevID != "" {
		if prev := r.byID[spec.TenantID+"/"+prevID]; prev != nil {
			prev.Active = false
		}
	}
	sum := sha256.Sum256([]byte(spec.DeploymentID + "|" + spec.ArtifactSHA256 + "|" + prevID + "|" + previewURL))
	rec := &DeployPreviewRecord{
		Spec:         spec,
		PreviewURL:   previewURL,
		PreviousID:   prevID,
		Active:       true,
		RecordDigest: hex.EncodeToString(sum[:]),
		Gates:        declaredGates,
	}
	r.byID[key] = rec
	r.current[projKey] = spec.DeploymentID
	return *rec, nil
}

// Rollback restores a tenant's previous immutable deployment without cross-tenant access.
func (r *DeployPreviewRegistry) Rollback(tenantID, projectID, targetDeploymentID string) (DeployPreviewRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	target, ok := r.byID[tenantID+"/"+targetDeploymentID]
	if !ok {
		return DeployPreviewRecord{}, errors.New("deployment not found")
	}
	if target.Spec.ProjectID != projectID {
		return DeployPreviewRecord{}, errors.New("cross-project rollback refused")
	}
	projKey := tenantID + ":" + projectID
	if curID := r.current[projKey]; curID != "" {
		if cur := r.byID[tenantID+"/"+curID]; cur != nil {
			cur.Active = false
		}
	}
	target.Active = true
	r.current[projKey] = targetDeploymentID
	return *target, nil
}
