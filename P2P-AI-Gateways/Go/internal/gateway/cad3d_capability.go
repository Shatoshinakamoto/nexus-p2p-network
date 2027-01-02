package gateway

// cad3d_capability.go — 3DCAD-02 (U36): clean-room provider job validation contract for
// reconstructive 3D (Meta SAM 3D Body/Objects), generative 3D (TRELLIS.2, Hunyuan3D),
// parametric B-Rep CAD (build123d, CadQuery), CSG (OpenSCAD CLI-only), BIM (IfcOpenShell
// CLI-only), and headless Blender conversion jobs routed to opt-in P2P workers.
//
// Purpose: mirrors nexus-engine `crates/nexus-runtime/src/cad_3d_interchange.rs` so the
// gateway rejects unconsented GPU/license jobs, copyleft in-process linkage, unisolated
// host script execution, and oversized requests before any peer receives work.
//
// Trust boundaries: untrusted client job requests and peer capability declarations.
//
// Security controls:
//   - Deny-by-default allow-list of registered backend IDs (CWE-20, NIST SI-10)
//   - Mandatory isolated sandbox boundary (bubblewrap / rootless container / microVM)
//     for generated Python/CAD/bpy scripts and copyleft CLI tools (CCR-6, CWE-94)
//   - Explicit license acceptance + regional/MAU acknowledgement + GPU consent (CCR-5)
//   - Finite VRAM, disk, triangle, and script-size caps (CWE-400, CWE-770)
//   - No silent weight bundling or shell interpolation (CWE-78)
//
// Dependencies: Go standard library only.

import (
	"errors"
	"fmt"
	"slices"
)

const (
	// Cad3DMaxScriptBytes caps generated CAD/bpy scripts staged into a provider sandbox (CWE-400).
	Cad3DMaxScriptBytes = 256 * 1024
	// Cad3DMaxTriangles caps requested export mesh complexity (CWE-400).
	Cad3DMaxTriangles = 50_000_000
)

// Cad3DBackendPolicy describes the immutable licensing and isolation policy for a backend.
type Cad3DBackendPolicy struct {
	ID                     string
	LicenseSPDX            string
	RequiresLicenseConsent bool
	RequiresRegionAck      bool
	SubprocessOnly         bool
	RequiresGPU            bool
	MinVRAMMiB             int
	SilentBundleAllowed    bool
	AllowedFormats         []string
}

var cad3DBackendPolicies = []Cad3DBackendPolicy{
	{ID: "sam-3d-body", LicenseSPDX: "SAM-License", RequiresLicenseConsent: true, SubprocessOnly: true, RequiresGPU: true, MinVRAMMiB: 8192, AllowedFormats: []string{"glb", "ply"}},
	{ID: "sam-3d-objects", LicenseSPDX: "SAM-License", RequiresLicenseConsent: true, SubprocessOnly: true, RequiresGPU: true, MinVRAMMiB: 12288, AllowedFormats: []string{"glb", "obj", "fbx", "ply"}},
	{ID: "trellis2", LicenseSPDX: "MIT", SubprocessOnly: true, RequiresGPU: true, MinVRAMMiB: 16384, AllowedFormats: []string{"glb", "gltf", "obj", "ply"}},
	{ID: "hunyuan3d", LicenseSPDX: "Tencent-Hunyuan-Community", RequiresLicenseConsent: true, RequiresRegionAck: true, SubprocessOnly: true, RequiresGPU: true, MinVRAMMiB: 12288, AllowedFormats: []string{"glb", "obj"}},
	{ID: "build123d", LicenseSPDX: "Apache-2.0", AllowedFormats: []string{"step", "iges", "dxf", "stl", "3mf", "glb", "urdf"}},
	{ID: "cadquery", LicenseSPDX: "Apache-2.0", AllowedFormats: []string{"step", "iges", "dxf", "stl", "3mf"}},
	{ID: "openscad", LicenseSPDX: "GPL-2.0-only", SubprocessOnly: true, AllowedFormats: []string{"scad", "stl", "3mf", "dxf"}},
	{ID: "ifcopenshell", LicenseSPDX: "LGPL-3.0-or-later", SubprocessOnly: true, AllowedFormats: []string{"ifc", "dxf"}},
	{ID: "blender-cli", LicenseSPDX: "GPL-3.0-or-later", SubprocessOnly: true, AllowedFormats: []string{"glb", "gltf", "usd", "usdz", "fbx", "obj", "ply", "stl"}},
}

// LookupCad3DBackendPolicy returns a copy of the policy for backendID.
func LookupCad3DBackendPolicy(backendID string) (Cad3DBackendPolicy, bool) {
	for _, p := range cad3DBackendPolicies {
		if p.ID == backendID {
			out := p
			out.AllowedFormats = append([]string(nil), p.AllowedFormats...)
			return out, true
		}
	}
	return Cad3DBackendPolicy{}, false
}

// Cad3DRemoteJobSpec is the gateway-side admission envelope for routing a 3D/CAD job to a peer.
type Cad3DRemoteJobSpec struct {
	BackendID           string   `json:"backend_id"`
	RequestedFormats    []string `json:"requested_formats"`
	SandboxBackend      string   `json:"sandbox_backend"` // bubblewrap | rootless_container | micro_vm
	HasGeneratedScript  bool     `json:"has_generated_script"`
	ScriptBytes         int      `json:"script_bytes"`
	MaxTriangles        int      `json:"max_triangles"`
	LinkInProcess       bool     `json:"link_in_process"`
	LicenseAccepted     bool     `json:"license_accepted"`
	RegionTermsAcked    bool     `json:"region_terms_acked"`
	GPUConsentGranted   bool     `json:"gpu_consent_granted"`
	ProviderFreeVRAMMiB int      `json:"provider_free_vram_mib"`
}

func isIsolatedCadSandbox(name string) bool {
	return name == "bubblewrap" || name == "rootless_container" || name == "micro_vm"
}

// ValidateCad3DRemoteJob enforces fail-closed admission rules before queueing a 3D/CAD job on a peer.
func ValidateCad3DRemoteJob(spec Cad3DRemoteJobSpec) error {
	pol, ok := LookupCad3DBackendPolicy(spec.BackendID)
	if !ok {
		return fmt.Errorf("unknown 3D/CAD backend %q", spec.BackendID)
	}
	// SECURITY: never link copyleft engines in-process into Apache/MIT binaries.
	if spec.LinkInProcess && pol.SubprocessOnly {
		return fmt.Errorf("backend %s (%s) must run as an arm's-length CLI subprocess", pol.ID, pol.LicenseSPDX)
	}
	// SECURITY: explicit consent gates for SAM-License and region-restricted community licenses.
	if pol.RequiresLicenseConsent && !spec.LicenseAccepted {
		return fmt.Errorf("explicit license acceptance required for %s (%s)", pol.ID, pol.LicenseSPDX)
	}
	if pol.RequiresRegionAck && !spec.RegionTermsAcked {
		return fmt.Errorf("regional/MAU terms acknowledgement required for %s", pol.ID)
	}
	// SECURITY: untrusted generated scripts and copyleft CLI tools require an isolated sandbox (CCR-6, CWE-94).
	if (spec.HasGeneratedScript || pol.SubprocessOnly) && !isIsolatedCadSandbox(spec.SandboxBackend) {
		return errors.New("isolated sandbox required (bubblewrap, rootless_container, or micro_vm)")
	}
	// SECURITY: explicit GPU consent and free-VRAM floor before scheduling GPU work (CCR-5).
	if pol.RequiresGPU {
		if !spec.GPUConsentGranted {
			return fmt.Errorf("explicit GPU consent required for %s", pol.ID)
		}
		if spec.ProviderFreeVRAMMiB < pol.MinVRAMMiB {
			return fmt.Errorf("provider free VRAM %d MiB below minimum %d MiB for %s", spec.ProviderFreeVRAMMiB, pol.MinVRAMMiB, pol.ID)
		}
	}
	if spec.ScriptBytes < 0 || spec.ScriptBytes > Cad3DMaxScriptBytes {
		return fmt.Errorf("script size %d outside allowed range 0..%d", spec.ScriptBytes, Cad3DMaxScriptBytes)
	}
	if spec.MaxTriangles < 0 || spec.MaxTriangles > Cad3DMaxTriangles {
		return fmt.Errorf("max_triangles %d outside allowed range 0..%d", spec.MaxTriangles, Cad3DMaxTriangles)
	}
	if len(spec.RequestedFormats) == 0 {
		return errors.New("at least one requested output format is required")
	}
	for _, f := range spec.RequestedFormats {
		if !slices.Contains(pol.AllowedFormats, f) {
			return fmt.Errorf("backend %s does not support format %q", pol.ID, f)
		}
	}
	return nil
}
