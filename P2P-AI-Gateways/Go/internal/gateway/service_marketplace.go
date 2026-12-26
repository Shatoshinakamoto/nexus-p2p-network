// service_marketplace.go - A10.1/A10.7: Clean-room 20-service decentralized capability catalog
// with explicit license policy, process-isolation requirements (AGPL/GPL isolated worker only),
// and mandatory human consent gates (voice/avatar synthesis). Never vendors proprietary code.
package gateway

import "errors"

// MarketplaceServiceEntry declares one provider-neutral A-10 service primitive.
type MarketplaceServiceEntry struct {
	ID                  string `json:"id"`
	Category            string `json:"category"`
	ReferenceOpen       string `json:"reference_open"`
	LicenseClass        string `json:"license_class"` // permissive | weak-copyleft | isolated-copyleft | clean-room-only
	IsolatedWorkerOnly  bool   `json:"isolated_worker_only"`
	RequiresConsentGate bool   `json:"requires_consent_gate"`
	SandboxBackend      string `json:"sandbox_backend"`
}

var a10MarketplaceCatalog = []MarketplaceServiceEntry{
	{ID: "static-deploy-preview", Category: "deploy", ReferenceOpen: "Dokku/Kamal/Hugo/Astro", LicenseClass: "permissive", SandboxBackend: SandboxBackendPodman},
	{ID: "compose-app-host", Category: "deploy", ReferenceOpen: "CapRover/Coolify/OpenSandbox", LicenseClass: "permissive", SandboxBackend: SandboxBackendPodman},
	{ID: "rails-template", Category: "deploy", ReferenceOpen: "Ruby on Rails (MIT)", LicenseClass: "permissive", SandboxBackend: SandboxBackendPodman},
	{ID: "cloud-ide-workspace", Category: "workspace", ReferenceOpen: "Sandpack/Monaco/OpenSandbox", LicenseClass: "permissive", SandboxBackend: SandboxBackendPodman},
	{ID: "tenant-db-backend", Category: "data", ReferenceOpen: "Supabase core/PocketBase/Appwrite", LicenseClass: "permissive", SandboxBackend: SandboxBackendPodman},
	{ID: "parquet-analytics", Category: "data", ReferenceOpen: "DuckDB/Superset", LicenseClass: "permissive", SandboxBackend: SandboxBackendBubblewrap},
	{ID: "oauth-data-connectors", Category: "data", ReferenceOpen: "Clean-room REST/OAuth", LicenseClass: "clean-room-only", SandboxBackend: SandboxBackendBubblewrap},
	{ID: "knowledge-wiki-icm", Category: "docs", ReferenceOpen: "BookStack/ICM folders", LicenseClass: "permissive", SandboxBackend: SandboxBackendBubblewrap},
	{ID: "collab-design-canvas", Category: "design", ReferenceOpen: "Penpot (MPL-2.0)/Excalidraw/diagrams.net", LicenseClass: "weak-copyleft", SandboxBackend: SandboxBackendPodman},
	{ID: "template-media-editor", Category: "design", ReferenceOpen: "Fabric.js/Konva.js", LicenseClass: "permissive", SandboxBackend: SandboxBackendBubblewrap},
	{ID: "node-graph-media-worker", Category: "media", ReferenceOpen: "ComfyUI (GPL-3.0 isolated)", LicenseClass: "isolated-copyleft", IsolatedWorkerOnly: true, SandboxBackend: SandboxBackendPodman},
	{ID: "web-scrape-extract", Category: "research", ReferenceOpen: "Crawl4AI/nexus-sitelearn", LicenseClass: "permissive", SandboxBackend: SandboxBackendBubblewrap},
	{ID: "metasearch-adapter", Category: "research", ReferenceOpen: "SearXNG (AGPL-3.0 isolated)/NXDB", LicenseClass: "isolated-copyleft", IsolatedWorkerOnly: true, SandboxBackend: SandboxBackendPodman},
	{ID: "parallel-research-flow", Category: "research", ReferenceOpen: "NEXUS Workflow Engine", LicenseClass: "permissive", SandboxBackend: SandboxBackendBubblewrap},
	{ID: "video-gen-worker", Category: "media", ReferenceOpen: "Open weights + FFmpeg CLI", LicenseClass: "permissive", SandboxBackend: SandboxBackendPodman},
	{ID: "asr-transcript-editor", Category: "media", ReferenceOpen: "Whisper/Faster-Whisper/WhisperX", LicenseClass: "permissive", SandboxBackend: SandboxBackendBubblewrap},
	{ID: "avatar-dubbing-worker", Category: "media", ReferenceOpen: "Kokoro-82M/SadTalker/MuseTalk", LicenseClass: "permissive", RequiresConsentGate: true, SandboxBackend: SandboxBackendPodman},
	{ID: "kernel-security-lab", Category: "security", ReferenceOpen: "QEMU microVM + SARIF", LicenseClass: "permissive", SandboxBackend: SandboxBackendQemuMicro},
	{ID: "agent-computer-use", Category: "agent", ReferenceOpen: "OpenSandbox/nexus-browse/bwrap", LicenseClass: "permissive", SandboxBackend: SandboxBackendBubblewrap},
	{ID: "llm-route-gateway", Category: "inference", ReferenceOpen: "LiteLLM core (MIT)/nexus-router9", LicenseClass: "permissive", SandboxBackend: SandboxBackendBubblewrap},
}

// ListMarketplaceCatalog returns a defensive copy of the 20 verified A-10 service primitives.
func ListMarketplaceCatalog() []MarketplaceServiceEntry {
	out := make([]MarketplaceServiceEntry, len(a10MarketplaceCatalog))
	copy(out, a10MarketplaceCatalog)
	return out
}

// AuthorizeMarketplaceDispatch verifies isolation and consent requirements before scheduling a service.
func AuthorizeMarketplaceDispatch(serviceID string, isolatedWorker bool, consentApproved bool) (MarketplaceServiceEntry, error) {
	for _, e := range a10MarketplaceCatalog {
		if e.ID != serviceID {
			continue
		}
		if e.IsolatedWorkerOnly && !isolatedWorker {
			return MarketplaceServiceEntry{}, errors.New("copyleft service requires isolated worker boundary")
		}
		if e.RequiresConsentGate && !consentApproved {
			return MarketplaceServiceEntry{}, errors.New("avatar/voice cloning service requires explicit consent approval")
		}
		return e, nil
	}
	return MarketplaceServiceEntry{}, errors.New("unknown marketplace service_id")
}
