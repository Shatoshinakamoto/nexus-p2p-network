/**
 * marketplaceCatalog.ts -- A10.3/A10.7: Client-side 20-service decentralized capability catalog
 * mirroring internal/gateway/service_marketplace.go with strict license labels, copyleft isolation
 * enforcement, and mandatory human consent gates (UNX-ETH-02).
 */

export type LicenseClass = "permissive" | "weak-copyleft" | "isolated-copyleft" | "clean-room-only";
export type SandboxBackend = "podman" | "docker" | "bwrap" | "qemu-microvm";

export interface MarketplaceService {
  id: string;
  label: string;
  category: string;
  referenceOpen: string;
  licenseClass: LicenseClass;
  isolatedWorkerOnly: boolean;
  requiresConsentGate: boolean;
  sandboxBackend: SandboxBackend;
}

export const A10_MARKETPLACE_SERVICES: readonly MarketplaceService[] = [
  { id: "static-deploy-preview", label: "Static deploy & preview", category: "deploy", referenceOpen: "Dokku/Kamal/Hugo/Astro", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "compose-app-host", label: "Compose app hosting", category: "deploy", referenceOpen: "CapRover/Coolify/OpenSandbox", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "rails-template", label: "Rails container template", category: "deploy", referenceOpen: "Ruby on Rails (MIT)", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "cloud-ide-workspace", label: "Cloud IDE workspace", category: "workspace", referenceOpen: "Sandpack/Monaco/OpenSandbox", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "tenant-db-backend", label: "Tenant database & auth", category: "data", referenceOpen: "Supabase core/PocketBase/Appwrite", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "parquet-analytics", label: "Parquet & SQL analytics", category: "data", referenceOpen: "DuckDB/Superset", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
  { id: "oauth-data-connectors", label: "OAuth data connectors", category: "data", referenceOpen: "Clean-room REST/OAuth", licenseClass: "clean-room-only", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
  { id: "knowledge-wiki-icm", label: "Knowledge wiki & ICM", category: "docs", referenceOpen: "BookStack/ICM folders", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
  { id: "collab-design-canvas", label: "Collaborative design canvas", category: "design", referenceOpen: "Penpot (MPL-2.0)/Excalidraw/diagrams.net", licenseClass: "weak-copyleft", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "template-media-editor", label: "Template media editor", category: "design", referenceOpen: "Fabric.js/Konva.js", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
  { id: "node-graph-media-worker", label: "Node-graph media worker", category: "media", referenceOpen: "ComfyUI (GPL-3.0 isolated)", licenseClass: "isolated-copyleft", isolatedWorkerOnly: true, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "web-scrape-extract", label: "Web scrape & extract", category: "research", referenceOpen: "Crawl4AI/nexus-sitelearn", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
  { id: "metasearch-adapter", label: "Metasearch adapter", category: "research", referenceOpen: "SearXNG (AGPL-3.0 isolated)/NXDB", licenseClass: "isolated-copyleft", isolatedWorkerOnly: true, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "parallel-research-flow", label: "Parallel research flow", category: "research", referenceOpen: "NEXUS Workflow Engine", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
  { id: "video-gen-worker", label: "Video generation worker", category: "media", referenceOpen: "Open weights + FFmpeg CLI", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "podman" },
  { id: "asr-transcript-editor", label: "ASR transcript editor", category: "media", referenceOpen: "Whisper/Faster-Whisper/WhisperX", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
  { id: "avatar-dubbing-worker", label: "Avatar & dubbing worker", category: "media", referenceOpen: "Kokoro-82M/SadTalker/MuseTalk", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: true, sandboxBackend: "podman" },
  { id: "kernel-security-lab", label: "Kernel security lab", category: "security", referenceOpen: "QEMU microVM + SARIF", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "qemu-microvm" },
  { id: "agent-computer-use", label: "Agent computer use", category: "agent", referenceOpen: "OpenSandbox/nexus-browse/bwrap", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
  { id: "llm-route-gateway", label: "LLM routing gateway", category: "inference", referenceOpen: "LiteLLM core (MIT)/nexus-router9", licenseClass: "permissive", isolatedWorkerOnly: false, requiresConsentGate: false, sandboxBackend: "bwrap" },
];

export function filterMarketplaceServices(category: string, query: string): MarketplaceService[] {
  const c = category.trim().toLowerCase();
  const q = query.trim().toLowerCase();
  return A10_MARKETPLACE_SERVICES.filter((s) => {
    if (c && c !== "all" && s.category !== c) return false;
    if (!q) return true;
    return (
      s.id.toLowerCase().includes(q) ||
      s.label.toLowerCase().includes(q) ||
      s.referenceOpen.toLowerCase().includes(q) ||
      s.category.toLowerCase().includes(q)
    );
  });
}

export function authorizeMarketplaceSelection(
  serviceId: string,
  isolatedWorker: boolean,
  consentApproved: boolean,
): { ok: true; service: MarketplaceService } | { ok: false; error: string } {
  const svc = A10_MARKETPLACE_SERVICES.find((s) => s.id === serviceId);
  if (!svc) return { ok: false, error: "Unknown marketplace service." };
  if (svc.isolatedWorkerOnly && !isolatedWorker) {
    return { ok: false, error: "Copyleft service requires an isolated worker boundary." };
  }
  if (svc.requiresConsentGate && !consentApproved) {
    return { ok: false, error: "Avatar/dubbing service requires explicit human consent approval." };
  }
  return { ok: true, service: svc };
}
