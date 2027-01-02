/**
 * lib/licence.ts -- static licence registry mirror + flow-block builder (ADR-046/047, brainstorm page 12).
 *
 * Purpose: let the web UI produce the gateway-enforced `licence` block (checkbox producer). The Go gateway
 * is the ENFORCER (fail-closed, narrow-only, NIST AC-3/AC-6/CM-7); this module only builds the block.
 *
 * Trust boundary: compiled-in constant data rendered in the browser. No user-supplied id is ever accepted
 * as a licence id; selectable ids come only from this mirror (CWE-20). The produced JSON is a constraint
 * the gateway re-validates against its authoritative registry.
 * Security:
 *   - CWE-863 / NIST AC-3: producer only, never grants access.
 *   - NIST CM-7: only known registry ids/flags/uses are selectable.
 *   - No dependency added (pure data/helpers).
 * The CI sync-check `scripts/licence_mirror_sync_check.py` (wired into the CI `scripts` job) diffs these ids/flags against P2P-AI-Gateways/Go/internal/licence/licence.go; `scripts/test_licence_mirror_sync_check.py` covers drift cases.
 *
 * Mirror rule: ids/SPDX/flags MUST match P2P-AI-Gateways/Go/internal/licence/licence.go and
 * P2P-AI-Desktop/app/src/licence.ts exactly (17 registry ids + the unknown sentinel). Do not add ids here
 * without adding them to the Go registry and the resolver first.
 */

export type LicenceInfo = { id: string; spdx: string; flags: string[]; plain: string; sentinel?: boolean };

export const LICENCES: readonly LicenceInfo[] = [
  { id: "apache-2.0", spdx: "Apache-2.0", flags: ["permissive", "commercial-allowed", "attribution"], plain: "Permissive. Commercial use allowed. Keep notices." },
  { id: "mit", spdx: "MIT", flags: ["permissive", "commercial-allowed", "attribution"], plain: "Permissive. Commercial use allowed. Keep the licence notice." },
  { id: "bsd-3-clause", spdx: "BSD-3-Clause", flags: ["permissive", "commercial-allowed", "attribution"], plain: "Permissive. Commercial use allowed. Keep notices." },
  { id: "cc0-1.0", spdx: "CC0-1.0", flags: ["permissive", "commercial-allowed"], plain: "Public-domain dedication. No attribution required (giving credit is still good practice)." },
  { id: "cc-by-4.0", spdx: "CC-BY-4.0", flags: ["permissive", "commercial-allowed", "attribution"], plain: "Creative Commons attribution. Commercial use allowed with credit." },
  { id: "cc-by-sa-4.0", spdx: "CC-BY-SA-4.0", flags: ["commercial-allowed", "attribution", "share-alike"], plain: "Attribution + share-alike. Commercial use allowed; derivatives share alike." },
  { id: "cc-by-nc-4.0", spdx: "CC-BY-NC-4.0", flags: ["non-commercial", "attribution"], plain: "Non-commercial only. Not for commercial use." },
  { id: "cc-by-nc-sa-4.0", spdx: "CC-BY-NC-SA-4.0", flags: ["non-commercial", "attribution", "share-alike"], plain: "Non-commercial + share-alike. Not for commercial use." },
  { id: "creativeml-openrail-m", spdx: "LicenseRef-CreativeML-OpenRAIL-M", flags: ["commercial-allowed", "use-restrictions", "rail"], plain: "Responsible-AI licence. Commercial use allowed but use restrictions apply; pass restrictions on." },
  { id: "openrail++", spdx: "LicenseRef-OpenRAIL++", flags: ["commercial-allowed", "use-restrictions", "rail"], plain: "Responsible-AI licence. Commercial use allowed but use restrictions apply; pass restrictions on." },
  { id: "llama3.2", spdx: "LicenseRef-Llama-3.2-Community", flags: ["use-restrictions", "attribution", "output-naming"], plain: "Model-specific terms. Use allowed with attribution and use restrictions (weights). Commercial: conditional per terms." },
  { id: "gemma", spdx: "LicenseRef-Gemma-Terms", flags: ["use-restrictions", "attribution", "host-is-distribution", "distill-derivative"], plain: "Model-specific terms. Use allowed with attribution and use restrictions (weights). Commercial: conditional per terms." },
  { id: "flux-1-dev-non-commercial-license", spdx: "LicenseRef-FLUX.1-dev-NC", flags: ["non-commercial", "use-restrictions"], plain: "Non-commercial model licence. Not for commercial use." },
  { id: "agpl-3.0", spdx: "AGPL-3.0-or-later", flags: ["copyleft", "share-alike", "attribution"], plain: "Network copyleft. Network service derivatives must offer source under AGPL." },
  { id: "gpl-3.0", spdx: "GPL-3.0-or-later", flags: ["copyleft", "share-alike", "attribution"], plain: "Strong copyleft. Commercial use allowed, but distributed derivatives must stay GPL." },
  { id: "lgpl-3.0", spdx: "LGPL-3.0-or-later", flags: ["copyleft", "attribution"], plain: "Weaker copyleft: linking allowed; modified library stays LGPL. Commercial: yes (copyleft obligations)." },
  { id: "llama3.1", spdx: "LicenseRef-Llama-3.1-Community", flags: ["use-restrictions", "attribution", "output-naming"], plain: "Meta Llama 3.1 Community Licence: use allowed with attribution and an acceptable-use policy; over 700M monthly users needs Meta's permission. Commercial: conditional per terms." },
  { id: "llama3.3", spdx: "LicenseRef-Llama-3.3-Community", flags: ["use-restrictions", "attribution", "output-naming"], plain: "Meta Llama 3.3 Community Licence: use allowed with attribution and an acceptable-use policy; over 700M monthly users needs Meta's permission. Commercial: conditional per terms." },
  { id: "llama4", spdx: "LicenseRef-Llama-4-Community", flags: ["use-restrictions", "attribution", "output-naming"], plain: "Meta Llama 4 Community Licence: use allowed with attribution and an acceptable-use policy; over 700M monthly users needs Meta's permission. Commercial: conditional per terms." },
  { id: "qwen", spdx: "LicenseRef-Qwen-License", flags: ["use-restrictions", "attribution", "output-naming"], plain: "Qwen Licence Agreement (Alibaba Cloud): use allowed with \"Built with Qwen\" attribution; over 100M monthly users needs a licence. Commercial: conditional per terms." },
  { id: "qwen-research", spdx: "LicenseRef-Qwen-Research-License", flags: ["non-commercial", "use-restrictions", "attribution", "output-naming"], plain: "Qwen Research Licence: research and evaluation only. Commercial: no." },
  { id: "stabilityai-ai-community", spdx: "LicenseRef-Stability-AI-Community", flags: ["use-restrictions", "attribution"], plain: "Stability AI Community Licence: free for research, non-commercial and commercial use under US$1M yearly revenue (registration needed); acceptable-use policy. Commercial: conditional per terms." },
  { id: "deepseek", spdx: "LicenseRef-DeepSeek-License", flags: ["commercial-allowed", "use-restrictions", "rail", "attribution"], plain: "DeepSeek Licence Agreement: OpenRAIL-style; commercial use allowed, use restrictions must be passed on. Commercial: yes (with use restrictions)." },
  { id: "mrl", spdx: "LicenseRef-Mistral-Research-License", flags: ["non-commercial", "use-restrictions"], plain: "Mistral AI Research Licence: personal, scientific or academic research only. Commercial: no." },
  { id: "mnpl-0.1", spdx: "LicenseRef-MNPL-0.1", flags: ["non-commercial", "no-host"], plain: "Mistral AI Non-Production Licence (MNPL-0.1): non-production use only, and never as a hosted service even free of charge, so a shared network refuses it. Commercial: no." },
  { id: "ltx-2-community", spdx: "LicenseRef-LTX-2-Community", flags: ["use-restrictions", "rail", "attribution", "share-alike", "host-is-distribution", "distill-derivative"], plain: "LTX-2 Community Licence: Free for organisations below USD 10,000,000 annual revenue; above that Lightricks asks for a paid licence. Fine-tunes and other derivatives only under the same licence and its use restrictions." },
  { id: "ltx-2x-community", spdx: "LicenseRef-LTX-2.x-Community", flags: ["use-restrictions", "rail", "attribution", "share-alike", "host-is-distribution", "distill-derivative"], plain: "LTX-2.x Community Licence: Free for organisations below USD 10,000,000 annual revenue; above that a paid licence, except for non-commercial purposes. Derivatives, including models trained on its outputs, only under the same licence and its use restrictions." },
  { id: "unknown", spdx: "NOASSERTION", flags: ["unknown"], plain: "Unresolved. Fail closed until the operator confirms the licence.", sentinel: true },
] as const;

export const LICENCE_FLAGS = ["permissive", "commercial-allowed", "non-commercial", "attribution", "copyleft", "share-alike", "use-restrictions", "rail", "unknown", "no-host", "host-is-distribution", "distill-derivative", "output-naming"] as const;
export const LICENCE_USES = ["train", "redistribute", "copy-outputs"] as const;
export type UnknownPolicy = "ask" | "stop" | "allow-this-request";

export type LicenceBlock = {
  required?: string[];
  accepted?: string[];
  unknown: UnknownPolicy;
  deny_use?: string[];
  on_unresolved: UnknownPolicy;
};

export function buildLicenceBlock(sel: { required: string[]; accepted: string[]; unknown: UnknownPolicy; denyUse: string[]; onUnresolved: UnknownPolicy }): LicenceBlock {
  const uniq = (xs: string[]) => Array.from(new Set(xs));
  const out: LicenceBlock = { unknown: sel.unknown, on_unresolved: sel.onUnresolved };
  if (sel.required.length) out.required = uniq(sel.required);
  if (sel.accepted.length) out.accepted = uniq(sel.accepted);
  if (sel.denyUse.length) out.deny_use = uniq(sel.denyUse);
  return out;
}

export function formatLicenceBlock(block: LicenceBlock): string {
  return JSON.stringify(block, null, 2);
}
