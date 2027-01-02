/**
 * licence.ts -- the P2P-AI licence registry mirror for the desktop UI (ADR-046/047, brainstorm page 12).
 *
 * Purpose: drive the checkbox-style licence acceptance panel. Each entry is one of the 17
 * registry ids with its plain-language meaning, so a person can choose by property ("can I use
 * this commercially?") rather than by reading a legal document.
 *
 * Trust boundary: this is static, compiled-in data (not fetched, not user-supplied). It is a
 * MIRROR of the authoritative registry in
 * `P2P-AI-Gateways/Go/internal/licence/licence.go` and the CLI mirror in
 * `P2P-AI-Clients/Go/cmd/p2pai/main.go` (`licenceInfoMirror`). The gateway is the enforcer;
 * this file only helps a human produce the `licence` block.
 *
 * Security:
 *   - NIST CM-6 / SSDF PW.5: the ids/flags must stay in lockstep with the gateway registry;
 *     the Go registry tests (`internal/licence`) and the CLI mirror are the authoritative check.
 *     the CI sync-check `scripts/licence_mirror_sync_check.py` (wired into the CI `scripts` job) diffs these ids/flags against the Go registry; `scripts/test_licence_mirror_sync_check.py` covers drift cases.
 *   - CWE-863 / NIST AC-3: the panel PRODUCES a constraint; it never grants access. The gateway
 *     re-validates and enforces the block (fail-closed, narrow-only).
 *   - No dependency added (pure constant data).
 */

export interface LicenceInfo {
  id: string;
  spdx: string;
  /** Registry flags (the properties the gate reasons about). */
  flags: string[];
  /** One short, plain sentence shown next to the checkbox. */
  plain: string;
  /** True for the sentinel "unknown" row (handled separately, not a selectable licence). */
  sentinel?: boolean;
}

/** The 25 registry licences + the "unknown" sentinel, in stable display order.
 *  SECURITY: keep ids/flags identical to internal/licence/licence.go (SSDF PW.5). */
export const LICENCES: readonly LicenceInfo[] = [
  // SECURITY: ids/spdx/flags are a verbatim mirror of internal/licence/licence.go (SSDF PW.5).
  // Plain text is explanatory only; the gateway decides by flags/id, never by this text.
  { id: "apache-2.0", spdx: "Apache-2.0", flags: ["permissive", "commercial-allowed", "attribution"], plain: "Use, modify, copy, redistribute freely; keep the notice. Commercial: yes." },
  { id: "mit", spdx: "MIT", flags: ["permissive", "commercial-allowed", "attribution"], plain: "Do almost anything; keep the copyright notice. Commercial: yes." },
  { id: "bsd-3-clause", spdx: "BSD-3-Clause", flags: ["permissive", "commercial-allowed", "attribution"], plain: "Use and redistribute freely; keep the notice; no endorsement. Commercial: yes." },
  { id: "cc0-1.0", spdx: "CC0-1.0", flags: ["permissive", "commercial-allowed"], plain: "Public-domain dedication; no attribution required. Commercial: yes." },
  { id: "cc-by-4.0", spdx: "CC-BY-4.0", flags: ["permissive", "commercial-allowed", "attribution"], plain: "Share and adapt with credit to the creator. Commercial: yes." },
  { id: "cc-by-sa-4.0", spdx: "CC-BY-SA-4.0", flags: ["commercial-allowed", "attribution", "share-alike"], plain: "Share/adapt with credit; adaptations must use the same licence. Commercial: yes (share-alike)." },
  { id: "cc-by-nc-4.0", spdx: "CC-BY-NC-4.0", flags: ["non-commercial", "attribution"], plain: "Share with attribution; no commercial use. Commercial: no." },
  { id: "cc-by-nc-sa-4.0", spdx: "CC-BY-NC-SA-4.0", flags: ["non-commercial", "attribution", "share-alike"], plain: "Share with attribution, same licence, no commercial use. Commercial: no." },
  { id: "creativeml-openrail-m", spdx: "LicenseRef-CreativeML-OpenRAIL-M", flags: ["commercial-allowed", "use-restrictions", "rail"], plain: "Use and distribute; you must pass on use restrictions. Commercial: yes (with use restrictions)." },
  { id: "openrail++", spdx: "LicenseRef-OpenRAIL++", flags: ["commercial-allowed", "use-restrictions", "rail"], plain: "Use and distribute; you must pass on use restrictions. Commercial: yes (with use restrictions)." },
  { id: "llama3.2", spdx: "LicenseRef-Llama-3.2-Community", flags: ["use-restrictions", "attribution", "output-naming"], plain: "Meta community licence: use allowed with attribution and use restrictions (model weights). Commercial: conditional per terms." },
  { id: "gemma", spdx: "LicenseRef-Gemma-Terms", flags: ["use-restrictions", "attribution", "host-is-distribution", "distill-derivative"], plain: "Google Gemma terms: use allowed with attribution and use restrictions (model weights). Commercial: conditional per terms." },
  { id: "flux-1-dev-non-commercial-license", spdx: "LicenseRef-FLUX.1-dev-NC", flags: ["non-commercial", "use-restrictions"], plain: "FLUX.1 [dev]: non-commercial only, with use restrictions. Commercial: no." },
  { id: "agpl-3.0", spdx: "AGPL-3.0-or-later", flags: ["copyleft", "share-alike", "attribution"], plain: "Copyleft: network use counts as distribution; share source under AGPL. Commercial: yes (copyleft obligations)." },
  { id: "gpl-3.0", spdx: "GPL-3.0-or-later", flags: ["copyleft", "share-alike", "attribution"], plain: "Copyleft: share source of derivatives under GPL. Commercial: yes (copyleft obligations)." },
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
  { id: "unknown", spdx: "NOASSERTION", flags: ["unknown"], plain: "Licence could not be identified. The gateway will not route to this model unless the project explicitly allows unknown.", sentinel: true },
] as const;

/** Registry flag ids the "required" constraint understands (mirrors internal/licence.Flags). */
export const LICENCE_FLAGS = [
  "permissive", "commercial-allowed", "attribution", "copyleft", "share-alike",
  "non-commercial", "use-restrictions", "rail", "unknown",
  "no-host", "host-is-distribution", "distill-derivative", "output-naming",
] as const;

/** The deny_use vocabulary (mirrors internal/licence.Uses). */
export const LICENCE_USES = ["train", "redistribute", "copy-outputs"] as const;

export type UnknownPolicy = "ask" | "stop" | "allow-this-request";

/** The flow-file `licence` block this panel produces (brainstorm page 12 §3.2). */
export interface LicenceBlock {
  required?: string[];
  accepted?: string[];
  unknown?: UnknownPolicy;
  deny_use?: string[];
  on_unresolved?: UnknownPolicy;
}

/** Build a licence block from the panel state. Omits empty/default fields so the block
 *  stays minimal and strict (CWE-20: only known keys are emitted). */
export function buildLicenceBlock(state: {
  required: string[];
  accepted: string[];
  unknown: UnknownPolicy;
  denyUse: string[];
  onUnresolved: UnknownPolicy;
}): LicenceBlock {
  const b: LicenceBlock = {};
  if (state.required.length > 0) b.required = [...state.required];
  if (state.accepted.length > 0) b.accepted = [...state.accepted];
  // "ask" is the fail-closed default on the gateway side, but we emit it when the
  // user chose it explicitly so the file is self-describing and auditable (NIST AU-12).
  b.unknown = state.unknown;
  if (state.denyUse.length > 0) b.deny_use = [...state.denyUse];
  b.on_unresolved = state.onUnresolved;
  return b;
}

/** A stable, human-auditable JSON string of the licence block (the producer output). */
export function formatLicenceBlock(block: LicenceBlock): string {
  return JSON.stringify(block, null, 2);
}
