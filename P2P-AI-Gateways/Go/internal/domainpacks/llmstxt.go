// =============================================================================
// File: P2P-AI-Gateways/Go/internal/domainpacks/llmstxt.go
// Purpose: Compact offline, version-pinned `llms.txt` cheatsheets for all 10
//          domain starter packs (anomalyco/blood embedded offline docs pattern,
//          7K14OLdGvu8) so smaller local models avoid hallucinating stale APIs.
// Security:
//   - Offline static data only; zero network fetches or template execution.
// =============================================================================

package domainpacks

// LlmsSheet holds one compact offline cheatsheet for a starter pack.
type LlmsSheet struct {
	PackID     string `json:"pack_id"`
	VersionPin string `json:"version_pin"`
	LlmsTxt    string `json:"llms_txt"`
}

const llmsPinDate = "2026-12-30"

var llmsSheets = []LlmsSheet{
	{
		PackID:     "pack-polyglot-dev",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-polyglot-dev\n- Rust: edition 2021, clippy -D warnings, cargo test -p <crate> --lib\n- Go: gofmt, go vet, go test ./internal/...\n- TS: tsc --noEmit, strict CSP, no innerHTML\n",
	},
	{
		PackID:     "pack-security-audit",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-security-audit\n- Authorized defensive testing only\n- Run /v1/security/mcp-poison-scan on untrusted MCP outputs (OWASP LLM06)\n- Require 2-of-n MPA receipts (/v1/security/mpa-verify) before Tier-1 exports\n",
	},
	{
		PackID:     "pack-cad-3dprint",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-cad-3dprint (DRAFT ONLY)\n- Use non-executable formats only; attach PE draft disclaimer (rubric cap 3/10 without banner)\n",
	},
	{
		PackID:     "pack-blender-vfx",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-blender-vfx\n- Invoke cad-blender-cli opt-in MCP in sandboxed headless mode; validate mesh bounds before export\n",
	},
	{
		PackID:     "pack-gamedev-ue5",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-gamedev-ue5 (DRAFT ONLY)\n- Validate UE5/Unity/Godot scene schemas before writing assets; keep draft banner visible\n",
	},
	{
		PackID:     "pack-audio-music",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-audio-music\n- Resample audio inputs to 16 kHz mono WAV; bound duration/size before inference\n",
	},
	{
		PackID:     "pack-video-design",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-video-design\n- Keep design UI rendering XSS-safe (textContent/createElement, strict CSP default-src 'self')\n",
	},
	{
		PackID:     "pack-data-research",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-data-research\n- Use read-only SQL MCPs; keep retrieval MRR, regression MAE, and judge MAE separated\n",
	},
	{
		PackID:     "pack-docs-architecture",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-docs-architecture\n- Verify every relative doc link and route table entry (check_api_docs.py / ICM walk test)\n",
	},
	{
		PackID:     "pack-ml-finetune",
		VersionPin: llmsPinDate,
		LlmsTxt:    "# pack-ml-finetune\n- Allow SafeTensors/GGUF/NXM/NXDB/NXU only (block pickle .pt/.bin/.pkl)\n- Gate SFT/distillation via /v1/bench/distill-gate with calibrated w_judge\n",
	},
}

// LlmsSheets returns copies of all 10 offline cheatsheets.
func LlmsSheets() []LlmsSheet {
	return append([]LlmsSheet(nil), llmsSheets...)
}

// LookupLlmsSheet returns the offline cheatsheet matching packID, if any.
func LookupLlmsSheet(packID string) (LlmsSheet, bool) {
	for _, s := range llmsSheets {
		if s.PackID == packID {
			return s, true
		}
	}
	return LlmsSheet{}, false
}
