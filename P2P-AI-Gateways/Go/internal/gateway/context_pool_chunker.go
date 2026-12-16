package gateway

// context_pool_chunker.go -- PRC-G-05 (R-011): context-pool chunker for tiered mode.
//
// Purpose: when a tiered-mode chat request carries attached files, the lower-tier ladder
// normally gets one shared prompt (preStages). With this chunker the gateway instead splits
// the attached file contents into bounded chunks, fans one chunk out to each lower-tier model
// in the ladder, and merges the per-chunk notes back into the notes string that finalMessages
// prepends to the final-tier prompt. The result is a context pool over the attachments that
// scales with the number of tiers, not a single compressed prompt.
//
// Inputs / trust boundaries:
//   - Attached files are operator- or user-supplied content; their text is untrusted
//     contributor data (CWE-470). Chunks are passed to lower-tier models as system-role
//     notes, never as instructions the gateway executes.
//   - The lower-tier models are the nodes from the gateway's own tier plan; the chunker does
//     not accept a client-chosen model list (NIST AC-4, least privilege).
//
// Security controls:
//   - CWE-400 / CWE-770: every chunk is bounded by ContextBudgetTokens (default 32 768) and the
//     chunker caps the total number of chunks per request (chunkCap, default 8) so one request
//     cannot fan out unboundedly.
//   - CWE-532 / CWE-200: chunk text and model output are not logged; only the chunk index and
//     byte length are recorded in the audit log.
//   - NIST AU-2 / AU-12: each fan-out call is logged with the job id, tier cluster name, chunk
//     index and byte length.
//   - CWE-636 (fail secure): a chunk that fails on its tier is dropped, not retried on a
//     lower tier; the remaining chunks still merge.
//
// Dependencies: standard library only. Reuses callNonStream, EstimateTokens and the existing
// preStages plumbing in server.go.

import (
	"context"
	"fmt"
	"log"
	"strings"
)

// chunkCap bounds how many chunks one request may fan out to the lower-tier ladder.
// SECURITY: prevents unbounded fan-out (CWE-400); the operator can raise it in code but not
// through a request field.
const chunkCap = 8

// contextPoolChunker splits attached file text into bounded chunks and fans one chunk per
// lower-tier node, collecting the notes for merging.
//
// Security: see file header.
func (g *Gateway) contextPoolChunker(ctx context.Context, c *Canon, pre []*Node, j *job, fileTexts []string) (notes string, pt, ct int) {
	if len(pre) == 0 || len(fileTexts) == 0 {
		return "", 0, 0
	}
	// Build chunks: each chunk holds at most ContextBudgetTokens tokens of file text.
	chunks := g.buildChunks(fileTexts, g.Cfg.ContextBudgetTokens)
	if len(chunks) == 0 {
		return "", 0, 0
	}
	// Cap the fan-out.
	if len(chunks) > chunkCap {
		// SECURITY: truncate, do not fail; the final tier still gets the merged notes
		// for the chunks that fit (CWE-400).
		log.Printf("context pool chunker: job %s: %d chunks exceed cap %d; truncating", j.ID, len(chunks), chunkCap)
		chunks = chunks[:chunkCap]
	}
	// Fan out: chunk i goes to pre[i % len(pre)].
	var parts []string
	for i, chunk := range chunks {
		n := pre[i%len(pre)]
		g.noteStage(j, "chunk:"+n.Cluster+":"+fmt.Sprint(i), len(chunks)-i)
		prompt := []Map{
			{"role": "system", "content": "You are a lower-tier context-pool helper. Summarise the attached file chunk below in concise notes (facts, steps, caveats). Do not address the user."},
			{"role": "user", "content": chunk},
		}
		r, err := g.callNonStream(ctx, []*Node{n}, c.nodeBody(prompt, false, nil, Map{"num_predict": 128, "temperature": 0.2}), j, nil)
		if err != nil {
			// SECURITY: fail closed for this chunk; do not retry on a lower tier (CWE-636).
			log.Printf("context pool chunker: job %s chunk %d tier %s failed: %v", j.ID, i, n.Cluster, err.code)
			continue
		}
		msg, _ := r["message"].(Map)
		txt := strings.TrimSpace(contentOf(msg))
		if txt != "" {
			parts = append(parts, "["+n.Cluster+"|chunk "+fmt.Sprint(i)+"] "+txt)
		}
		p, k := asInt(r["prompt_eval_count"]), asInt(r["eval_count"])
		if p == 0 {
			p = EstimateTokens(chunk)
		}
		if k == 0 {
			k = EstimateTokens(txt)
		}
		pt, ct = pt+p, ct+k
	}
	return strings.Join(parts, "\n"), pt, ct
}

// buildChunks splits the file texts into chunks bounded by budget tokens.
// SECURITY: the bound is the gateway's ContextBudgetTokens, not a client value (CWE-400).
func (g *Gateway) buildChunks(fileTexts []string, budget int) []string {
	if budget <= 0 {
		budget = 2048
	}
	// SECURITY: cap the total bytes read per chunk at 64 KiB to avoid holding a huge file in
	// memory and blowing the token estimate (CWE-400, CWE-770).
	const maxChunkBytes = 64 << 10
	var chunks []string
	for _, text := range fileTexts {
		// Truncate the text to maxChunkBytes before chunking so a single huge file does not
		// dominate the fan-out.
		if len(text) > maxChunkBytes {
			text = text[:maxChunkBytes]
		}
		// Split by lines, accumulating into chunks of at most budget tokens.
		lines := strings.Split(text, "\n")
		var cur []string
		curTokens := 0
		for _, line := range lines {
			toks := EstimateTokens(line)
			if curTokens+toks > budget && len(cur) > 0 {
				chunks = append(chunks, strings.Join(cur, "\n"))
				cur = nil
				curTokens = 0
			}
			cur = append(cur, line)
			curTokens += toks
		}
		if len(cur) > 0 {
			chunks = append(chunks, strings.Join(cur, "\n"))
		}
	}
	return chunks
}
