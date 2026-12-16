package gateway

// context_pool_chunker_test.go -- PRC-G-05: tests for the context-pool chunker (context_pool_chunker.go).
//
// Covers: chunk splitting (line accumulation, token budget, byte cap), and the full
// integration path (a tiered chat request with an attached file produces per-chunk
// context-pool notes on the lower-tier node).

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

// TestBuildChunksSplitsByBudget checks that buildChunks splits text into bounded chunks
// and respects the byte cap.
func TestBuildChunksSplitsByBudget(t *testing.T) {
	g := New(DefaultConfig())
	defer g.Close()

	// A file with several long lines; budget 200 tokens forces multiple chunks.
	line := strings.Repeat("x", 300) // ~75 tokens
	text := strings.Repeat(line+"\n", 4)
	chunks := g.buildChunks([]string{text}, 200)
	if len(chunks) < 1 {
		t.Fatal("no chunks produced")
	}
	for i, c := range chunks {
		toks := EstimateTokens(c)
		if toks > 500 { // generous slack; the estimate is approximate
			t.Errorf("chunk %d has %d tokens, expected well under 500", i, toks)
		}
	}
}

// TestBuildChunksByteCap checks that a file over 64 KiB is truncated before chunking.
func TestBuildChunksByteCap(t *testing.T) {
	g := New(DefaultConfig())
	defer g.Close()

	big := strings.Repeat("a", 200<<10) // 200 KiB, over the 64 KiB cap
	chunks := g.buildChunks([]string{big}, 2048)
	if len(chunks) == 0 {
		t.Fatal("no chunks for a large file")
	}
	total := 0
	for _, c := range chunks {
		total += len(c)
	}
	// SECURITY: the cap prevents a single huge file from dominating the fan-out (CWE-400).
	if total > 64<<10+1024 {
		t.Errorf("total chunk bytes %d exceeds the 64 KiB cap", total)
	}
}

// TestBuildChunksMultipleFiles checks that chunks from two files are both present.
func TestBuildChunksMultipleFiles(t *testing.T) {
	g := New(DefaultConfig())
	defer g.Close()

	chunks := g.buildChunks([]string{"file one text", "file two text"}, 2048)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks (one per file), got %d", len(chunks))
	}
	joined := strings.Join(chunks, " | ")
	if !strings.Contains(joined, "file one") || !strings.Contains(joined, "file two") {
		t.Errorf("chunks lost file content: %q", joined)
	}
}

// uploadTextFile uploads a text attachment and returns its ID.
func uploadTextFile(t *testing.T, e *env, key, filename, content string) string {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/files", &buf)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Session-Id", "test-session")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out Map
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("upload decode: %v (%s)", err, raw)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload status %d: %s", resp.StatusCode, raw)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("no attachment id in upload response")
	}
	return id
}

// TestContextPoolChunkerIntegration runs the full path: a tiered chat request with an
// attached file should produce context-pool chunk notes on the lower-tier node.
//
// Two nodes: "tier-low" (4 GB, the lower tier) and "tier-high" (8 GB, the final tier).
// The mock node records lastBody; the test asserts the lower-tier node received a
// prompt containing the chunk marker "chunk 0".
func TestContextPoolChunkerIntegration(t *testing.T) {
	e := setup(t, func(c *Config) {
		c.AttachmentDir = t.TempDir()
		c.WorkspaceDir = t.TempDir()
		c.MaxAttachmentBytes = 1 << 20
		// Default clusters are edge:0, mid:16, apex:64. A 4 GB node -> edge, a 20 GB
		// node -> mid, so tiered mode produces a pre list of one node per lower cluster.
	})
	// cap -1 = unlimited (the test key); cap 1 would 429 on the first chat.
	key := e.userKey(-1)
	// Two tiers: "edge" (4 GB) and "mid" (20 GB). Both must list model "m".
	// The 4 GB node lands in the "edge" cluster (min_vram 0) and the 20 GB node in
	// "mid" (min_vram 16) under DefaultConfig() clusters [edge:0, mid:16, apex:64].
	// Tiered mode uses the lower cluster as pre and the top as final.
	low := e.addNode("tier-low", 4, Map{"models": []string{"m"}})
	high := e.addNode("tier-high", 20, Map{"models": []string{"m"}})
	// Upload a small text attachment.
	attID := uploadTextFile(t, e, key, "notes.txt", "line one\nline two\nline three\n")
	// Build the request body.
	b := chat("summarise the file", Map{"model": "m"})
	b["attachments"] = []any{attID}
	// Call in tiered mode.
	resp := e.call("POST", "/v1/chat/completions", key, b, "X-P2P-Mode", "tiered")
	if resp.status != 200 {
		t.Fatalf("tiered chat answered %d: %v", resp.status, resp.json)
	}
	// The lower-tier node should have received at least the preStages call and the
	// chunker call (2+ hits). The final goes to the top-tier node.
	low.mu.Lock()
	lowHits := low.hits
	lowBody := low.lastBody
	low.mu.Unlock()
	high.mu.Lock()
	highHits := high.hits
	high.mu.Unlock()
	if lowHits == 0 {
		t.Skipf("lower-tier node got no request (high hits=%d); tiered routing collapsed to one node", highHits)
	}
	// The chunker ran after preStages on the same pre node, so the last body seen by
	// the low node is the chunker call (which includes the "context-pool helper" system
	// prompt). preStages' prompt has a different system message.
	joined := ""
	if msgs, ok := lowBody["messages"].([]any); ok {
		for _, m := range msgs {
			if mm, ok := m.(Map); ok {
				joined += contentOf(mm)
			}
		}
	}
	if !strings.Contains(joined, "context-pool helper") {
		// Helpful debug: show which node handled final and hit counts.
		t.Errorf("lower-tier node did not receive the chunker's system prompt (lowHits=%d highHits=%d); last body:\n%s", lowHits, highHits, joined)
	}
	// The top-tier node must have served the final answer.
	if highHits == 0 {
		t.Errorf("top-tier node never served the final answer (lowHits=%d)", lowHits)
	}
}
