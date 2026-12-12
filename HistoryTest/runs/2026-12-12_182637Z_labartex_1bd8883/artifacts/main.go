// Smoke-only stand-in for the node's chat-only lab broker (internal/node/lab_broker.go).
//
// Purpose: serve POST /v1/lab/chat on a Unix socket for the ARTEX lab smoke test, answering with a
// local Ollama model, without the full node + gateway stack. It runs in its OWN container; the lab
// container keeps network none and shares only the socket folder.
// Trust boundary: requests come from inside the lab (untrusted).
// SECURITY: same strict contract as the real broker: only messages/max_tokens, 256 KiB body, 64
// messages of 64 KiB, 30 calls a minute, one at a time (CWE-20, CWE-400). Logs counts and error
// codes only, never prompt text (CWE-532). Backend and model come from flags, never a request.
// Dependencies: Go standard library only.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

func fail(w http.ResponseWriter, status int, code string) {
	log.Printf("refused: %d %s", status, code)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code}})
}

func main() {
	sock := flag.String("socket", "/infer/infer.sock", "unix socket to serve")
	ollama := flag.String("ollama", "", "Ollama base URL")
	model := flag.String("model", "", "Ollama model")
	flag.Parse()
	var mu, rmu sync.Mutex
	var win time.Time
	used := 0
	client := &http.Client{Timeout: 120 * time.Second}
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/lab/chat" {
			fail(w, 404, "not_found")
			return
		}
		var in struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			MaxTokens int `json:"max_tokens"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			fail(w, 400, "invalid_json")
			return
		}
		if len(in.Messages) == 0 || len(in.Messages) > 64 || in.MaxTokens < 1 || in.MaxTokens > 2048 {
			fail(w, 400, "invalid_request")
			return
		}
		for _, m := range in.Messages {
			if (m.Role != "system" && m.Role != "user" && m.Role != "assistant") || len(m.Content) > 64<<10 {
				fail(w, 400, "invalid_messages")
				return
			}
		}
		rmu.Lock()
		if time.Since(win) >= time.Minute {
			win, used = time.Now(), 0
		}
		used++
		over := used > 30
		rmu.Unlock()
		if over {
			fail(w, 429, "rate_limited")
			return
		}
		if !mu.TryLock() {
			fail(w, 429, "busy")
			return
		}
		defer mu.Unlock()
		start := time.Now()
		body, _ := json.Marshal(map[string]any{"model": *model, "messages": in.Messages, "stream": false,
			"options": map[string]any{"num_predict": in.MaxTokens}})
		resp, err := client.Post(*ollama+"/api/chat", "application/json", bytes.NewReader(body))
		if err != nil {
			fail(w, 502, "model_unavailable")
			return
		}
		defer resp.Body.Close()
		var out struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		}
		if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil {
			fail(w, 502, "model_unavailable")
			return
		}
		log.Printf("answered: %d messages, %d answer bytes, %d ms", len(in.Messages), len(out.Message.Content), time.Since(start).Milliseconds())
		_ = json.NewEncoder(w).Encode(map[string]any{"content": out.Message.Content})
	}
	_ = os.Remove(*sock)
	ln, err := net.Listen("unix", *sock)
	if err != nil {
		log.Fatal(err)
	}
	// Group-only access, as the real broker: the lab UID shares this group (CWE-668).
	if err := os.Chmod(*sock, 0o660); err != nil {
		log.Fatal(err)
	}
	log.Printf("stand-in broker ready, model %s", *model)
	log.Fatal((&http.Server{Handler: http.HandlerFunc(h), ReadHeaderTimeout: 10 * time.Second}).Serve(ln))
}
