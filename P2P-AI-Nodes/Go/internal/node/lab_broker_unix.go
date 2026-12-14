//go:build !windows

package node

// lab_broker_unix.go -- starts the offline-lab model broker (lab_broker.go) on a Unix socket.

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

// startLabBroker serves the broker on cfg.LabInferSocket when it is set. SECURITY: the socket is
// created 0660 (umask 0117), a non-socket file at the path is refused (CWE-59, CWE-668).
func (n *Node) startLabBroker() error {
	sock := n.Cfg.LabInferSocket
	if sock == "" {
		return nil
	}
	if n.Cfg.LabInferModel == "" || n.Ol == nil {
		return errors.New("lab_infer_socket needs lab_infer_model and a local model server")
	}
	if fi, err := os.Lstat(sock); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return errors.New("lab_infer_socket exists and is not a socket")
		}
		_ = os.Remove(sock)
	}
	old := syscall.Umask(0o117)
	ln, err := net.Listen("unix", sock)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	model := n.Cfg.LabInferModel
	// Effective context window the broker asks the model server for. An explicit lab_infer_num_ctx wins;
	// otherwise the native-tool-calling (ARTEX) path defaults to labArtexDefaultNumCtx so ARTEX's large
	// tool prompt is not truncated, while the plain chat-only lab leaves it at the model's own default.
	// SECURITY: a bounded, operator-reachable sizing value (validated in config.go, CWE-400); the host
	// ollama-guard can still cap it downward when GUARD_NUM_CTX is forced.
	numCtx := n.Cfg.LabInferNumCtx
	if numCtx == 0 && n.Cfg.LabInferTools {
		numCtx = labArtexDefaultNumCtx
	}
	b := &labBroker{now: time.Now, tools: n.Cfg.LabInferTools, chat: func(ctx context.Context, msgs, tools []any, maxTok int) (labChatResult, error) {
		var sb strings.Builder
		var toolCalls []any
		// Build the model-server payload. "tools" is included only when the broker was started with
		// tools enabled AND the request carried some (parseLabChat bounds both). SECURITY: the payload
		// carries only validated, size-bounded data; the backend is the node's own configured model
		// server, never a request-supplied address (CWE-918).
		payload := map[string]any{"messages": msgs}
		if len(tools) > 0 {
			payload["tools"] = tools
		}
		// Ask the model server for a context window big enough for the engine's prompt. StreamCtx maps
		// options.context_tokens to Ollama's num_ctx; 0 leaves the model default in place.
		if numCtx > 0 {
			payload["options"] = map[string]any{"context_tokens": float64(numCtx)}
		}
		err := n.Ol.StreamCtx(ctx, model, payload, maxTok, func(c map[string]any) bool {
			if m, ok := c["message"].(map[string]any); ok {
				if s, ok := m["content"].(string); ok {
					sb.WriteString(s)
				}
				// Native tool calls the model made. Accumulate across chunks and bound the count
				// (CWE-770); the broker relays them, it does not act on them (CWE-20).
				if tc, ok := m["tool_calls"].([]any); ok && len(tc) > 0 && len(toolCalls) < labBrokerMaxToolCalls {
					toolCalls = append(toolCalls, tc...)
				}
			}
			return sb.Len() <= labBrokerMaxAnswer
		})
		return labChatResult{Content: sb.String(), ToolCalls: toolCalls}, err
	}}
	srv := &http.Server{Handler: b, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() { _ = srv.Serve(ln) }()
	log.Printf("lab broker: serving model %q to offline labs on %s", model, sock)
	return nil
}
