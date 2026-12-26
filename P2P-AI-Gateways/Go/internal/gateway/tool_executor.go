package gateway

// tool_executor.go -- the gateway side of the confined tool process (R-023, ADR-064; internal/toolexec;
// docs/features/gateway-tool-executor.md).
//
// Purpose: with GATEWAY_EXEC_GATEWAY=readonly the YAML reader of the compose tools (compose_check, compose_up_test) no
// longer runs in the gateway process: a compose file is text from a stranger or a model, and the YAML library is the
// only third-party parser those tools use. The confined process turns the text into plain JSON and nothing else; the
// allow-list that decides what is safe (compose_policy.go) still runs here, on that JSON, exactly as before.
//
// Inputs / trust boundaries: the file's text goes to the child; the child's answer is as untrusted as the file, so it is
// decoded by the standard library and goes through the same policy. A child that a hostile file took over can only
// describe another compose document, which the policy treats like any other.
//
// Security controls: opt-in (NIST CM-7); NIST SC-39, AC-6, CWE-693 (process separation, see toolexec); fail closed: when
// the setting is on and the confinement does not work, the gateway does not start, and a failed call is an error, never
// a quiet run inside the gateway (CWE-636). Log lines hold a fixed reason, never the file (CWE-532).
// Dependencies: internal/toolexec; go.yaml.in/yaml/v3 (compose_tools.go).

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/toolexec"
)

// composeDecodeTool is the one tool of the first release: compose text to plain JSON.
const composeDecodeTool = "compose_decode"

// executorTools are the tools built into the child. A job can name nothing else.
var executorTools = map[string]toolexec.Tool{composeDecodeTool: composeDecodeChild}

// ToolExecutorChild runs this process as a confined tool process and returns its exit code; run is false when the
// program was started normally. Every gateway main calls it before anything else, so no configuration is read, no file
// opened and no listener started in the child.
func ToolExecutorChild() (code int, run bool) {
	if len(os.Args) != 2 || os.Args[1] != toolexec.ChildArg {
		return 0, false
	}
	return toolexec.Child(executorTools, os.Stdin, os.Stdout), true
}

type composeDecoded struct {
	Doc     Map    `json:"doc,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// composeDecodeChild runs in the child.
func composeDecodeChild(args json.RawMessage) (any, error) {
	var text []byte // bytes, not a string: JSON would repair broken UTF-8 that the reader must refuse
	if err := json.Unmarshal(args, &text); err != nil {
		return nil, err
	}
	doc, problem := parseComposeText(string(text))
	left := composeMaxNodes
	plain, ok := plainYAML(doc, &left).(Map)
	if problem == "" && (!ok || left <= 0) {
		problem = "the file is too large when its references are filled in"
	}
	if problem != "" {
		return composeDecoded{Problem: problem}, nil
	}
	return composeDecoded{Doc: plain}, nil
}

// composeMaxNodes bounds a decoded document after aliases are filled in (CWE-776).
const composeMaxNodes = 100000

// plainYAML copies v keeping only what JSON can say: mappings with text keys, lists, text, numbers, booleans. Anything
// else (a date, a mapping with other keys, infinity) becomes null, which the policy refuses wherever a value matters.
func plainYAML(v any, left *int) any {
	if *left--; *left <= 0 {
		return nil
	}
	switch x := v.(type) {
	case Map:
		out := make(Map, len(x))
		for k, e := range x {
			out[k] = plainYAML(e, left)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plainYAML(e, left)
		}
		return out
	case string, bool:
		return x
	}
	if n, ok := composeNumber(v); ok {
		return n
	}
	return nil
}

// startToolExecutor sets up the confined process when the setting is on.
func (g *Gateway) startToolExecutor() error {
	if g.Cfg.ExecGateway != "readonly" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	r, err := toolexec.New(ctx)
	if err != nil {
		return err
	}
	g.toolExec = r
	log.Printf("gateway: the confined tool process is on (no files, network or programs); compose files are read there")
	return nil
}

// readComposeText is parseComposeText, in the confined process when it is on.
func (g *Gateway) readComposeText(ctx context.Context, text string) (Map, string) {
	if g.toolExec == nil {
		return parseComposeText(text)
	}
	raw, err := g.toolExec.Run(ctx, composeDecodeTool, []byte(text))
	var d composeDecoded
	if err == nil {
		err = json.Unmarshal(raw, &d)
	}
	if err == nil && d.Doc == nil && d.Problem == "" {
		err = errors.New("empty answer")
	}
	if err != nil {
		// SECURITY: no fallback to the gateway process (CWE-636). NIST AU-2: the failure is logged without the text.
		log.Printf("gateway: the confined tool process did not read a compose file: %v", err)
		return nil, "the file could not be read safely: " + map[bool]string{true: "it took too long", false: "the reader stopped"}[errors.Is(err, toolexec.ErrTimeout)]
	}
	if d.Problem != "" {
		return nil, cleanText(d.Problem, 240)
	}
	return d.Doc, ""
}

// validExecGatewayConfig checks the setting (called from Config.Validate).
func validExecGatewayConfig(c *Config) error {
	switch c.ExecGateway {
	case "", "off", "readonly":
		return nil
	}
	return errors.New("GATEWAY_EXEC_GATEWAY must be off or readonly")
}
