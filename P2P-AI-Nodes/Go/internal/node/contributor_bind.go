package node

// contributor_bind.go -- the node runs the whole contributor binding itself (desktop contributor screen, follow-up of
// PRC-B-31; P2P-AI docs/features/contributor-accounts.md section "Desktop app").
//
// Purpose: `p2pnode --config node.json --contributor bind|status|unbind` takes a short-lived account token with scope
// `contribute` (audience = this node's gateway id) on standard input and talks to the node's own gateway with the
// node's own TLS settings (CA or pin, mTLS, relay): bind asks for a challenge, signs it with the node identity key
// (contributor_proof.go) and posts the proof; status lists the account's bound nodes and its combined score; unbind
// removes one binding. The desktop app uses it so it never needs the node key or a second TLS stack.
//
// Inputs / trust boundaries: the token (from the account service through the desktop app; allow-listed, never
// written or printed), node.json (the operator's file), the gateway's answers (size-capped JSON, only known fields
// returned).
// Security controls:
//   - The token goes only to the configured gateway over the node's verified TLS connection (CWE-295, NIST SC-8);
//     it is read from stdin, never from argv or the environment (CWE-214, CWE-526), and never echoed (CWE-532).
//   - The challenge must come from the node's own gateway id (the answer's gateway_id is checked, and the signed
//     bytes name it), so a proof cannot be made for another gateway (CWE-345, CWE-294).
//   - The identity key file must already exist (no new identity is ever created here) and is read with the node's
//     usual file checks (keyfile*.go; CWE-732).
//   - Peer ids are allow-listed before they reach a URL path (CWE-22, CWE-74).
// Dependencies: Go standard library and this package's HTTP client (httpc.go).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"time"
)

var (
	contribTokenRe = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`) // plus 20..4096 characters, validContribToken
	contribPeerRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// ContributorError is a refusal with the gateway's status and its plain message (never the token).
type ContributorError struct {
	Status  int    `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

func (e *ContributorError) Error() string { return e.Message }

// validContribToken: 20..4096 characters of the JWT / base64url alphabet (CWE-20, CWE-113).
func validContribToken(t string) bool {
	return len(t) >= 20 && len(t) <= 4096 && contribTokenRe.MatchString(t)
}

// ReadContributorToken reads one token line from r (at most 4 KiB) and checks its characters.
func ReadContributorToken(r io.Reader) (string, error) {
	b, _ := io.ReadAll(io.LimitReader(r, 4097))
	t := string(bytes.TrimSpace(b))
	if len(b) > 4096 || !validContribToken(t) {
		return "", errors.New("the account token on standard input is missing or not valid")
	}
	return t, nil
}

// ContributorAction runs bind, status or unbind against cfg's gateway with token. peer (unbind only, optional) names
// another bound node; empty = this node.
func ContributorAction(ctx context.Context, cfg Config, token, action, peer string) (map[string]any, error) {
	if !validContribToken(token) {
		return nil, errors.New("the account token is not valid")
	}
	if _, err := os.Lstat(cfg.IdentityKeyFile); err != nil {
		return nil, errors.New("this node has no identity key yet; start it once first")
	}
	id, err := LoadOrCreateIdentity(cfg.IdentityKeyFile) // exists: only read, with the usual checks
	if err != nil {
		return nil, err
	}
	gw, err := NewGatewayClientReach(cfg.GatewayURL, cfg.TLS, 30*time.Second, cfg.GatewayProxy, cfg.Reach)
	if err != nil {
		return nil, err
	}
	hdr := map[string]string{"Authorization": "Bearer " + token}
	call := func(method, path string, body any) (map[string]any, error) {
		res, err := gw.doCtx(ctx, method, path, body, hdr)
		if err != nil {
			return nil, errors.New("the gateway did not answer")
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
		if err != nil || len(data) > maxResponse {
			return nil, errors.New("the gateway's answer was too large or cut")
		}
		out := map[string]any{}
		_ = json.Unmarshal(data, &out)
		if res.StatusCode >= 300 {
			ce := &ContributorError{Status: res.StatusCode, Message: "the gateway refused the request"}
			if e, ok := out["error"].(map[string]any); ok {
				if m, ok := e["message"].(string); ok && len(m) <= 300 {
					ce.Message = m
				}
				if c, ok := e["code"].(string); ok && len(c) <= 64 {
					ce.Code = c
				}
			}
			return nil, ce
		}
		return out, nil
	}
	switch action {
	case "bind":
		ch, err := call("POST", "/v1/contributor/challenge", map[string]any{})
		if err != nil {
			return nil, err
		}
		// SECURITY: the challenge must be for this node's gateway (CWE-345).
		if g, _ := ch["gateway_id"].(string); g != cfg.GatewayID {
			return nil, errors.New("the gateway answered with another gateway id")
		}
		c, _ := ch["challenge"].(string)
		p, err := MakeContributorProof(id, cfg.GatewayID, c)
		if err != nil {
			return nil, err
		}
		out, err := call("POST", "/v1/contributor/nodes", p)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "action": "bind", "peer_id": id.PeerID, "gateway_id": cfg.GatewayID, "answer": out}, nil
	case "status":
		// One call: the gateway's score answer lists the bound nodes too ({nodes, node_count, max_nodes, score, credits}).
		sum, err := call("GET", "/v1/contributor/score", nil)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "action": "status", "peer_id": id.PeerID, "gateway_id": cfg.GatewayID, "summary": sum}, nil
	case "unbind":
		if peer == "" {
			peer = id.PeerID
		}
		if !contribPeerRe.MatchString(peer) { // SECURITY: CWE-22/CWE-74 before the URL path
			return nil, errors.New("peer id must be 40 lowercase hex characters")
		}
		out, err := call("DELETE", "/v1/contributor/nodes/"+peer, nil)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "action": "unbind", "peer_id": peer, "gateway_id": cfg.GatewayID, "answer": out}, nil
	}
	return nil, errors.New("action must be bind, status or unbind")
}
