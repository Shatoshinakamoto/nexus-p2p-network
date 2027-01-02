package node

// space_client.go -- spaces on this node: container workspaces that a person or a model keeps for a while on the
// provider's Docker engine (docs/features/peer-spaces.md; roadmap PSB-2). The node forwards the gateway's signed
// space_open and space_op commands to the compose broker, which verifies them itself and alone holds the engine
// (compose_client.go, internal/composebroker/space.go).
//
// Inputs / trust boundary: signed commands (verified by HandleEnvelope, and again by the broker); the broker's answer,
// which holds what a stranger's programs printed or served.
//
// SECURITY controls: the node's own policy comes first (mode and origin, NIST AC-3); a broker that is not isolated is
// not used (composeInfo, NIST SC-7); a bounded number of operations at a time and a bounded answer (CWE-770); only
// known error codes and fixed words pass through (CWE-209); nothing of a command or its output is logged (CWE-532).
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
)

const (
	// maxSpaceOps bounds the space commands this node forwards at the same time. The broker has bounds of its own for
	// each space.
	maxSpaceOps = 32
	// spaceTimeout bounds one forwarded command: the broker lets a command run for at most 1,800 s and an opening for
	// 600 s, plus clean-up.
	spaceTimeout = 35 * time.Minute
	// maxSpaceResponse bounds the broker's answer: a previewed page of at most 8 MiB in base64, and headers.
	maxSpaceResponse = 12 << 20
)

// spacesOffered reports whether the broker's info record offers spaces.
func spacesOffered(info map[string]any) bool { return info != nil && sub(info, "spaces")["max"] != nil }

// handleSpace applies the node's own policy to a space_open or space_op command, forwards it in the background and
// reports {"result": {...}} or a fixed error.
func (n *Node) handleSpace(e *Envelope, cmd map[string]any) {
	cid, typ := str(cmd, "command_id"), str(cmd, "type")
	body := sub(cmd, typ)
	if n.Cfg.ComposeSocket == "" {
		// SECURITY: deny by default; this node has no compose broker (CM-7).
		n.result(cid, false, "permission_denied", "spaces_disabled", nil)
		return
	}
	// Closing a space is always allowed, so a provider who withdraws does not trap an owner's space.
	if str(body, "op") != "close" {
		if n.Cfg.Mode == "DISABLED" {
			n.result(cid, false, "permission_denied", "disabled", nil)
			return
		}
		// The same origin rule as run_inference and run_job.
		if allowed, ok := originAllowed[n.Cfg.Mode]; ok {
			o := str(body, "origin")
			if o == "" {
				o = "public"
			}
			if !contains(allowed, o) {
				n.result(cid, false, "permission_denied", "origin_denied", nil)
				return
			}
		}
	}
	// SECURITY: bounded work whatever the gateway sends (CWE-400).
	if n.spaceOps.Add(1) > maxSpaceOps {
		n.spaceOps.Add(-1)
		n.result(cid, false, "resource_exhausted", "too many space commands", nil)
		return
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer n.spaceOps.Add(-1)
		n.forwardSpace(cid, e)
	}()
}

// forwardSpace sends the signed envelope to the broker and relays its answer.
func (n *Node) forwardSpace(cid string, e *Envelope) {
	// SECURITY: asked before every command, not once, like a compose test (fail closed).
	if !spacesOffered(n.composeInfo()) {
		n.result(cid, false, "unavailable", "the broker offers no spaces right now", nil)
		return
	}
	req, _ := json.Marshal(map[string]any{"envelope": e})
	res, err := n.unixHTTP(n.Cfg.ComposeSocket, spaceTimeout).Post("http://compose/v1/spaces", "application/json", bytes.NewReader(req))
	if err != nil {
		n.result(cid, false, "unavailable", "compose broker unreachable", nil)
		return
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxSpaceResponse+1))
	if err != nil || len(data) > maxSpaceResponse {
		n.result(cid, false, "internal", "compose broker answer too large", nil)
		return
	}
	n.relayBroker(cid, res.StatusCode, data, "compose broker refused the command")
}
