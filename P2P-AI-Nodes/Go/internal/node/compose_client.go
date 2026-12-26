package node

// compose_client.go -- forwards gateway-signed compose_up_test commands to a p2pcompose broker
// (docs/features/compose-broker.md; part B.2 of docs/features/node-net-compose-desktop-design.md).
//
// The node never talks to a Docker engine and never holds its socket: with compose_socket set it passes the
// gateway's signed envelope, unchanged, over a Unix socket to the compose broker container, which alone holds the
// engine's socket, has no network, verifies the signature itself, checks the compose document again and runs it on
// isolated networks. Without compose_socket every compose_up_test is refused.
//
// Trust boundaries: the envelope comes from the gateway (verified by HandleEnvelope); the broker verifies it again,
// so the node can withhold a test but cannot change one. The broker's answer holds the test's logs and outputs,
// which a stranger's containers wrote: size-bounded here and treated as untrusted by the gateway.
//
// Security controls: opt-in only (NIST CM-7, deny by default); the node's mode and origin policy apply as for
// run_job; the broker must report network "none" and a usable engine before every forwarded test, else the test is
// refused (NIST SC-7, fail closed); one test at a time (CWE-400); bounded answer (CWE-770); only known error codes
// and fixed words pass through, never the broker's raw text (CWE-209); nothing of the document is logged here
// (CWE-532).

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	// composeTestTimeout bounds one forwarded test: the broker's own limit is at most 600 s, plus pulls before and
	// clean-up after.
	composeTestTimeout = 13 * time.Minute
	// maxComposeResponse bounds the broker's answer: logs of at most 16 services, a check output and findings.
	maxComposeResponse = 2 << 20
)

// composeCodes are the broker's error codes that pass through to the gateway.
var composeCodes = map[string]bool{"invalid_argument": true, "permission_denied": true, "unauthenticated": true,
	"expired": true, "replay": true, "resource_exhausted": true, "internal": true, "unavailable": true,
	"refused": true, "timeout": true, "pull_failed": true, "not_found": true, "start_failed": true}

// composeInfo returns the broker's GET /v1/compose/info, or nil when there is no broker, it does not answer, it has
// a network, or its engine cannot run tests. Sent as "compose" in capabilities.
//
// SECURITY: a broker that reports any network but "none" was started with P2P_COMPOSE_ALLOW_NETWORK=1 (DEV ONLY);
// it is not offered and not used (NIST SC-7, fail closed).
func (n *Node) composeInfo() map[string]any {
	if n.Cfg.ComposeSocket == "" {
		return nil
	}
	res, err := n.unixHTTP(n.Cfg.ComposeSocket, 5*time.Second).Get("http://compose/v1/compose/info")
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	var info map[string]any
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&info) != nil {
		return nil
	}
	if str(info, "network") != "none" {
		return nil
	}
	if ok, _ := sub(info, "engine")["ok"].(bool); !ok {
		return nil
	}
	return info
}

// refreshCompose re-sends capabilities when the broker has appeared or gone since they were last sent. At most one
// info request per sandboxRecheck.
func (n *Node) refreshCompose() {
	if n.Cfg.ComposeSocket == "" {
		return
	}
	if !n.servesTools() {
		return // a models node reports no tool records (role.go), so there is nothing to refresh
	}
	now := time.Now().UnixNano()
	if last := n.composeCheck.Load(); last != 0 && now-last < int64(sandboxRecheck) {
		return
	}
	n.composeCheck.Store(now)
	info := n.composeInfo()
	if (info != nil) != n.composeUp.Load() || spacesOffered(info) != n.spacesUp.Load() {
		_, _ = n.authed("/v1/node/capabilities", n.Capabilities()) // best effort; retried next check
	}
}

// handleComposeTest applies the node's own policy, then forwards e to the broker in the background and reports
// {"result": {...}} or a fixed error.
func (n *Node) handleComposeTest(e *Envelope, cmd map[string]any) {
	cid := str(cmd, "command_id")
	body := sub(cmd, "compose_up_test")
	if n.Cfg.ComposeSocket == "" {
		// SECURITY: deny by default; this node has no compose broker (CM-7).
		n.result(cid, false, "permission_denied", "compose_tests_disabled", nil)
		return
	}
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
	if _, ok := body["compose"].(map[string]any); !ok {
		n.result(cid, false, "invalid_argument", "compose is missing", nil)
		return
	}
	// SECURITY: one test at a time on this node, whatever the broker allows (CWE-400).
	if !n.composeBusy.CompareAndSwap(false, true) {
		n.result(cid, false, "resource_exhausted", "compose broker busy", nil)
		return
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer n.composeBusy.Store(false)
		n.forwardComposeTest(cid, e)
	}()
}

// forwardComposeTest sends the signed envelope to the broker and relays its answer.
func (n *Node) forwardComposeTest(cid string, e *Envelope) {
	// SECURITY: asked before every test, not once: a broker restarted with a network, or whose engine went away,
	// must not get a test (fail closed).
	if n.composeInfo() == nil {
		n.result(cid, false, "unavailable", "compose broker unreachable, not isolated, or its engine cannot run tests", nil)
		return
	}
	req, _ := json.Marshal(map[string]any{"envelope": e})
	res, err := n.unixHTTP(n.Cfg.ComposeSocket, composeTestTimeout).Post("http://compose/v1/compose/test", "application/json", bytes.NewReader(req))
	if err != nil {
		n.result(cid, false, "unavailable", "compose broker unreachable", nil)
		return
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxComposeResponse+1))
	if err != nil || len(data) > maxComposeResponse {
		n.result(cid, false, "internal", "compose broker answer too large", nil)
		return
	}
	n.relayBroker(cid, res.StatusCode, data, "compose broker refused the test")
}

// relayBroker reports the broker's answer data (HTTP status status) as the result of command cid. refused is the
// message when the broker gave none.
func (n *Node) relayBroker(cid string, status int, data []byte, refused string) {
	var out map[string]any
	if json.Unmarshal(data, &out) != nil {
		n.result(cid, false, "internal", "compose broker answer invalid", nil)
		return
	}
	if ok, _ := out["ok"].(bool); !ok || status != 200 {
		code, msg := "internal", refused
		var extra map[string]any
		if em, _ := out["error"].(map[string]any); em != nil {
			// Only known codes and fixed words pass through; the message is a fixed text of the broker.
			if c, _ := em["code"].(string); composeCodes[c] {
				code = c
			}
			if m, _ := em["message"].(string); m != "" && len(m) <= 200 {
				msg = m
			}
			if r, _ := em["reason"].(string); webReasonRe.MatchString(r) {
				extra = map[string]any{"error_reason": r}
			}
		}
		n.result(cid, false, code, msg, extra)
		return
	}
	result, _ := out["result"].(map[string]any)
	if result == nil {
		n.result(cid, false, "internal", "compose broker answer invalid", nil)
		return
	}
	n.result(cid, true, "", "", map[string]any{"result": result})
}

// unixHTTP returns a client that reaches sock (one connection per request).
func (n *Node) unixHTTP(sock string, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		DisableKeepAlives: true,
	}}
}
