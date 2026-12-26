package node

// sandbox_client.go -- forwards gateway-signed run_job and cancel_run commands to a p2psandbox
// runner (docs/features/sandbox-runner.md, NODE-SPEC section 3.2).
//
// The node never runs job code itself. With sandbox_socket set it passes the gateway's signed
// envelope, unchanged, over a Unix socket to the runner container, which verifies the signature
// again and runs the steps; the node relays the evidence to the gateway as the command result.
// Without sandbox_socket every run_job is refused. A cancel_run (the gateway gave up on a run:
// its client went away or the wait timed out) is forwarded the same way and stops the job.
//
// Inputs by reference: a run_job may list inputs {path, sha256, bytes, file_id} with a grant
// token (input_grant) instead of carrying the files inline. The node downloads each one from the
// gateway's GET /v1/node/files/{file_id} (the workspace-sync download, fetchSyncFile), checks its
// size and SHA-256, and sends the content to the runner as input_data next to the unchanged
// envelope. The runner checks every entry against the signed list again, so the node can withhold
// an input but never change one.
//
// Trust boundaries: the envelope comes from the gateway (verified by HandleEnvelope); the runner
// is a separate, locked-down container reached only through the shared socket; the evidence it
// returns is treated as data and size-bounded here and re-validated by the gateway.
//
// Security controls: opt-in only (NIST CM-7, deny by default); the node's mode and origin policy
// apply as for run_inference (ADMIN_ONLY etc.); one forwarded job at a time; bounded response
// (CWE-770); fixed error codes, never the runner's raw output, in failures (CWE-209). Inputs by
// reference are bounded in count and total size before any download (CWE-770), stored only in a
// private 0700 temporary folder that is removed after the job (CWE-377, CWE-459), and verified
// against the signed digest (CWE-345).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

const (
	// runInputsFeature is listed under sandbox.node_features in capabilities: this node downloads
	// run_job inputs by reference. The gateway sends inputs only when the node and the runner
	// (sandbox.features) both list it.
	runInputsFeature = "inputs_v1"
	// maxRunInputs and maxRunInputBytes bound the inputs one job may download: the runner's
	// highest P2P_SANDBOX_MAX_FILES and P2P_SANDBOX_MAX_FILES_BYTES. The runner applies its own,
	// usually lower, limits again.
	maxRunInputs     = 256
	maxRunInputBytes = 64 << 20
)

// runGrantRe is the shape of a grant token: 256 random bits in hex (node_workspace.go grantFiles).
var runGrantRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// maxSandboxResponse bounds the runner's answer: evidence plus a base64 zip (default limits give
// about 20 MiB; this leaves room for operator-raised limits).
const maxSandboxResponse = 96 << 20

// hasSandbox reports whether a runner is configured, by Unix socket or by loopback address.
func (n *Node) hasSandbox() bool { return n.Cfg.SandboxSocket != "" || n.Cfg.SandboxAddr != "" }

// sandboxHTTP returns a client that reaches the runner. The URL's host is ignored: every
// connection goes to the configured socket or loopback address, never anywhere else (CWE-918).
func (n *Node) sandboxHTTP(timeout time.Duration) *http.Client {
	network, target := "unix", n.Cfg.SandboxSocket
	if n.Cfg.SandboxAddr != "" {
		network, target = "tcp4", n.Cfg.SandboxAddr
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, target)
		},
		DisableKeepAlives: true,
	}}
}

// sandboxInfo returns the runner's GET /v1/sandbox/info, or nil when there is no runner or it
// does not answer. Sent as "sandbox" in capabilities, so the gateway knows this peer can run jobs.
func (n *Node) sandboxInfo() map[string]any {
	if !n.hasSandbox() {
		return nil
	}
	res, err := n.sandboxHTTP(3 * time.Second).Get("http://sandbox/v1/sandbox/info")
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	var info map[string]any
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&info) != nil {
		return nil
	}
	return info
}

// sandboxRecheck is how often Cycle asks the runner whether it is still there.
const sandboxRecheck = 30 * time.Second

// refreshSandbox re-sends capabilities when the runner has appeared or gone since they were last
// sent, so the gateway stops routing runs to a runner that stopped (or starts once it is up,
// whichever container started first). At most one info request per sandboxRecheck.
func (n *Node) refreshSandbox() {
	if !n.hasSandbox() {
		return
	}
	if !n.servesTools() {
		return // a models node reports no tool records (role.go), so there is nothing to refresh
	}
	now := time.Now().UnixNano()
	if last := n.sandboxCheck.Load(); last != 0 && now-last < int64(sandboxRecheck) {
		return
	}
	n.sandboxCheck.Store(now)
	if (n.sandboxInfo() != nil) != n.sandboxUp.Load() {
		_, _ = n.authed("/v1/node/capabilities", n.Capabilities()) // best effort; retried next check
	}
}

// handleRunJob applies the node's own policy, then forwards e to the runner in the background.
func (n *Node) handleRunJob(e *Envelope, cmd map[string]any) {
	cid := str(cmd, "command_id")
	body := sub(cmd, "run_job")
	if !n.hasSandbox() {
		// SECURITY: deny by default; this node has no sandbox (CM-7).
		n.result(cid, false, "permission_denied", "sandbox_disabled", nil)
		return
	}
	if n.Cfg.Mode == "DISABLED" {
		n.result(cid, false, "permission_denied", "disabled", nil)
		return
	}
	// The same origin rule as run_inference: PRIVATE serves owner, TRUSTED owner|trusted,
	// ADMIN_ONLY admin, PUBLIC anyone.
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
	inputs, grant, err := parseRunInputs(body)
	if err != nil {
		n.result(cid, false, "invalid_argument", err.msg, nil)
		return
	}
	// A snapshot of a project copy (sandbox workspace tools, sandbox_workspace.go).
	ws, err := parseRunWorkspace(body)
	if err != nil {
		n.result(cid, false, err.code, err.msg, nil)
		return
	}
	if ws != nil && n.Workspaces == nil {
		// SECURITY: no copies without workspace sync; refused before the runner is busied (AC-3).
		n.result(cid, false, "failed_precondition", "workspace sync is off on this node", nil)
		return
	}
	if !n.sandboxBusy.CompareAndSwap(false, true) {
		n.result(cid, false, "resource_exhausted", "sandbox busy", nil)
		return
	}
	wall := int(num(body, "wall_s"))
	if wall <= 0 || wall > 3600 {
		wall = 3600
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.forwardRunJob(cid, e, inputs, grant, ws, time.Duration(wall+30)*time.Second)
	}()
}

// parseRunInputs validates the optional inputs list and input_grant of a run_job body.
//
// The paths are not used on the node: the content is downloaded to files named by position, and
// the runner validates the paths (spec.go). SECURITY: digest, file id, size, count and total are
// checked before any download (CWE-20, CWE-770).
func parseRunInputs(body map[string]any) ([]syncFile, string, *syncErr) {
	raw, has := body["inputs"]
	if !has || raw == nil {
		return nil, "", nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) > maxRunInputs {
		return nil, "", failSync("invalid_argument", "inputs must be a list of at most 256")
	}
	grant := str(body, "input_grant")
	if len(list) > 0 && !runGrantRe.MatchString(grant) {
		return nil, "", failSync("invalid_argument", "input_grant is invalid")
	}
	files := make([]syncFile, 0, len(list))
	var total int64
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, "", failSync("invalid_argument", "inputs[] must be objects")
		}
		f := syncFile{Path: str(m, "path"), SHA256: str(m, "sha256"), FileID: str(m, "file_id")}
		size, okSize := m["bytes"].(float64)
		if !okSize || size < 0 || size != float64(int64(size)) {
			return nil, "", failSync("invalid_argument", "inputs[].bytes is invalid")
		}
		f.Bytes = int64(size)
		if !syncSHA256Re.MatchString(f.SHA256) || !syncFileIDRe.MatchString(f.FileID) {
			return nil, "", failSync("invalid_argument", "inputs[] has an invalid sha256 or file_id")
		}
		if total += f.Bytes; total > maxRunInputBytes {
			return nil, "", failSync("invalid_argument", "inputs are larger than this node accepts")
		}
		files = append(files, f)
	}
	return files, grant, nil
}

// fetchRunInputs downloads the inputs of one job and returns their content in base64, in the
// order of the signed list. Failures are reported with a fixed message: "aborted" when an input
// changed or went away on the gateway, "unavailable" otherwise.
//
// SECURITY: the files live in a private folder (0700, os.MkdirTemp) only until they are read
// back, and the folder is removed whatever happens (CWE-377, CWE-459). fetchSyncFile reads at
// most the signed size plus one byte and checks the SHA-256 (CWE-400, CWE-345).
func (n *Node) fetchRunInputs(inputs []syncFile, grant string) ([]string, *syncErr) {
	dir, err := os.MkdirTemp("", "p2p-run-inputs-")
	if err != nil {
		return nil, failSync("unavailable", "run inputs could not be stored")
	}
	defer os.RemoveAll(dir)
	data := make([]string, 0, len(inputs))
	for i, f := range inputs {
		dst := filepath.Join(dir, strconv.Itoa(i))
		if err := n.fetchSyncFile(dst, f, grant); err != nil {
			var se *syncErr
			if errors.As(err, &se) && (se.code == "aborted" || se.code == "data_loss" || se.code == "permission_denied") {
				return nil, failSync("aborted", "a run input changed or is no longer granted")
			}
			return nil, failSync("unavailable", "run inputs could not be downloaded")
		}
		b, err := os.ReadFile(dst)
		_ = os.Remove(dst)
		if err != nil || int64(len(b)) != f.Bytes {
			return nil, failSync("unavailable", "run inputs could not be stored")
		}
		data = append(data, base64.StdEncoding.EncodeToString(b))
	}
	return data, nil
}

func (n *Node) forwardRunJob(cid string, e *Envelope, inputs []syncFile, grant string, ws *runWorkspace, timeout time.Duration) {
	// The runner is free before its answer leaves: a caller that sends the next job as soon as it reads the answer was
	// sometimes refused as busy. SECURITY: this goroutine frees the runner exactly once; a second time could free it
	// while the next job already holds it, and two jobs would run at once (CWE-362, CWE-770).
	freed := false
	free := func() {
		if !freed {
			freed = true
			n.sandboxBusy.Store(false)
		}
	}
	defer free()
	done := func(cid string, ok bool, code, text string, extra map[string]any) {
		free()
		n.result(cid, ok, code, text, extra)
	}
	msg := map[string]any{"envelope": e}
	if len(inputs) > 0 {
		data, ferr := n.fetchRunInputs(inputs, grant)
		if ferr != nil {
			done(cid, false, ferr.code, ferr.msg, nil)
			return
		}
		msg["input_data"] = data
	}
	if ws != nil {
		// The copy is read (under its lock) just before the job is sent; the lock is not held
		// while the job runs, because the runner has its own copy of the files by then.
		files, serr := n.snapshotWorkspace(ws)
		if serr != nil {
			done(cid, false, serr.code, serr.msg, nil)
			return
		}
		msg["workspace_files"] = files
	}
	out, code, text := n.sandboxCall("/v1/sandbox/run", msg, timeout, maxSandboxResponse, "sandbox refused the job")
	if out == nil {
		done(cid, false, code, text, nil)
		return
	}
	res := map[string]any{"evidence": out["evidence"], "artifact_zip_b64": out["artifact_zip_b64"]}
	if att, ok := out["lab_attestation"].(map[string]any); ok {
		// The runner's signed lab attestation (ADR-063), passed unchanged: the gateway verifies it
		// against the key it pinned from the runner's info record, so the node cannot forge it.
		res["lab_attestation"] = att
	}
	done(cid, true, "", "", map[string]any{"result": res})
}

// cancelTimeout bounds a forwarded cancel_run: the runner answers at once (it only signals the
// running job), so a slow answer means the runner is stuck and the node gives up.
const cancelTimeout = 10 * time.Second

// handleCancelRun forwards a gateway-signed cancel_run to the runner in the background and
// reports {"cancelled": bool} (false when that job is not running, for example because it already
// ended). It is accepted in every mode: stopping a job never starts work, and a node switched to
// DISABLED while a job runs must still be able to stop it.
//
// SECURITY: the node does not decide which job stops. It passes the signed envelope unchanged and
// the runner verifies the signature, the replay cache and the job id (CWE-345, CWE-284). Deny by
// default without a sandbox socket (CM-7). The answer is size-bounded (CWE-770).
func (n *Node) handleCancelRun(e *Envelope, cmd map[string]any) {
	cid := str(cmd, "command_id")
	if !n.hasSandbox() {
		n.result(cid, false, "permission_denied", "sandbox_disabled", nil)
		return
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		req, _ := json.Marshal(map[string]any{"envelope": e})
		res, err := n.sandboxHTTP(cancelTimeout).Post("http://sandbox/v1/sandbox/cancel", "application/json", bytes.NewReader(req))
		if err != nil {
			n.result(cid, false, "unavailable", "sandbox unreachable", nil)
			return
		}
		defer res.Body.Close()
		var out map[string]any
		if json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&out) != nil {
			n.result(cid, false, "internal", "sandbox answer invalid", nil)
			return
		}
		if ok, _ := out["ok"].(bool); !ok || res.StatusCode != 200 {
			code := "internal"
			if em, _ := out["error"].(map[string]any); em != nil {
				if c, _ := em["code"].(string); validCodes[c] {
					code = c
				}
			}
			// A fixed message: never the runner's raw text (CWE-209).
			n.result(cid, false, code, "sandbox refused the cancel", nil)
			return
		}
		cancelled, _ := out["cancelled"].(bool)
		n.result(cid, true, "", "", map[string]any{"result": map[string]any{"cancelled": cancelled}})
	}()
}

var validCodes = map[string]bool{"invalid_argument": true, "permission_denied": true, "unauthenticated": true,
	"expired": true, "replay": true, "resource_exhausted": true, "internal": true, "unavailable": true,
	"not_found": true, "aborted": true, "failed_precondition": true,
	// An offline lab runner (ADR-063) stopped a lab because an egress canary failed.
	"lab_egress_detected": true}
