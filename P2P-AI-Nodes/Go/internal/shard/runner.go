package shard

// runner.go -- runs p2p_stage_head once for one chat request (head.mode "per_request"; resident.go is the default).
//
// Purpose: write the gateway's plan and the chat turns to owner-only temp files, start p2p_stage_head with a fixed
//   argument vector built from the config, wait for it under a deadline and return its text.
// Inputs / trust boundaries: the plan (opaque base64, verified by the head) and the turns (already validated by the
//   server) are attacker-influenced data; they only ever reach the head as file contents, never as arguments.
//   The head's stdout is model text (untrusted, control characters already stripped by the head); its stderr is
//   status lines (sanitized by the head) that are reduced further before they are logged.
// Security controls: no shell, exec of a configured binary with a fixed argv (CWE-78); the prompt is never on the
//   command line (CWE-214) and never logged (CWE-532); private temp dir and 0600 files created with O_EXCL,
//   removed after the run (CWE-377, CWE-379); bounded stdout/stderr (CWE-400); run deadline with kill and a
//   wait delay so a stuck head cannot hold the node (CWE-400, NIST SC-5).
// Dependencies: Go standard library only.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RunError is a failed head run: ExitCode is the head's exit code (1 runtime, 2 config or plan) or -1 when it did
// not exit normally (killed at the deadline, could not start). Detail is a short, sanitized status line.
type RunError struct {
	ExitCode int
	Detail   string
}

func (e *RunError) Error() string {
	return fmt.Sprintf("p2p_stage_head exit %d: %s", e.ExitCode, e.Detail)
}

// HeadRunner is the real Runner: it executes cfg.Head.Binary.
type HeadRunner struct {
	Cfg *Config
	// TempDir is where per-run directories are made ("" = the OS temp dir). Keep it on a local, owner-only disk.
	TempDir string
}

// capBuffer keeps at most max bytes and remembers that more came (the rest is dropped, so the child never blocks).
type capBuffer struct {
	b        []byte
	max      int
	overflow bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	room := c.max - len(c.b)
	if room < len(p) {
		c.overflow = true
		if room > 0 {
			c.b = append(c.b, p[:room]...)
		}
		return len(p), nil
	}
	c.b = append(c.b, p...)
	return len(p), nil
}

// Args builds the head's argument vector for one run. planPath and promptPath are the per-run files.
// SECURITY: every value comes from the validated config or is a path this process created; nothing from the
// request is an argument (CWE-78, CWE-88).
func (h *HeadRunner) Args(planPath, promptPath string, maxNew int) []string {
	a := commonArgs(h.Cfg)
	return append(a, "--plan", planPath, "--prompt-file", promptPath, "--max-new-tokens", strconv.Itoa(maxNew))
}

// commonArgs are the flags both modes pass: TLS and identity files, the model pin and the stage settings.
// SECURITY: config values only (CWE-78, CWE-88).
func commonArgs(c *Config) []string {
	var a []string
	if c.Head.Connect != "" {
		a = append(a, "--connect", c.Head.Connect)
	}
	a = append(a,
		"--ca", c.Head.CA, "--cert", c.Head.Cert, "--key", c.Head.Key,
		"--peer-id", c.Head.PeerID, "--identity-seed", c.Head.IdentitySeed, "--trust", c.Head.Trust)
	peers := make([]string, 0, len(c.Head.Next))
	for p := range c.Head.Next {
		peers = append(peers, p)
	}
	sort.Strings(peers) // a stable command line
	for _, p := range peers {
		a = append(a, "--next", p+"="+c.Head.Next[p])
	}
	if codec := c.Head.ActivationCodec; codec != "" && codec != "none" {
		a = append(a, "--activation-codec", codec)
		if codec == "f16" { // half-size activations exist from stage protocol 2 on
			a = append(a, "--protocol-range", "1:2")
		}
	}
	for _, g := range c.Head.TrustedGateways {
		a = append(a, "--trusted-gateway", g)
	}
	if c.Head.CRL != "" {
		a = append(a, "--crl", c.Head.CRL)
	}
	if c.Head.TrustDomain != "" {
		a = append(a, "--trust-domain", c.Head.TrustDomain)
	}
	a = append(a, "--model", c.Model.Path, "--model-sha256", strings.ToLower(c.Model.SHA256),
		"--prompt-format", "chatml", "--n-ctx", strconv.Itoa(c.Head.NCtx),
		"--backend", c.Head.Backend, "--gpu-device", strconv.Itoa(c.Head.GPUDevice),
		"--recv-timeout-ms", strconv.Itoa(c.Head.RecvTimeoutMS))
	if c.Head.Threads > 0 {
		a = append(a, "--threads", strconv.Itoa(c.Head.Threads))
	}
	// The stage programs refuse model files over 8 GiB unless told otherwise (CWE-770). The file here is the
	// operator's own, pinned by model.sha256 and hashed by the head on every run, so the cap is raised to exactly
	// its size: a 32B model (about 20 GB) loads, and nothing larger than the pinned file can.
	if st, err := os.Stat(c.Model.Path); err == nil && st.Mode().IsRegular() && st.Size() > DefaultMaxModelBytes {
		a = append(a, "--max-model-bytes", strconv.FormatInt(st.Size(), 10))
	}
	return a
}

// DefaultMaxModelBytes is the stage programs' own --max-model-bytes default (8 GiB).
const DefaultMaxModelBytes = 8 << 30

// ChatPromptFile renders turns in p2p_stage_head's --prompt-format chatml file format: one "ROLE<TAB>BASE64" line
// per turn. SECURITY: content is base64, so no text in it can start a new turn or a ChatML marker (CWE-74).
func ChatPromptFile(turns []Turn) []byte {
	var b strings.Builder
	for _, t := range turns {
		b.WriteString(t.Role)
		b.WriteByte('\t')
		b.WriteString(base64.StdEncoding.EncodeToString([]byte(t.Content)))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// writePrivate creates path exclusively with mode 0600 and writes data. SECURITY: O_EXCL refuses a pre-placed
// file or link (CWE-377, CWE-59).
func writePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

var (
	doneRe   = regexp.MustCompile(`stage head: done tokens=(\d{1,7})`)
	promptRe = regexp.MustCompile(`prompt_tokens=(\d{1,7})`)
	safeRe   = regexp.MustCompile(`[^A-Za-z0-9 ._:=/\[\]()'-]`)
)

// lastErrorLine returns the head's last "error:" line (or last line), restricted to a safe character set and
// 300 bytes. SECURITY: the head already sanitizes; this is a second filter before logging (CWE-117).
func lastErrorLine(stderr []byte) string {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	pick := ""
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(lines[i], "error:") {
			pick = lines[i]
			break
		}
	}
	if pick == "" && len(lines) > 0 {
		pick = lines[len(lines)-1]
	}
	pick = safeRe.ReplaceAllString(pick, "?")
	if len(pick) > 300 {
		pick = pick[:300]
	}
	return pick
}

// Run implements Runner.
func (h *HeadRunner) Run(ctx context.Context, planB64 string, turns []Turn, maxNew int) (*RunResult, error) {
	prompt := ChatPromptFile(turns)
	if len(prompt) > MaxPromptBytes {
		return nil, &RunError{ExitCode: -1, Detail: "prompt too large"}
	}
	// SECURITY: MkdirTemp makes a fresh 0700 directory with a random name (CWE-377).
	dir, err := os.MkdirTemp(h.TempDir, "p2pshard-")
	if err != nil {
		return nil, &RunError{ExitCode: -1, Detail: "cannot create the run directory"}
	}
	// SECURITY: the prompt and plan are removed after every run, success or not (CWE-459, CWE-532).
	defer os.RemoveAll(dir)
	planPath, promptPath := filepath.Join(dir, "plan.b64"), filepath.Join(dir, "prompt.chat")
	if err := writePrivate(planPath, []byte(planB64)); err != nil {
		return nil, &RunError{ExitCode: -1, Detail: "cannot write the plan file"}
	}
	if err := writePrivate(promptPath, prompt); err != nil {
		return nil, &RunError{ExitCode: -1, Detail: "cannot write the prompt file"}
	}
	// SECURITY: exec.CommandContext runs the binary directly, no shell (CWE-78); killed at the deadline.
	bin, pre := h.Cfg.HeadCommand() // ADR-038 E5: C++ head or `nexus-runtime stage head`
	cmd := exec.CommandContext(ctx, bin, append(pre, h.Args(planPath, promptPath, maxNew)...)...)
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second // close pipes and give up waiting this long after the kill
	stdout := &capBuffer{max: MaxOutputBytes}
	stderr := &capBuffer{max: MaxStderrBytes}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	if ctx.Err() != nil {
		return nil, &RunError{ExitCode: -1, Detail: "run deadline reached"}
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, &RunError{ExitCode: ee.ExitCode(), Detail: lastErrorLine(stderr.b)}
		}
		return nil, &RunError{ExitCode: -1, Detail: "could not start p2p_stage_head"}
	}
	if stdout.overflow {
		return nil, &RunError{ExitCode: 0, Detail: "answer larger than the output cap"}
	}
	res := &RunResult{Text: strings.TrimSuffix(string(stdout.b), "\n")}
	if m := doneRe.FindSubmatch(stderr.b); m != nil {
		res.EvalTokens, _ = strconv.Atoi(string(m[1]))
	}
	if m := promptRe.FindSubmatch(stderr.b); m != nil {
		res.PromptTokens, _ = strconv.Atoi(string(m[1]))
	}
	return res, nil
}
