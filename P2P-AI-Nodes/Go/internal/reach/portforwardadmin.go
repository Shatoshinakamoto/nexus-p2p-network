package reach

// portforwardadmin.go: the local operator's view of the open port forwards (plan row SHP-N15,
// docs/features/reach-port-forward.md): list them with who opened each one and when, and close one.
//
// The serving agent listens on a Unix socket in a directory only its own user can enter. `p2preach forwards list`
// and `p2preach forwards close` (and later a UI) talk to it:
//
//	client -> "LIST\n"            agent -> {"ok":true,"forwards":[{"id":..,"key_id":..,"port":..,"opened":..,...}]}
//	client -> "CLOSE <32 hex>\n"  agent -> {"ok":true,"closed":true|false}
//	anything else                 agent -> {"ok":false}
//
// Inputs / trust boundaries: the socket is a local trust boundary. Whoever can open it can see and close forwards,
// so access is by file permission alone: the directory must be closed to group and others and the socket is mode
// 0600. Bytes on the socket are still treated as untrusted (bounded line, strict shape).
// Outputs: one JSON line per request. It holds forward ids, key ids (hashes of public keys), ports, times and
// counters; never an address, key material or payload (CWE-200).
//
// Security controls:
//   - CWE-732, CWE-276, NIST AC-3, AC-6: the socket's directory must not be accessible by group or others (refused
//     otherwise, POSIX), and the socket is chmod 0600; no TCP listener, so nothing is reachable from the network.
//   - CWE-59, CWE-362: an existing path is replaced only when it is a socket that nobody answers on (a stale socket
//     of an agent that stopped); a regular file, a link or a live socket is never removed.
//   - CWE-20, CWE-400: one bounded request line per connection with a deadline; at most 4 connections at once.
//   - NIST AU-2: a close is written to the agent's audit log by PortForwardServer (reason=operator).
//
// Dependencies: Go standard library only.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// forwardAdminReply is every answer on the admin socket.
type forwardAdminReply struct {
	OK       bool              `json:"ok"`
	Forwards []PortForwardInfo `json:"forwards,omitempty"`
	Closed   *bool             `json:"closed,omitempty"`
}

// maxAdminReply bounds what a client reads: 64 forwards of well under 512 bytes each (CWE-400).
const maxAdminReply = 64 << 10

// ListenForwardAdmin opens the admin socket at path.
//
// Security: see the file header. The directory check comes first, so the socket never exists, even for a moment,
// where another user could reach it (CWE-732, CWE-362).
func ListenForwardAdmin(path string) (net.Listener, error) {
	if path == "" || !filepath.IsAbs(path) || len(path) > 100 { // sun_path is about 104-108 bytes
		return nil, errors.New("reach: the admin socket needs an absolute path of at most 100 characters")
	}
	dir := filepath.Dir(path)
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return nil, errors.New("reach: the admin socket's directory does not exist")
	}
	// SECURITY: owner-only directory (CWE-732). Windows has no POSIX modes; use a folder in the user's profile.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("reach: the admin socket's directory must not be accessible by group or others (chmod 700)")
	}
	if fi, err := os.Lstat(path); err == nil {
		// SECURITY: only a dead socket is replaced; never a file, a link or a live agent's socket (CWE-59).
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("reach: the admin socket path exists and is not a socket")
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = c.Close()
			return nil, errors.New("reach: another agent is using the admin socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, errors.New("reach: cannot replace the stale admin socket")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("reach: cannot check the admin socket path")
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, errors.New("reach: cannot open the admin socket")
	}
	if err := os.Chmod(path, 0o600); err != nil && runtime.GOOS != "windows" {
		_ = ln.Close()
		return nil, errors.New("reach: cannot set the admin socket's mode")
	}
	return ln, nil
}

// ServeForwardAdmin answers admin requests on ln for s until ctx ends; it closes ln (which removes the socket).
func ServeForwardAdmin(ctx context.Context, ln net.Listener, s *PortForwardServer) {
	defer ln.Close()
	go func() { <-ctx.Done(); _ = ln.Close() }()
	sem := make(chan struct{}, 4) // SECURITY: admin connections at once (CWE-770)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second)) // SECURITY: slow-client bound (CWE-400)
			line, err := readLine(newLineReader(c))
			var reply forwardAdminReply // the zero value is the refusal {"ok":false}
			if id, isClose := strings.CutPrefix(line, "CLOSE "); err == nil && line == "LIST" {
				reply = forwardAdminReply{OK: true, Forwards: s.List()}
				if reply.Forwards == nil {
					reply.Forwards = []PortForwardInfo{}
				}
			} else if err == nil && isClose && connIDRe.MatchString(id) { // SECURITY: exact id shape (CWE-20)
				closed := s.Close(id)
				reply = forwardAdminReply{OK: true, Closed: &closed}
			}
			b, _ := json.Marshal(reply)
			_, _ = c.Write(append(b, '\n'))
		}()
	}
}

// forwardAdminCall sends one request line to the agent at path and decodes its answer.
func forwardAdminCall(path, line string) (forwardAdminReply, error) {
	var reply forwardAdminReply
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return reply, errors.New("reach: no agent answers on the admin socket")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		return reply, errors.New("reach: the admin socket closed")
	}
	b, err := io.ReadAll(io.LimitReader(c, maxAdminReply+1))
	if err != nil || len(b) > maxAdminReply {
		return reply, errors.New("reach: bad answer on the admin socket")
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reply); err != nil || !reply.OK {
		return reply, errors.New("reach: bad answer on the admin socket")
	}
	return reply, nil
}

// ForwardAdminList asks the agent at the admin socket path for its open forwards.
func ForwardAdminList(path string) ([]PortForwardInfo, error) {
	r, err := forwardAdminCall(path, "LIST")
	return r.Forwards, err
}

// ForwardAdminClose asks the agent to close forward id; false means no such forward was open.
func ForwardAdminClose(path, id string) (bool, error) {
	if !connIDRe.MatchString(id) {
		return false, errors.New("reach: a forward id is 32 lowercase hex characters")
	}
	r, err := forwardAdminCall(path, "CLOSE "+id)
	if err != nil {
		return false, err
	}
	if r.Closed == nil {
		return false, errors.New("reach: bad answer on the admin socket")
	}
	return *r.Closed, nil
}
