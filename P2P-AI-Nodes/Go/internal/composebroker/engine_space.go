package composebroker

// engine_space.go -- the Docker Engine API calls that spaces need besides those of a compose test (engine.go):
// commands with input, pause and resume, files put into a stopped container, snapshots, and what runtimes the engine
// has (docs/features/peer-spaces.md).
//
// Inputs / trust boundary: as in engine.go. The engine is the provider's own; what a container prints is written by a
// stranger, so every answer is read through a limit (CWE-770).
//
// SECURITY controls:
//   - A command is never privileged and always names its user (CIS Docker 5.22, 5.23; NIST AC-6).
//   - Commands are argument lists. The few that use a shell pass every value as a positional argument, never inside
//     the script text (CWE-78).
//   - Error bodies of the engine are never passed on (CWE-209).
//
// Dependencies: Go standard library only.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ExecSpec is one command in a running container.
type ExecSpec struct {
	Cmd        []string
	Env        []string
	Dir        string
	User       string
	Stdin      []byte
	Max        int  // bytes of output kept (the start of it)
	StdoutOnly bool // drop the error stream (file contents)
	// OnOutput, when set, gets the first bytes as they arrive (the space's Exec reads the process id from them).
	OnOutput func([]byte)
}

// ExecOutcome is what a command left.
type ExecOutcome struct {
	Output []byte
	Cut    bool
	Code   int
}

// hijackExec creates an exec in container id and starts it on a connection of its own, which then carries the input
// (raw) and the output (frames). It returns the connection, a reader that may already hold output, and the exec's ID.
func (e *Engine) hijackExec(ctx context.Context, id string, sp ExecSpec, stdin bool) (net.Conn, *bufio.Reader, string, error) {
	var created struct {
		ID string `json:"Id"`
	}
	body := map[string]any{"Cmd": sp.Cmd, "AttachStdout": true, "AttachStderr": !sp.StdoutOnly, "AttachStdin": stdin,
		"Tty": false, "Privileged": false}
	if len(sp.Env) > 0 {
		body["Env"] = sp.Env
	}
	if sp.Dir != "" {
		body["WorkingDir"] = sp.Dir
	}
	if sp.User != "" {
		body["User"] = sp.User
	}
	if err := e.call(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/exec", nil, body, &created, 201); err != nil {
		return nil, nil, "", err
	}
	req, err := e.request(ctx, http.MethodPost, "/exec/"+url.PathEscape(created.ID)+"/start", nil,
		map[string]any{"Detach": false, "Tty": false})
	if err != nil {
		return nil, nil, "", err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", e.sock)
	if err != nil {
		return nil, nil, "", err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, nil, "", err
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, nil, "", err
	}
	if res.StatusCode != http.StatusSwitchingProtocols && res.StatusCode != http.StatusOK {
		conn.Close()
		return nil, nil, "", &APIError{Status: res.StatusCode, Op: "POST exec"}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, created.ID, nil
}

// frameReader takes the output frames of an exec apart and returns their data (see readStream).
type frameReader struct {
	r    *bufio.Reader
	left int64
	skip bool
	only bool // only the standard output (stream 1)
}

func (f *frameReader) Read(p []byte) (int, error) {
	for f.left == 0 || f.skip {
		if f.left > 0 {
			n, err := io.CopyN(io.Discard, f.r, f.left)
			f.left -= n
			if err != nil {
				return 0, err
			}
		}
		var hdr [8]byte
		if _, err := io.ReadFull(f.r, hdr[:]); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				err = io.EOF
			}
			return 0, err
		}
		f.left = int64(binary.BigEndian.Uint32(hdr[4:]))
		f.skip = f.only && hdr[0] != 1
	}
	if int64(len(p)) > f.left {
		p = p[:f.left]
	}
	n, err := f.r.Read(p)
	f.left -= int64(n)
	return n, err
}

// ExecIO runs a command with input and returns the start of its output and its exit code. When ctx ends first it
// returns what was read so far and ctx's error; the process may still run (the caller ends it, space.go).
func (e *Engine) ExecIO(ctx context.Context, id string, sp ExecSpec) (ExecOutcome, error) {
	out := ExecOutcome{Code: -1}
	conn, br, eid, err := e.hijackExec(ctx, id, sp, len(sp.Stdin) > 0)
	if err != nil {
		return out, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if len(sp.Stdin) > 0 {
		go func() {
			// The end of the input is told by closing this half of the connection; an error means the command ended
			// without reading everything, which its exit code reports.
			_, _ = conn.Write(sp.Stdin)
			if c, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = c.CloseWrite()
			}
		}()
	}
	fr := &frameReader{r: br, only: sp.StdoutOnly}
	buf := make([]byte, 32<<10)
	for {
		n, err := fr.Read(buf)
		if n > 0 {
			if sp.OnOutput != nil {
				sp.OnOutput(buf[:n])
			}
			// SECURITY: a bounded amount is kept; the rest is read and dropped so the command can end (CWE-770).
			if room := sp.Max - len(out.Output); n > room {
				out.Cut = true
				n = max(room, 0)
			}
			out.Output = append(out.Output, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	var info struct {
		Running  bool `json:"Running"`
		ExitCode int  `json:"ExitCode"`
	}
	for i := 0; i < 50; i++ {
		if err := e.call(ctx, http.MethodGet, "/exec/"+url.PathEscape(eid)+"/json", nil, nil, &info, 200); err != nil {
			return out, err
		}
		if !info.Running {
			break
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	out.Code = info.ExitCode
	return out, nil
}

// execConn is a network connection made of an exec's input and output (the preview's way into a space).
type execConn struct {
	net.Conn
	fr *frameReader
}

func (c *execConn) Read(p []byte) (int, error) { return c.fr.Read(p) }

// DialExec runs cmd in container id as user (empty = the container's) and returns its input and output as a connection, once the command wrote the byte
// 'K' (relay-dial writes it when its own connection stands).
func (e *Engine) DialExec(ctx context.Context, id, user string, cmd []string) (net.Conn, error) {
	conn, br, _, err := e.hijackExec(ctx, id, ExecSpec{Cmd: cmd, User: user, StdoutOnly: true}, true)
	if err != nil {
		return nil, err
	}
	c := &execConn{Conn: conn, fr: &frameReader{r: br, only: true}}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ok [1]byte
	if _, err := io.ReadFull(c, ok[:]); err != nil || ok[0] != 'K' {
		conn.Close()
		return nil, errors.New("nothing accepts connections there")
	}
	_ = conn.SetReadDeadline(time.Time{})
	return c, nil
}

// PauseContainer freezes a container's processes; one that is already frozen is fine.
func (e *Engine) PauseContainer(ctx context.Context, id string) error {
	return e.call(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/pause", nil, nil, nil, 204, 304, 409)
}

// UnpauseContainer lets a frozen container go on; one that is not frozen is fine.
func (e *Engine) UnpauseContainer(ctx context.Context, id string) error {
	return e.call(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/unpause", nil, nil, nil, 204, 304, 409, 500)
}

// MakeDirs creates folders in a container that has not started, owned by uid.
// SECURITY: the archive is built here from fixed names; nothing a stranger wrote is unpacked by the engine (which
// runs as root), so its archive code never sees hostile input (CWE-22).
func (e *Engine) MakeDirs(ctx context.Context, id string, uid int, dirs ...string) error {
	hs := make([]*tar.Header, 0, len(dirs))
	for _, d := range dirs {
		hs = append(hs, &tar.Header{Name: strings.Trim(d, "/") + "/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: uid, Gid: uid})
	}
	return e.putArchive(ctx, id, hs, nil)
}

// PutProgram writes data as an executable file that only root could change, into a container that has not started.
func (e *Engine) PutProgram(ctx context.Context, id, path string, data []byte) error {
	return e.putArchive(ctx, id, []*tar.Header{{Name: strings.Trim(path, "/"), Typeflag: tar.TypeReg, Mode: 0o555, Size: int64(len(data))}}, data)
}

// putArchive unpacks hs at the container's root; data is the content of the last entry.
func (e *Engine) putArchive(ctx context.Context, id string, hs []*tar.Header, data []byte) error {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, h := range hs {
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
	}
	if _, err := tw.Write(data); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	req, err := e.request(ctx, http.MethodPut, "/containers/"+url.PathEscape(id)+"/archive", url.Values{"path": {"/"}}, nil)
	if err != nil {
		return err
	}
	req.Body, req.ContentLength = io.NopCloser(&b), int64(b.Len())
	req.Header.Set("Content-Type", "application/x-tar")
	res, err := e.hc.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	res.Body.Close()
	if res.StatusCode != 200 {
		return &APIError{Status: res.StatusCode, Op: "PUT archive"}
	}
	return nil
}

// Commit saves a container's own layer as a local image with labels and returns the image's ID. The container is
// frozen while it is read.
func (e *Engine) Commit(ctx context.Context, id string, labels map[string]string) (string, error) {
	var out struct {
		ID string `json:"Id"`
	}
	err := e.call(ctx, http.MethodPost, "/commit", url.Values{"container": {id}, "pause": {"1"}},
		map[string]any{"Labels": labels}, &out, 201)
	return out.ID, err
}

// LabelledImage is an image with one of the broker's labels.
type LabelledImage struct {
	ID      string            `json:"Id"`
	Labels  map[string]string `json:"Labels"`
	Created int64             `json:"Created"`
	Size    int64             `json:"Size"`
	Tags    []string          `json:"RepoTags"`
	Digests []string          `json:"RepoDigests"`
}

// ListImages returns the images with label.
func (e *Engine) ListImages(ctx context.Context, label string) ([]LabelledImage, error) {
	var out []LabelledImage
	err := e.call(ctx, http.MethodGet, "/images/json", labelFilter(label), nil, &out, 200)
	return out, err
}

// LabelledContainer is a container of a space as the engine lists it.
type LabelledContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Labels map[string]string `json:"Labels"`
	State  string            `json:"State"`
}

// ListContainersFull is ListContainers with names, labels and state.
func (e *Engine) ListContainersFull(ctx context.Context, label string) ([]LabelledContainer, error) {
	q := labelFilter(label)
	q.Set("all", "1")
	var out []LabelledContainer
	err := e.call(ctx, http.MethodGet, "/containers/json", q, nil, &out, 200)
	return out, err
}

// NamedNetwork is a network of a space as the engine lists it.
type NamedNetwork struct {
	ID     string            `json:"Id"`
	Name   string            `json:"Name"`
	Labels map[string]string `json:"Labels"`
}

// ListNetworksFull is ListNetworks with names and labels.
func (e *Engine) ListNetworksFull(ctx context.Context, label string) ([]NamedNetwork, error) {
	var out []NamedNetwork
	err := e.call(ctx, http.MethodGet, "/networks", labelFilter(label), nil, &out, 200)
	return out, err
}

// Runtimes returns the container runtimes the engine knows, each with the arguments it was registered with.
func (e *Engine) Runtimes(ctx context.Context) (map[string][]string, error) {
	var out struct {
		Runtimes map[string]struct {
			Args []string `json:"runtimeArgs"`
		} `json:"Runtimes"`
	}
	if err := e.call(ctx, http.MethodGet, "/info", nil, nil, &out, 200); err != nil {
		return nil, err
	}
	names := make(map[string][]string, len(out.Runtimes))
	for n, r := range out.Runtimes {
		names[n] = r.Args
	}
	return names, nil
}

// ContainerImage returns the ID of the image that container id runs.
func (e *Engine) ContainerImage(ctx context.Context, id string) (string, error) {
	var out struct {
		Image string `json:"Image"`
	}
	err := e.call(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil, nil, &out, 200)
	return out.Image, err
}
