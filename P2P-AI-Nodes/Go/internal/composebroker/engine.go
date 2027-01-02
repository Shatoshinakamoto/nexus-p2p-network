package composebroker

// engine.go -- a small Docker Engine API client over the engine's Unix socket (docs/features/compose-broker.md).
//
// Purpose: the broker needs about twenty Engine API calls (pull, inspect, create, start, wait, logs, exec, remove,
// networks, volumes). The Docker SDK for Go would add a large dependency tree for that, so this file speaks the
// documented HTTP API itself (https://docs.docker.com/reference/api/engine/).
//
// Inputs / trust boundary: the engine is trusted (it is the volunteer's own); its answers are still bounded in
// size, because a container's logs and an image's metadata come from the test (CWE-770). Every value sent is built
// by the runner from the plan; names and labels are fixed patterns with the test id.
//
// SECURITY controls:
//   - The API version is negotiated and capped (never above apiMax, never below apiMin), so a newer engine does
//     not get fields this client does not mean (NIST CM-6).
//   - No registry credentials are ever sent (no X-Registry-Auth): only public images are pulled (CWE-522).
//   - Every answer is read through a size limit; error bodies are never passed on (CWE-209).
//
// Dependencies: Go standard library only.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	apiMin       = "1.41" // Docker 20.10
	apiMax       = "1.47" // Docker 27; newer engines accept it (Docker 29 accepts 1.44 and above)
	maxJSONReply = 4 << 20
	maxPullBytes = 256 << 20 // progress messages of one pull
)

// Engine talks to one Docker engine.
type Engine struct {
	sock    string
	hc      *http.Client
	version string // negotiated API version, for example "1.47"
	// Server is the engine's own version ("29.0.1") and OS, filled by Negotiate.
	Server   string
	ServerOS string
}

// NewEngine returns a client for the engine at the Unix socket sock.
func NewEngine(sock string) *Engine {
	return &Engine{sock: sock, hc: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second,
	}}}
}

// APIError is an engine answer with a status code that the call did not expect.
type APIError struct {
	Status int
	Op     string
}

func (e *APIError) Error() string { return fmt.Sprintf("engine %s: status %d", e.Op, e.Status) }

// IsStatus reports whether err is an APIError with status code.
func IsStatus(err error, code int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == code
}

// versionLess compares "1.41" style versions.
func versionLess(a, b string) bool {
	am, an, _ := strings.Cut(a, ".")
	bm, bn, _ := strings.Cut(b, ".")
	x, _ := strconv.Atoi(am)
	y, _ := strconv.Atoi(bm)
	if x != y {
		return x < y
	}
	p, _ := strconv.Atoi(an)
	q, _ := strconv.Atoi(bn)
	return p < q
}

// Negotiate asks the engine for its API version and picks min(engine, apiMax). It fails for an engine older
// than apiMin.
func (e *Engine) Negotiate(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil)
	res, err := e.hc.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	res.Body.Close()
	v := res.Header.Get("Api-Version")
	if res.StatusCode != 200 || v == "" || len(v) > 10 {
		return errors.New("engine did not answer _ping")
	}
	if versionLess(v, apiMin) {
		return fmt.Errorf("engine API %s is older than %s", v, apiMin)
	}
	e.version = apiMax
	if versionLess(v, apiMax) {
		e.version = v
	}
	var ver struct {
		Version string
		Os      string
	}
	if err := e.call(ctx, http.MethodGet, "/version", nil, nil, &ver, 200); err != nil {
		return err
	}
	e.Server, e.ServerOS = ver.Version, ver.Os
	return nil
}

// APIVersion is the negotiated version ("" before Negotiate).
func (e *Engine) APIVersion() string { return e.version }

// request builds a request for path under the negotiated version.
func (e *Engine) request(ctx context.Context, method, path string, q url.Values, body any) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	u := "http://docker/v" + e.version + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// call sends one request and decodes a JSON answer into out (when not nil). ok lists the accepted status codes.
func (e *Engine) call(ctx context.Context, method, path string, q url.Values, body, out any, ok ...int) error {
	if e.version == "" {
		e.version = apiMin
	}
	req, err := e.request(ctx, method, path, q, body)
	if err != nil {
		return err
	}
	res, err := e.hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxJSONReply+1))
	if err != nil {
		return err
	}
	if len(data) > maxJSONReply {
		return errors.New("engine answer too large")
	}
	accepted := false
	for _, c := range ok {
		accepted = accepted || res.StatusCode == c
	}
	if !accepted {
		op, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
		return &APIError{Status: res.StatusCode, Op: method + " " + op}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Pull pulls ref (registry/path:tag or registry/path@digest) for platform (may be empty), anonymously.
// The engine streams JSON progress lines; an "error" line is a failed pull.
func (e *Engine) Pull(ctx context.Context, ref ImageRef, platform string) error {
	q := url.Values{"fromImage": {ref.Repo()}}
	if ref.Digest != "" {
		q.Set("tag", ref.Digest)
	} else {
		q.Set("tag", ref.Tag)
	}
	if platform != "" {
		q.Set("platform", platform)
	}
	req, err := e.request(ctx, http.MethodPost, "/images/create", q, nil)
	if err != nil {
		return err
	}
	res, err := e.hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return &PullError{Reason: pullReason(string(msg))}
	}
	sc := bufio.NewScanner(io.LimitReader(res.Body, maxPullBytes))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var line struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(sc.Bytes(), &line) == nil && line.Error != "" {
			return &PullError{Reason: pullReason(line.Error)}
		}
	}
	return sc.Err()
}

// PullError is a failed pull with a fixed reason word (the registry's own text is never passed on: CWE-209).
type PullError struct{ Reason string }

func (e *PullError) Error() string { return "pull failed: " + e.Reason }

// pullReason sorts a registry's error text into a fixed word: rate_limited, not_found, denied or pull.
func pullReason(msg string) string {
	m := strings.ToLower(msg)
	switch {
	case strings.Contains(m, "429") || strings.Contains(m, "toomanyrequests") || strings.Contains(m, "rate limit"):
		return "rate_limited"
	case strings.Contains(m, "not found") || strings.Contains(m, "manifest unknown") || strings.Contains(m, "no matching manifest"):
		return "not_found"
	case strings.Contains(m, "denied") || strings.Contains(m, "unauthorized"):
		return "denied"
	}
	return "pull"
}

// ImageInfo is the part of an image inspect the runner uses.
type ImageInfo struct {
	ID          string   `json:"Id"`
	RepoDigests []string `json:"RepoDigests"`
	Size        int64    `json:"Size"`
	Config      struct {
		Volumes map[string]any `json:"Volumes"`
	} `json:"Config"`
}

// InspectImage returns the image named name, or an APIError with status 404.
func (e *Engine) InspectImage(ctx context.Context, name string) (*ImageInfo, error) {
	var out ImageInfo
	if err := e.call(ctx, http.MethodGet, "/images/"+url.PathEscape(name)+"/json", nil, nil, &out, 200); err != nil {
		return nil, err
	}
	return &out, nil
}

// RemoveImage removes an image by ID; an image in use or already gone is not an error the caller can act on.
func (e *Engine) RemoveImage(ctx context.Context, id string) error {
	return e.call(ctx, http.MethodDelete, "/images/"+url.PathEscape(id), nil, nil, nil, 200, 404, 409)
}

// NetworkInfo is the part of a network inspect the runner checks.
type NetworkInfo struct {
	ID       string            `json:"Id"`
	Internal bool              `json:"Internal"`
	Options  map[string]string `json:"Options"`
	IPAM     struct {
		Config []struct {
			Gateway string `json:"Gateway"`
		} `json:"Config"`
	} `json:"IPAM"`
	Containers map[string]struct{} `json:"Containers"` // the running ones, by ID
}

// CreateNetwork makes an internal bridge without a host address (inhibit_ipv4) and without IPv6.
func (e *Engine) CreateNetwork(ctx context.Context, name string, labels map[string]string) (string, error) {
	body := map[string]any{"Name": name, "Driver": "bridge", "Internal": true, "EnableIPv6": false,
		"Attachable": false, "CheckDuplicate": true, "Labels": labels,
		"Options": map[string]string{"com.docker.network.bridge.inhibit_ipv4": "true"}}
	var out struct {
		ID string `json:"Id"`
	}
	if err := e.call(ctx, http.MethodPost, "/networks/create", nil, body, &out, 201); err != nil {
		return "", err
	}
	return out.ID, nil
}

// InspectNetwork returns a network's settings.
func (e *Engine) InspectNetwork(ctx context.Context, id string) (*NetworkInfo, error) {
	var out NetworkInfo
	if err := e.call(ctx, http.MethodGet, "/networks/"+url.PathEscape(id), nil, nil, &out, 200); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConnectNetwork attaches a created container to one more network under aliases.
func (e *Engine) ConnectNetwork(ctx context.Context, network, container string, aliases []string) error {
	body := map[string]any{"Container": container, "EndpointConfig": map[string]any{"Aliases": aliases}}
	return e.call(ctx, http.MethodPost, "/networks/"+url.PathEscape(network)+"/connect", nil, body, nil, 200)
}

// DisconnectNetwork takes a container off a network.
func (e *Engine) DisconnectNetwork(ctx context.Context, network, container string) error {
	body := map[string]any{"Container": container, "Force": true}
	return e.call(ctx, http.MethodPost, "/networks/"+url.PathEscape(network)+"/disconnect", nil, body, nil, 200)
}

// CreateVolume makes a local volume backed by tmpfs of size bytes, so a test never writes a volume to the disk.
func (e *Engine) CreateVolume(ctx context.Context, name string, labels map[string]string, size int64) error {
	body := map[string]any{"Name": name, "Driver": "local", "Labels": labels,
		"DriverOpts": map[string]string{"type": "tmpfs", "device": "tmpfs",
			"o": "size=" + strconv.FormatInt(size, 10) + ",nosuid,nodev"}}
	return e.call(ctx, http.MethodPost, "/volumes/create", nil, body, nil, 201)
}

// CreateContainer creates a container from body under name.
func (e *Engine) CreateContainer(ctx context.Context, name, platform string, body map[string]any) (string, error) {
	q := url.Values{"name": {name}}
	if platform != "" {
		q.Set("platform", platform)
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := e.call(ctx, http.MethodPost, "/containers/create", q, body, &out, 201); err != nil {
		return "", err
	}
	return out.ID, nil
}

// StartContainer starts a created container.
func (e *Engine) StartContainer(ctx context.Context, id string) error {
	return e.call(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/start", nil, nil, nil, 204, 304)
}

// ContainerState is the part of a container inspect the runner reports.
type ContainerState struct {
	Status    string `json:"Status"` // created | running | exited | dead | ...
	ExitCode  int    `json:"ExitCode"`
	OOMKilled bool   `json:"OOMKilled"`
	Health    *struct {
		Status string `json:"Status"` // starting | healthy | unhealthy
	} `json:"Health"`
}

// ContainerInfo is a container inspect: its state and, with size, the bytes written to its own layer.
type ContainerInfo struct {
	ID     string         `json:"Id"`
	State  ContainerState `json:"State"`
	SizeRw int64          `json:"SizeRw"`
	Config struct {
		Tty    bool              `json:"Tty"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	NetworkSettings struct {
		Networks map[string]struct {
			Aliases   []string `json:"Aliases"`
			IPAddress string   `json:"IPAddress"`
		} `json:"Networks"` // by network name
	} `json:"NetworkSettings"`
}

// InspectContainer returns a container's state (and SizeRw when size is true).
func (e *Engine) InspectContainer(ctx context.Context, id string, size bool) (*ContainerInfo, error) {
	var q url.Values
	if size {
		q = url.Values{"size": {"1"}}
	}
	var out ContainerInfo
	if err := e.call(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", q, nil, &out, 200); err != nil {
		return nil, err
	}
	return &out, nil
}

// WaitContainer blocks until the container is not running and returns its exit code.
func (e *Engine) WaitContainer(ctx context.Context, id string) (int, error) {
	var out struct {
		StatusCode int `json:"StatusCode"`
	}
	err := e.call(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/wait",
		url.Values{"condition": {"not-running"}}, nil, &out, 200)
	return out.StatusCode, err
}

// Logs returns the end of a container's output (stdout and stderr), at most max bytes, and whether it was cut.
func (e *Engine) Logs(ctx context.Context, id string, tty bool, max int) (string, bool, error) {
	q := url.Values{"stdout": {"1"}, "stderr": {"1"}, "tail": {"400"}}
	req, err := e.request(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/logs", q, nil)
	if err != nil {
		return "", false, err
	}
	res, err := e.hc.Do(req)
	if err != nil {
		return "", false, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", false, &APIError{Status: res.StatusCode, Op: "GET logs"}
	}
	// The tail is at most 400 lines; read a bounded amount and keep the end.
	data, err := readStream(res.Body, tty, 4<<20)
	if err != nil {
		return "", false, err
	}
	if len(data) > max {
		return string(data[len(data)-max:]), true, nil
	}
	return string(data), false, nil
}

// readStream reads an engine output stream: raw with a TTY, else frames of an 8-byte header (stream, 0, 0, 0,
// size big-endian) and data. At most limit bytes of data are returned.
func readStream(r io.Reader, tty bool, limit int) ([]byte, error) {
	lr := io.LimitReader(r, int64(limit)+(int64(limit)/8)+64)
	if tty {
		return io.ReadAll(io.LimitReader(lr, int64(limit)))
	}
	var out bytes.Buffer
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(lr, hdr); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return out.Bytes(), nil
			}
			return out.Bytes(), err
		}
		n := int64(binary.BigEndian.Uint32(hdr[4:]))
		if room := int64(limit - out.Len()); n > room {
			_, err := io.CopyN(&out, lr, room)
			return out.Bytes(), ignoreEOF(err)
		}
		if _, err := io.CopyN(&out, lr, n); err != nil {
			return out.Bytes(), ignoreEOF(err)
		}
	}
}

func ignoreEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// Exec runs cmd in a running container (as the container's user, never privileged) and returns its output (the
// start, at most max bytes), whether it was cut, and its exit code.
func (e *Engine) Exec(ctx context.Context, id string, cmd []string, max int) (string, bool, int, error) {
	var created struct {
		ID string `json:"Id"`
	}
	body := map[string]any{"Cmd": cmd, "AttachStdout": true, "AttachStderr": true, "AttachStdin": false,
		"Tty": false, "Privileged": false}
	if err := e.call(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/exec", nil, body, &created, 201); err != nil {
		return "", false, -1, err
	}
	req, err := e.request(ctx, http.MethodPost, "/exec/"+url.PathEscape(created.ID)+"/start", nil,
		map[string]any{"Detach": false, "Tty": false})
	if err != nil {
		return "", false, -1, err
	}
	res, err := e.hc.Do(req)
	if err != nil {
		return "", false, -1, err
	}
	data, rerr := readStream(res.Body, false, max+1)
	// Drain (bounded) so the command can finish writing; the context ends it at the deadline.
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<20))
	res.Body.Close()
	if res.StatusCode != 200 {
		return "", false, -1, &APIError{Status: res.StatusCode, Op: "POST exec"}
	}
	if rerr != nil && ctx.Err() != nil {
		return "", false, -1, ctx.Err()
	}
	cut := len(data) > max
	if cut {
		data = data[:max]
	}
	var info struct {
		Running  bool `json:"Running"`
		ExitCode int  `json:"ExitCode"`
	}
	for i := 0; i < 50; i++ {
		if err := e.call(ctx, http.MethodGet, "/exec/"+url.PathEscape(created.ID)+"/json", nil, nil, &info, 200); err != nil {
			return string(data), cut, -1, err
		}
		if !info.Running {
			break
		}
		select {
		case <-ctx.Done():
			return string(data), cut, -1, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return string(data), cut, info.ExitCode, nil
}

// labelFilter is the filters parameter for objects with label key=value.
func labelFilter(label string) url.Values {
	f, _ := json.Marshal(map[string][]string{"label": {label}})
	return url.Values{"filters": {string(f)}}
}

// ListContainers returns the IDs of all containers (running or not) with label.
func (e *Engine) ListContainers(ctx context.Context, label string) ([]string, error) {
	q := labelFilter(label)
	q.Set("all", "1")
	var out []struct {
		ID string `json:"Id"`
	}
	if err := e.call(ctx, http.MethodGet, "/containers/json", q, nil, &out, 200); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(out))
	for _, c := range out {
		ids = append(ids, c.ID)
	}
	return ids, nil
}

// RemoveContainer stops and removes a container and its anonymous volumes.
func (e *Engine) RemoveContainer(ctx context.Context, id string) error {
	return e.call(ctx, http.MethodDelete, "/containers/"+url.PathEscape(id),
		url.Values{"force": {"1"}, "v": {"1"}}, nil, nil, 204, 404)
}

// ListNetworks returns the IDs of networks with label.
func (e *Engine) ListNetworks(ctx context.Context, label string) ([]string, error) {
	var out []struct {
		ID string `json:"Id"`
	}
	if err := e.call(ctx, http.MethodGet, "/networks", labelFilter(label), nil, &out, 200); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(out))
	for _, n := range out {
		ids = append(ids, n.ID)
	}
	return ids, nil
}

// RemoveNetwork removes a network.
func (e *Engine) RemoveNetwork(ctx context.Context, id string) error {
	return e.call(ctx, http.MethodDelete, "/networks/"+url.PathEscape(id), nil, nil, nil, 204, 404)
}

// ListVolumes returns the names of volumes with label.
func (e *Engine) ListVolumes(ctx context.Context, label string) ([]string, error) {
	var out struct {
		Volumes []struct {
			Name string `json:"Name"`
		} `json:"Volumes"`
	}
	if err := e.call(ctx, http.MethodGet, "/volumes", labelFilter(label), nil, &out, 200); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(out.Volumes))
	for _, v := range out.Volumes {
		names = append(names, v.Name)
	}
	return names, nil
}

// RemoveVolume removes a volume.
func (e *Engine) RemoveVolume(ctx context.Context, name string) error {
	return e.call(ctx, http.MethodDelete, "/volumes/"+url.PathEscape(name), url.Values{"force": {"1"}}, nil, nil, 204, 404)
}
