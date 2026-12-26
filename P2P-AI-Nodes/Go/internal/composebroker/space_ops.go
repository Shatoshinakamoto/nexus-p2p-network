package composebroker

// space_ops.go -- what an owner does in an open space: run a command, move files, look at a web page the space
// serves, freeze, snapshot, extend and close it (docs/features/peer-spaces.md).
//
// Inputs / trust boundaries: the body of a gateway-signed space_op command (untrusted values, checked here), and
// whatever the space's processes print or serve (hostile by assumption, returned as data).
//
// SECURITY controls:
//   - Allow-list of operations and fields; typed and bounded values; answers never repeat the input (CWE-20, CWE-209).
//   - Every file operation runs inside the space as the space's user, so a link or an archive made to escape reaches
//     nothing but the space itself. The broker and the engine never open or unpack a stranger's file (CWE-22, CWE-59).
//   - Shell scripts here are fixed texts; every value is a positional argument (CWE-78).
//   - A command that passes its time limit is ended with everything it started in its process group (CWE-400).
//   - The web preview opens no port anywhere: the broker talks to the space's own loopback through a helper container
//     that shares only its network, and reaches only names of the space's services (NIST SC-7, CWE-918).
//   - Kernel parameters of a virtual machine come from an allow-list (space_vm.go).
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxSpaceFile is the largest piece of a file in one put or get.
	MaxSpaceFile = 1 << 20
	// maxSpaceOutput is the output of one command that is returned.
	maxSpaceOutput = 256 << 10
	// maxPreviewBody is the largest answer body of a previewed page or file.
	maxPreviewBody = 8 << 20
	// maxPreviewRequest is the largest request body sent to a previewed service.
	maxPreviewRequest = 1 << 20
	maxExecTimeout    = 1800
	relayUser         = "10008:10008"
)

var (
	jobNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	httpTokRe = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]{1,64}$`)
	pidLineRe = regexp.MustCompile(`^[0-9]{1,9}$`)
)

// opFields are the operations and the fields each takes besides space_id, op and origin.
var opFields = map[string][]string{
	"status":   {},
	"exec":     {"argv", "cwd", "env", "timeout_s", "service", "background", "vm"},
	"put":      {"path", "data_b64", "append", "executable"},
	"get":      {"path", "offset", "length"},
	"ls":       {"path"},
	"rm":       {"path"},
	"mkdir":    {"path"},
	"logs":     {"service"},
	"pause":    {},
	"resume":   {},
	"renew":    {"ttl_s"},
	"snapshot": {"snapshot_id"},
	"unsnap":   {"snapshot_id"},
	"http":     {"port", "service", "method", "path", "headers", "body_b64"},
	"close":    {},
}

// spacePath turns an owner's path into an absolute one under /workspace.
// SECURITY: ".." and control characters are refused. Links inside the space are not this function's business: the
// path is only ever used by a process of the space (CWE-22).
func spacePath(v any, def string) (string, *Error) {
	s, ok := v.(string)
	if v == nil {
		s, ok = def, true
	}
	if !ok || s == "" || len(s) > 1024 {
		return "", badSpace("path must be 1 to 1024 characters")
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f || c == 0xFFFD {
			return "", badSpace("path has a character that is not allowed")
		}
	}
	if s == spaceRoot || strings.HasPrefix(s, spaceRoot+"/") {
		s = strings.TrimPrefix(s, spaceRoot)
	}
	for _, p := range strings.Split(s, "/") {
		if p == ".." {
			return "", badSpace("path must not contain ..")
		}
	}
	return path.Join(spaceRoot, path.Clean("/"+s)), nil
}

// argvOf reads a command: 1 to 256 strings, at most 128 KiB together.
func argvOf(v any) ([]string, *Error) {
	l, ok := v.([]any)
	if !ok || len(l) == 0 || len(l) > 256 {
		return nil, badSpace("argv must be a list of 1 to 256 strings")
	}
	out, total := make([]string, 0, len(l)), 0
	for _, x := range l {
		s, isStr := x.(string)
		total += len(s)
		if !isStr || strings.ContainsRune(s, 0) || total > 128<<10 {
			return nil, badSpace("argv must be strings of at most 128 KiB together")
		}
		out = append(out, s)
	}
	if out[0] == "" {
		return nil, badSpace("argv must start with a program")
	}
	return out, nil
}

// Op runs one operation on a space.
func (m *Spaces) Op(ctx context.Context, body map[string]any) (map[string]any, *Error) {
	idm := spaceIDRe.FindStringSubmatch(strOf(body, "space_id"))
	op := strOf(body, "op")
	fields, known := opFields[op]
	if idm == nil || !known {
		return nil, badSpace("space_op needs space_id and a known op")
	}
	for k := range body {
		if k != "space_id" && k != "op" && k != "origin" && !contains(fields, k) {
			return nil, badSpace("unknown field for this op")
		}
	}
	if op == "unsnap" { // a snapshot outlives its space
		return m.removeSnapshot(ctx, strOf(body, "snapshot_id"))
	}
	sp := m.get(idm[1])
	if sp == nil {
		return nil, &Error{Code: "not_found", Message: "there is no such space on this provider"}
	}
	if op == "close" {
		if !m.drop(sp) {
			return map[string]any{"closed": true, "cleanup": "partial"}, nil
		}
		return map[string]any{"closed": true, "cleanup": "complete"}, nil
	}
	m.mu.Lock()
	starting := sp.State == "starting"
	m.mu.Unlock()
	if op == "status" {
		return m.Status(sp), nil
	}
	if starting {
		return nil, &Error{Code: "unavailable", Message: "the space is still starting"}
	}
	// SECURITY: a bounded number of operations of one space at a time (CWE-770).
	select {
	case sp.ops <- struct{}{}:
		defer func() { <-sp.ops }()
	default:
		return nil, &Error{Code: "resource_exhausted", Message: "the space is busy with other commands"}
	}
	if op == "pause" {
		if e := m.freeze(ctx, sp, true); e != nil {
			return nil, e
		}
		return m.Status(sp), nil
	}
	m.mu.Lock()
	sp.busy++
	sp.LastUse = m.Now()
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		sp.busy--
		sp.LastUse = m.Now()
		m.mu.Unlock()
	}()
	// A frozen space wakes up when its owner uses it.
	if op != "renew" && op != "logs" && op != "snapshot" {
		if e := m.freeze(ctx, sp, false); e != nil {
			return nil, e
		}
	}
	switch op {
	case "resume":
		return m.Status(sp), nil
	case "renew":
		return m.renew(sp, body)
	case "snapshot":
		return m.snapshot(ctx, sp, strOf(body, "snapshot_id"))
	case "logs":
		return m.logs(ctx, sp, body)
	case "http":
		return m.preview(ctx, sp, body)
	case "exec":
		return m.exec(ctx, sp, body)
	}
	return m.file(ctx, sp, op, body)
}

func strOf(m map[string]any, k string) string { s, _ := m[k].(string); return s }

// service returns the container of the service an operation names (the main one by default).
func (m *Spaces) service(sp *Space, body map[string]any) (string, *Error) {
	name := strOf(body, "service")
	if name == "" {
		name = sp.Meta.Main
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id := sp.Services[name]
	if id == "" {
		return "", badSpace("the space has no such service")
	}
	return id, nil
}

// renew moves the end of a space to now + ttl_s, never past the provider's longest life of a space.
func (m *Spaces) renew(sp *Space, body map[string]any) (map[string]any, *Error) {
	n, e := wholeIn(body, "ttl_s", int64(time.Hour/time.Second), 60, int64(m.Cfg.MaxTTL/time.Second))
	if e != nil {
		return nil, e
	}
	m.mu.Lock()
	end := m.Now().Add(time.Duration(n) * time.Second)
	// The record on the engine cannot change, so after a restart of the broker the original end counts again.
	if last := time.Unix(sp.Meta.Created, 0).Add(m.Cfg.MaxTTL); end.After(last) {
		end = last
	}
	if parent := m.open[sp.Meta.Parent]; parent != nil && end.After(parent.Expires) {
		end = parent.Expires
	}
	if end.After(sp.Expires) {
		sp.Expires = end
	}
	m.mu.Unlock()
	return m.Status(sp), nil
}

// snapshot saves the files of a container or vm space as a local image that a new space can start from.
func (m *Spaces) snapshot(ctx context.Context, sp *Space, id string) (map[string]any, *Error) {
	idm := snapshotIDRe.FindStringSubmatch(id)
	if idm == nil {
		return nil, badSpace("snapshot_id must be snap_<32 hex>")
	}
	if sp.Meta.Kind == "compose" {
		return nil, refuse("kind", "a compose space keeps its data in memory; snapshots are for container and vm spaces")
	}
	m.mu.Lock()
	hidden := m.hidden[sp.Meta.Isolation]
	m.mu.Unlock()
	if hidden {
		return nil, refuse("snapshot", "this provider's gVisor keeps files where a snapshot does not see them (--overlay2=none is missing)")
	}
	have, err := m.snapshots(ctx)
	if err != nil {
		return nil, &Error{Code: "internal", Message: "the engine did not list the snapshots"}
	}
	if len(have) >= m.Cfg.MaxSnapshots {
		return nil, &Error{Code: "resource_exhausted", Message: "this provider keeps no more snapshots; remove one first"}
	}
	for _, img := range have {
		if img.Labels[snapshotKey] == idm[1] {
			return nil, badSpace("the snapshot exists already")
		}
	}
	size, err := m.measure(ctx, sp)
	if err != nil || size > sp.Meta.Disk {
		return nil, &Error{Code: "resource_exhausted", Message: "the space is larger than its disk budget"}
	}
	// SECURITY: the labels of the space are cleared on the image, so a container made from it is never taken for the
	// old space.
	if _, err := m.R.Eng.Commit(ctx, sp.Services[sp.Meta.Main], map[string]string{snapshotKey: idm[1],
		snapshotKey + ".kind": sp.Meta.Kind, SpaceKey: "", spaceMetaKey: "", SpaceKey + ".service": ""}); err != nil {
		return nil, &Error{Code: "internal", Message: "the engine could not save the snapshot"}
	}
	return map[string]any{"snapshot_id": id, "size_bytes": size, "expires_at": m.Now().Add(m.Cfg.SnapshotTTL).Unix()}, nil
}

// removeSnapshot deletes a snapshot image; one that spaces still use stays (the engine refuses).
func (m *Spaces) removeSnapshot(ctx context.Context, id string) (map[string]any, *Error) {
	idm := snapshotIDRe.FindStringSubmatch(id)
	if idm == nil {
		return nil, badSpace("snapshot_id must be snap_<32 hex>")
	}
	imgs, err := m.snapshots(ctx)
	if err != nil {
		return nil, &Error{Code: "internal", Message: "the engine did not list the snapshots"}
	}
	for _, img := range imgs {
		if img.Labels[snapshotKey] != idm[1] {
			continue
		}
		// A space made from the snapshot may be closing at this moment, so the engine gets a few seconds to let go.
		for try := 0; ; try++ {
			if err := m.R.Eng.RemoveImage(ctx, img.ID); err != nil {
				return nil, &Error{Code: "internal", Message: "the engine could not remove the snapshot"}
			}
			if _, err := m.R.Eng.InspectImage(ctx, img.ID); err != nil {
				return map[string]any{"removed": true}, nil
			}
			if try == 20 {
				return nil, refuse("in_use", "a space still uses the snapshot; close it first")
			}
			select {
			case <-ctx.Done():
				return nil, &Error{Code: "timeout", Message: "the snapshot was not removed in time"}
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	return map[string]any{"removed": false}, nil
}

// logs returns the end of a service's log.
func (m *Spaces) logs(ctx context.Context, sp *Space, body map[string]any) (map[string]any, *Error) {
	id, e := m.service(sp, body)
	if e != nil {
		return nil, e
	}
	out, cut, err := m.R.Eng.Logs(ctx, id, false, 64<<10)
	if err != nil {
		return nil, &Error{Code: "internal", Message: "the engine did not give the log"}
	}
	return map[string]any{"output": strings.ToValidUTF8(out, "\uFFFD"), "truncated": cut}, nil
}

// runScript prints the shell's process id on a line of its own and becomes the command. Its process id is also its
// process group, by which a command that takes too long is ended.
const runScript = `echo "$$"; exec "$@"`

// backgroundScript starts a command that stays, with its output in a file of the space.
const backgroundScript = `d=/workspace/.space; mkdir -p "$d" || exit 1; f="$d/$1.log"; shift; ` +
	`if command -v setsid >/dev/null 2>&1; then setsid "$@" >"$f" 2>&1 </dev/null & else "$@" >"$f" 2>&1 </dev/null & fi; echo $!`

// exec runs a command, in the foreground (its output is the answer) or in the background (its output goes to a file).
func (m *Spaces) exec(ctx context.Context, sp *Space, body map[string]any) (map[string]any, *Error) {
	id, e := m.service(sp, body)
	if e != nil {
		return nil, e
	}
	argv, e := argvOf(body["argv"])
	if e != nil {
		return nil, e
	}
	env, e := envList(body["env"])
	if e != nil {
		return nil, e
	}
	secs, e := wholeIn(body, "timeout_s", 60, 1, maxExecTimeout)
	if e != nil {
		return nil, e
	}
	sx := ExecSpec{Env: env, Max: maxSpaceOutput}
	compose := sp.Meta.Kind == "compose"
	if !compose {
		if sx.Dir, e = spacePath(body["cwd"], spaceRoot); e != nil {
			return nil, e
		}
		sx.User = spaceUser
	} else if body["cwd"] != nil {
		cwd := strOf(body, "cwd")
		if !strings.HasPrefix(cwd, "/") || len(cwd) > 1024 || strings.ContainsRune(cwd, 0) {
			return nil, badSpace("cwd must be an absolute path in a compose space")
		}
		sx.Dir = cwd
	}
	if v, has := body["vm"]; has && v != nil {
		if sp.Meta.Kind != "vm" {
			return nil, badSpace("vm works only in a space of the kind vm")
		}
		if argv, e = vmCommand(v, argv, int(secs), sp.Meta.Memory); e != nil {
			return nil, e
		}
		secs += 30 // the machine's own limit ends it first, with its report
	}
	if bg := strOf(body, "background"); bg != "" || body["background"] != nil {
		if !jobNameRe.MatchString(bg) || compose || body["vm"] != nil {
			return nil, badSpace("background must be a short name (letters, digits, _ and -); not for compose or vm runs")
		}
		sx.Cmd = append([]string{"/bin/sh", "-c", backgroundScript, "sh", bg}, argv...)
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		out, err := m.R.Eng.ExecIO(rctx, id, sx)
		if err != nil || out.Code != 0 {
			return nil, &Error{Code: "start_failed", Message: "the command could not be started in the background"}
		}
		return map[string]any{"started": true, "name": bg, "log": ".space/" + bg + ".log"}, nil
	}
	sx.Cmd = append([]string{"/bin/sh", "-c", runScript, "sh"}, argv...)
	var head []byte
	sx.Max += 16 // the line with the process id
	sx.OnOutput = func(b []byte) {
		if len(head) < 16 {
			head = append(head, b[:min(len(b), 16-len(head))]...)
		}
	}
	rctx, cancel := context.WithTimeout(ctx, time.Duration(secs)*time.Second)
	defer cancel()
	start := time.Now()
	out, err := m.R.Eng.ExecIO(rctx, id, sx)
	ms := time.Since(start).Milliseconds()
	pid, _, _ := strings.Cut(string(head), "\n")
	timedOut := false
	if err != nil {
		if rctx.Err() == nil {
			return nil, &Error{Code: "unavailable", Message: "the command could not run (is the space still running, and has it /bin/sh?)"}
		}
		timedOut = true
		if pidLineRe.MatchString(pid) {
			kctx, kcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			_, _ = m.R.Eng.ExecIO(kctx, id, ExecSpec{Cmd: []string{"/bin/sh", "-c", `kill -9 -"$1" 2>/dev/null || kill -9 "$1"`, "sh", pid},
				User: sx.User, Max: 64})
			kcancel()
		}
		if ctx.Err() != nil {
			return nil, &Error{Code: "timeout", Message: "nobody waits for the command any more; it was ended"}
		}
	}
	text := out.Output
	if pidLineRe.MatchString(pid) && len(text) > len(pid) {
		text = text[len(pid)+1:]
	}
	if len(text) > maxSpaceOutput {
		text, out.Cut = text[:maxSpaceOutput], true
	}
	res := map[string]any{"output": strings.ToValidUTF8(string(text), "\uFFFD"), "truncated": out.Cut, "timed_out": timedOut, "duration_ms": ms}
	if !timedOut {
		res["exit_code"] = out.Code
	}
	if body["vm"] != nil {
		vmResult(res, string(text))
	}
	return res, nil
}

// File scripts. $1 is the path; exit 44 = not found, 45 = not a regular file, 46 = not a folder.
const (
	putScript = `d=$(dirname "$1"); mkdir -p "$d" || exit 1; if [ "$2" = a ]; then cat >>"$1"; else cat >"$1"; fi || exit 1; ` +
		`if [ "$3" = x ]; then chmod +x "$1"; fi`
	getScript   = `[ -e "$1" ] || exit 44; [ -f "$1" ] || exit 45; wc -c <"$1" || exit 1; tail -c +"$2" "$1" | head -c "$3"`
	lsScript    = `[ -e "$1" ] || exit 44; [ -d "$1" ] || exit 46; cd "$1" && find . ! -name . -prune -exec stat -c '%F|%s|%Y|%n' {} + | head -n 1001`
	rmScript    = `[ -e "$1" ] || [ -L "$1" ] || exit 44; rm -rf -- "$1"`
	mkdirScript = `mkdir -p "$1"`
)

// file runs put, get, ls, rm and mkdir as the space's user.
func (m *Spaces) file(ctx context.Context, sp *Space, op string, body map[string]any) (map[string]any, *Error) {
	if sp.Meta.Kind == "compose" {
		return nil, refuse("kind", "files belong to container and vm spaces; use exec in a compose space")
	}
	def := ""
	if op == "ls" {
		def = spaceRoot
	}
	p, e := spacePath(body["path"], def)
	if e != nil {
		return nil, e
	}
	if p == spaceRoot && op != "ls" {
		return nil, badSpace("path must name something inside /workspace")
	}
	id := sp.Services[sp.Meta.Main]
	sx := ExecSpec{User: spaceUser, Dir: "/", Max: 1 << 10}
	script, args := "", []string{p}
	var offset, length int64
	switch op {
	case "put":
		data, err := base64.StdEncoding.DecodeString(strOf(body, "data_b64"))
		if err != nil || len(data) > MaxSpaceFile {
			return nil, badSpace("data_b64 must be base64 of at most 1 MiB")
		}
		mode, x := "w", "-"
		if a, _ := body["append"].(bool); a {
			mode = "a"
		}
		if a, _ := body["executable"].(bool); a {
			x = "x"
		}
		script, args, sx.Stdin = putScript, append(args, mode, x), data
	case "get":
		if offset, e = wholeIn(body, "offset", 0, 0, 1<<40); e != nil {
			return nil, e
		}
		if length, e = wholeIn(body, "length", MaxSpaceFile, 1, MaxSpaceFile); e != nil {
			return nil, e
		}
		script, args = getScript, append(args, strconv.FormatInt(offset+1, 10), strconv.FormatInt(length, 10))
		sx.StdoutOnly, sx.Max = true, int(length)+32
	case "ls":
		script, sx.StdoutOnly, sx.Max = lsScript, true, 1<<20
	case "rm":
		script = rmScript
	case "mkdir":
		script = mkdirScript
	}
	sx.Cmd = append([]string{"/bin/sh", "-c", script, "sh"}, args...)
	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := m.R.Eng.ExecIO(rctx, id, sx)
	if err != nil {
		return nil, &Error{Code: "unavailable", Message: "the file could not be reached (is the space still running?)"}
	}
	switch out.Code {
	case 0:
	case 44:
		return nil, &Error{Code: "not_found", Message: "there is nothing at that path"}
	case 45:
		return nil, badSpace("the path is not a regular file")
	case 46:
		return nil, badSpace("the path is not a folder")
	default:
		return nil, &Error{Code: "refused", Message: "the space refused the file operation (permissions or no room)", Reason: "file"}
	}
	switch op {
	case "get":
		head, data, ok := bytes.Cut(out.Output, []byte("\n"))
		size, err := strconv.ParseInt(strings.TrimSpace(string(head)), 10, 64)
		if !ok || err != nil {
			return nil, &Error{Code: "internal", Message: "the file could not be read"}
		}
		return map[string]any{"data_b64": base64.StdEncoding.EncodeToString(data), "size": size, "offset": offset,
			"eof": offset+int64(len(data)) >= size}, nil
	case "ls":
		return listing(string(out.Output), out.Cut), nil
	}
	return map[string]any{"done": true}, nil
}

// listing reads the lines of lsScript: kind|size|time|./name. A name with a line break gives lines that do not
// parse; they are left out.
func listing(text string, cut bool) map[string]any {
	entries := []map[string]any{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.SplitN(line, "|", 4)
		if len(f) != 4 || !strings.HasPrefix(f[3], "./") {
			continue
		}
		size, err1 := strconv.ParseInt(f[1], 10, 64)
		mod, err2 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if len(entries) == 1000 {
			cut = true
			break
		}
		typ := "other"
		switch {
		case strings.Contains(f[0], "directory"):
			typ = "folder"
		case strings.Contains(f[0], "regular"):
			typ = "file"
		case strings.Contains(f[0], "link"):
			typ = "link"
		}
		entries = append(entries, map[string]any{"name": strings.ToValidUTF8(f[3][2:], "\uFFFD"), "type": typ, "size": size, "modified_at": mod})
	}
	// The order in which a folder is read differs between file systems and runtimes.
	sort.Slice(entries, func(i, j int) bool { return entries[i]["name"].(string) < entries[j]["name"].(string) })
	return map[string]any{"entries": entries, "truncated": cut}
}

// relayFor returns the container that carries previews of sp, and makes it when needed. A runtime with its own network
// stack does not share the loopback with a second container; previewClient asks its main container instead.
//
// SECURITY: the relay is the broker's own image with one job (cmd/p2pcompose relay-dial): it shares the space's network
// and nothing else, has no capabilities, a read-only root and its own user, so no program of the space can touch it,
// and it works whatever image the space uses.
func (m *Spaces) relayFor(ctx context.Context, sp *Space) (string, *Error) {
	sp.relayMu.Lock()
	defer sp.relayMu.Unlock()
	if sp.relay != "" {
		if info, err := m.R.Eng.InspectContainer(ctx, sp.relay, false); err == nil && info.State.Status == "running" {
			return sp.relay, nil
		}
		_ = m.R.Eng.RemoveContainer(ctx, sp.relay)
		sp.relay = ""
	}
	m.mu.Lock()
	img := m.relayImg
	m.mu.Unlock()
	if img == "" {
		return "", &Error{Code: "unavailable", Message: "this provider offers no web preview", Reason: "preview"}
	}
	host := map[string]any{"NetworkMode": "container:" + sp.Services[sp.Meta.Main], "ReadonlyRootfs": true,
		"CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"}, "Privileged": false,
		"Memory": 128 << 20, "MemorySwap": 128 << 20, "NanoCpus": 500_000_000, "PidsLimit": 256, "IpcMode": "private",
		"CgroupnsMode": "private", "RestartPolicy": map[string]any{"Name": "no"},
		"LogConfig": map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "64k", "max-file": "1"}}}
	// The labels name no service, so an adopting broker removes the relay and makes a new one.
	id, err := m.R.Eng.CreateContainer(ctx, spacePrefix+sp.ID[:12]+".relay", "", map[string]any{"Image": img, "User": relayUser,
		"Entrypoint": []string{"/p2pcompose"}, "Cmd": []string{"relay-idle"}, "HostConfig": host,
		"Labels": map[string]string{SpaceKey: sp.ID, SpaceKey + ".service": "", spaceMetaKey: ""}})
	if err == nil {
		err = m.R.Eng.StartContainer(ctx, id)
	}
	if err != nil {
		if id != "" {
			_ = m.R.Eng.RemoveContainer(context.WithoutCancel(ctx), id)
		}
		return "", &Error{Code: "internal", Message: "the web preview could not be started"}
	}
	sp.relay = id
	return id, nil
}

func (m *Spaces) runtimeOf(iso string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runtimes[iso]
}

// previewClient returns the HTTP client that reaches service:port of sp. Its connections are kept and used again,
// because each costs the start of a small process.
func (m *Spaces) previewClient(sp *Space, service, port string) *http.Client {
	key := service + ":" + port
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := sp.hc[key]; c != nil {
		return c
	}
	if len(sp.hc) >= 8 { // SECURITY: a bounded number of kept clients (CWE-770)
		for k, c := range sp.hc {
			c.CloseIdleConnections()
			delete(sp.hc, k)
			break
		}
	}
	c := &http.Client{
		// A redirect is the browser's business, not the broker's (CWE-918).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableCompression: true, MaxConnsPerHost: 6, MaxIdleConnsPerHost: 6,
			IdleConnTimeout: 90 * time.Second, MaxResponseHeaderBytes: 64 << 10, ResponseHeaderTimeout: 60 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				if m.runtimeOf(sp.Meta.Isolation) != "" {
					return m.R.Eng.DialExec(context.WithoutCancel(ctx), sp.Services[sp.Meta.Main], relayUser, []string{relayInside, "relay-dial", service, port})
				}
				relay, e := m.relayFor(ctx, sp)
				if e != nil {
					return nil, e
				}
				return m.R.Eng.DialExec(context.WithoutCancel(ctx), relay, "", []string{"/p2pcompose", "relay-dial", service, port})
			}}}
	sp.hc[key] = c
	return c
}

// hopHeaders are never passed on, in either direction (RFC 9110, section 7.6.1).
var hopHeaders = map[string]bool{"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "Host": true, "Content-Length": true, "Proxy-Connection": true}

// preview sends one HTTP request to a port of the space and returns the answer.
func (m *Spaces) preview(ctx context.Context, sp *Space, body map[string]any) (map[string]any, *Error) {
	port, e := wholeIn(body, "port", 0, 1, 65535)
	if e != nil || port == 0 {
		return nil, badSpace("http needs port, 1 to 65535")
	}
	host := "127.0.0.1"
	if s := strOf(body, "service"); s != "" && s != sp.Meta.Main {
		// SECURITY: only a service of this space can be named, never an address (CWE-918).
		if _, e := m.service(sp, body); e != nil {
			return nil, e
		}
		host = s
	}
	method, target := strOf(body, "method"), strOf(body, "path")
	if method == "" {
		method = "GET"
	}
	if !httpTokRe.MatchString(method) || !strings.HasPrefix(target, "/") || len(target) > 8192 || strings.ContainsAny(target, " \r\n\x00#") {
		return nil, badSpace("http needs a method and a path that starts with /")
	}
	data, err := base64.StdEncoding.DecodeString(strOf(body, "body_b64"))
	if err != nil || len(data) > maxPreviewRequest {
		return nil, badSpace("body_b64 must be base64 of at most 1 MiB")
	}
	ps := strconv.Itoa(int(port))
	rctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, method, "http://"+host+":"+ps+target, bytes.NewReader(data))
	if err != nil {
		return nil, badSpace("the request is not valid")
	}
	hdrs, _ := body["headers"].([]any)
	if len(hdrs) > 64 {
		return nil, badSpace("too many headers")
	}
	for _, h := range hdrs {
		pair, _ := h.([]any)
		if len(pair) != 2 {
			return nil, badSpace("headers must be a list of [name, value]")
		}
		k, _ := pair[0].(string)
		v, _ := pair[1].(string)
		k = http.CanonicalHeaderKey(k)
		if !httpTokRe.MatchString(k) || len(v) > 16<<10 || strings.ContainsAny(v, "\r\n\x00") {
			return nil, badSpace("a header is not valid")
		}
		if !hopHeaders[k] {
			req.Header.Add(k, v)
		}
	}
	// Development servers answer only to names they know; every one knows localhost.
	req.Host = "localhost:" + ps
	res, err := m.previewClient(sp, host, ps).Do(req)
	if err != nil {
		var be *Error
		if errors.As(err, &be) {
			return nil, be
		}
		if rctx.Err() != nil {
			return nil, &Error{Code: "timeout", Message: "the service in the space did not answer in time"}
		}
		return nil, &Error{Code: "unavailable", Message: "nothing answers on that port of the space", Reason: "port"}
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, maxPreviewBody+1))
	if err != nil {
		return nil, &Error{Code: "unavailable", Message: "the service in the space broke off its answer", Reason: "port"}
	}
	if len(got) > maxPreviewBody {
		return nil, &Error{Code: "refused", Message: "the answer is larger than a preview carries (8 MiB)", Reason: "too_large"}
	}
	out := [][2]string{}
	for k, vs := range res.Header {
		if hopHeaders[k] {
			continue
		}
		for _, v := range vs {
			if len(out) < 64 {
				out = append(out, [2]string{k, strings.ToValidUTF8(v, "")})
			}
		}
	}
	return map[string]any{"status": res.StatusCode, "headers": out, "body_b64": base64.StdEncoding.EncodeToString(got)}, nil
}
