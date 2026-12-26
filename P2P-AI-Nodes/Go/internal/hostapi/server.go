package hostapi

// server.go -- the machine that is reached.
//
// Purpose: a Server answers on a loopback port. The other machine gets there through a tunnel of internal/reach, so nothing
// new listens on the network. Every session proves the device key on both sides (reach.DeviceServerTLS). What the device may do
// is read from the fleet log and the access file, at the start and again twice a second while the session is open.
//
// Inputs / trust boundaries: everything from the other machine is untrusted, also from a member of the fleet: a member may do
// what its line in the access file says and nothing else. Outputs: answers, files in folders with "write", a process for a
// terminal, the list of open sessions, audit lines.
//
// Security controls: CWE-287 / CWE-306 (keys), CWE-862 / CWE-863 (fleet log, access file and switches, for every question),
// CWE-613 / CWE-367 (a removed device or a withdrawn line ends open sessions within a second), CWE-1188 (off by default),
// CWE-400 / CWE-770 (sessions, time, sizes), CWE-532 (audit lines hold short ids, folder names and sizes, never a path, a
// command or content), CWE-668 (loopback only), NIST AC-3, AC-6, AC-12, AC-17, AU-2, AU-3, IA-3, SC-8.
//
// Dependencies: Go standard library; internal/reach, internal/fleet, internal/teleport (membership), internal/convo.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convo"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// Server answers the other machines of the fleet.
type Server struct {
	Key      ed25519.PrivateKey
	Fleet    *fleet.Keeper
	Access   AccessFile
	Terminal bool // the switch of the command line; the access file must say yes as well
	Sessions *Sessions
	Now      func() time.Time
	Audit    func(line string)

	mu   sync.Mutex
	open map[string]*session
}

// session is one open session on the server.
type session struct {
	Session
	*link
	s    *Server
	last time.Time // something happened (terminal)
	why  error     // set when the server ended it
	end  func(why error)
	acc  *Access
}

func (s *Server) audit(peer, what string) {
	if s.Audit != nil {
		if len(peer) > 12 {
			peer = peer[:12]
		} else {
			peer = "unknown"
		}
		s.Audit("host access audit: from=" + peer + " " + what)
	}
}

func keyHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

// member asks the fleet log whether other belongs to the fleet of self right now.
func member(k *fleet.Keeper, now time.Time, self, other string) error {
	if self == other {
		return refuse(RefusedNotMember, "that is this machine itself")
	}
	_, _, err := teleport.Members(k, now, self, other)
	switch teleport.Word(err) {
	case "":
		return nil
	case teleport.RefusedSelf:
		return refuse(RefusedSelf, "this device is not a member of the fleet in the fleet log")
	case teleport.RefusedRemoved:
		return refuse(RefusedRemoved, "the other device was removed from this fleet")
	case teleport.RefusedNotMember:
		return refuse(RefusedNotMember, "the other device is not a member of this fleet")
	}
	return refuse(RefusedFailed, "the fleet log cannot be used")
}

// can returns what the device peer may do right now.
func (s *Server) can(peer string) (*Access, []string, error) {
	if err := member(s.Fleet, s.Now(), keyHex(s.Key), peer); err != nil {
		return nil, nil, err
	}
	a, err := s.Access.Load()
	if err != nil {
		return nil, nil, refuse(RefusedFailed, err.Error())
	}
	can := a.may(peer, s.Terminal)
	if len(can) == 0 {
		return nil, nil, refuse(RefusedNotAllowed, "this device has no line in the access file, or none that allows something")
	}
	return a, can, nil
}

// still is can for one ability.
func (s *Server) still(peer, ability string) error {
	_, can, err := s.can(peer)
	if err == nil && !slices.Contains(can, ability) {
		err = refuse(RefusedNotAllowed, "not allowed to this device")
	}
	return err
}

// Serve answers on ln until ctx ends. ln must be a loopback listener (reach.ListenLoopback).
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() { // SECURITY: CWE-668
		return errors.New("host access is served on a loopback address only")
	}
	if _, err := s.Access.Load(); err != nil { // a mistake is said at the start, not to the first caller
		return err
	}
	cfg, err := reach.DeviceServerTLS(s.Key, ALPN)
	if err != nil {
		return err
	}
	release, err := s.Sessions.hold()
	if err != nil {
		return err
	}
	defer release()
	s.open = map[string]*session{}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	wg.Go(func() { s.watch(ctx) })
	slots := make(chan struct{}, maxSessions)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("the host access port stopped listening")
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			defer c.Close()
			s.serve(ctx, c, cfg)
		})
	}
}

// watch ends sessions that must not go on: marked by the person, device removed, line withdrawn, idle or too long.
func (s *Server) watch(ctx context.Context) {
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		all := make([]*session, 0, len(s.open))
		for _, x := range s.open {
			all = append(all, x)
		}
		s.mu.Unlock()
		if len(all) == 0 {
			continue
		}
		v := sessionsFile{V: 1}
		_, ferr := s.Sessions.f.Load(&v)
		for _, x := range all {
			_, can, err := s.can(x.Device)
			s.mu.Lock()
			last := x.last
			s.mu.Unlock()
			switch {
			case ferr != nil: // SECURITY: without the list nobody could end a session: fail closed (CWE-636)
				err = refuse(RefusedFailed, "the list of sessions cannot be used")
			case slices.ContainsFunc(v.Sessions, func(e Session) bool { return e.ID == x.ID && e.End }):
				err = refuse(RefusedEnded, "ended by the person at this machine")
			case err != nil:
			case !slices.Contains(can, x.Ability):
				err = refuse(RefusedNotAllowed, "not allowed to this device any more")
			case x.Ability == Terminal && time.Since(last) > x.acc.idle(), x.Ability == Terminal && time.Since(time.Unix(x.Since, 0)) > x.acc.longest(),
				x.Ability != Terminal && time.Since(time.Unix(x.Since, 0)) > transferLimit:
				err = refuse(RefusedIdle, "idle, or open for too long")
			}
			if err != nil {
				x.end(err)
			}
		}
	}
}

// touch notes that something happened in the session.
func (x *session) touch() {
	x.s.mu.Lock()
	x.last = time.Now()
	x.s.mu.Unlock()
}

// enter puts a session into the list, so that it can be seen and ended before it does anything.
func (s *Server) enter(l *link, cancel context.CancelFunc, peer, ability, folder string, a *Access) (*session, error) {
	x := &session{Session: Session{ID: strings.ToLower(rand.Text())[:16], Device: peer, Ability: ability, Folder: folder, Since: time.Now().Unix()},
		link: l, s: s, last: time.Now(), acc: a}
	x.end = func(why error) {
		s.mu.Lock()
		first := x.why == nil
		if first {
			x.why = why
		}
		s.mu.Unlock()
		if first {
			// SECURITY: the work stops first; the word for the other side may never get through.
			cancel()
			_ = l.c.SetReadDeadline(time.Now()) // wakes a session that waits for the other side
			go func() {
				_ = l.c.SetWriteDeadline(time.Now().Add(time.Second))
				time.Sleep(time.Second) // for a frame on its way and the word after it
				_ = l.c.Close()
			}()
		}
	}
	s.mu.Lock()
	n := 0
	for _, o := range s.open {
		if o.Device == peer {
			n++
		}
	}
	if n >= maxPerDevice {
		s.mu.Unlock()
		return nil, refuse(RefusedBusy, "too many sessions of this device")
	}
	s.open[x.ID] = x
	s.mu.Unlock()
	if err := s.Sessions.add(x.Session); err != nil { // SECURITY: a session nobody could see does not start (CWE-778)
		s.leave(x)
		return nil, refuse(RefusedFailed, "the list of sessions cannot be written")
	}
	return x, nil
}

func (s *Server) leave(x *session) {
	s.mu.Lock()
	delete(s.open, x.ID)
	s.mu.Unlock()
	_ = s.Sessions.remove(x.ID)
}

// ended returns why the server ended the session, or err when it did not.
func (x *session) ended(err error) error {
	x.s.mu.Lock()
	defer x.s.mu.Unlock()
	if x.why != nil {
		return x.why
	}
	return err
}

// names turns folders into entries without their paths.
func names(list []Folder) (out []Entry) {
	for _, f := range list {
		out = append(out, Entry{Name: f.Name, Kind: "folder", Write: f.Write})
	}
	return out
}

// serve handles one connection.
func (s *Server) serve(ctx context.Context, raw net.Conn, cfg *tls.Config) {
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	_ = raw.SetDeadline(time.Now().Add(handshakeWait))
	c := tls.Server(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		s.audit("", "refused word="+RefusedNoSession)
		return
	}
	pub, _ := reach.PeerKey(c.ConnectionState()) // DeviceServerTLS let no other session through
	peer := hex.EncodeToString(pub)
	_ = c.SetDeadline(time.Now().Add(stepWait))
	l := newLink(c)
	no := func(err error, what string) {
		s.audit(peer, "refused word="+Word(err)+what)
		if l.send(message{T: "refused", Word: Word(err)}) == nil {
			_ = c.CloseWrite()
			// Read what is still on its way, so that this machine's system does not cut the answer off.
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.CopyN(io.Discard, c, 4<<20)
		}
	}
	a, can, err := s.can(peer)
	if err != nil {
		no(err, "")
		return
	}
	ready := message{T: "ready", Can: can}
	if slices.Contains(can, FilesRead) || slices.Contains(can, FilesWrite) {
		ready.Folders = names(a.Folders)
	}
	if slices.Contains(can, Chats) {
		ready.Chats = names(a.Chats)
	}
	if l.send(ready) != nil {
		return
	}
	_, m, err := l.next()
	if err == nil && m == nil {
		err = refuse(RefusedMalformed, "data before a question")
	}
	if err != nil {
		if Word(err) != RefusedNoSession { // a caller that only wanted to know what it may do just leaves
			no(err, "")
		}
		return
	}
	ability, ok := map[string]string{"ls": FilesRead, "get": FilesRead, "put": FilesWrite, "chats": Chats, "chat": Chats, "terminal": Terminal}[m.T]
	if !ok {
		no(refuse(RefusedMalformed, "an unknown question"), "")
		return
	}
	if !slices.Contains(can, ability) {
		no(refuse(RefusedNotAllowed, "not allowed to this device"), " what="+m.T)
		return
	}
	// Only a name that is in the access file gets into the list and the audit lines (CWE-117).
	folder := ""
	if n, _, err := splitPath(m.Path); err == nil {
		if f, ok := find(slices.Concat(a.Folders, a.Chats), n); ok {
			folder = f.Name
		}
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	x, err := s.enter(l, cancel, peer, ability, folder, a)
	if err != nil {
		no(err, " what="+m.T)
		return
	}
	defer s.leave(x)
	what := " what=" + m.T + " session=" + x.ID
	if folder != "" {
		what += " folder=" + folder
	}
	s.audit(peer, "start"+what)
	did, err := x.answer(work, m)
	if err = x.ended(err); err != nil {
		no(err, what)
		return
	}
	s.audit(peer, "done"+what+did)
	_ = c.CloseWrite()
}

// answer does what an allowed device asked for.
func (x *session) answer(ctx context.Context, m *message) (did string, err error) {
	limit := int64(x.acc.MaxFileMiB) << 20
	switch m.T {
	case "ls":
		o, err := openFolder(x.acc.Folders, m.Path, false)
		if err != nil {
			return "", err
		}
		defer o.close()
		list, more, err := o.list()
		if err != nil {
			return "", err
		}
		return " entries=" + strconv.Itoa(len(list)), x.send(message{T: "listing", Entries: list, More: more})
	case "get":
		return x.get(ctx, m, limit)
	case "put":
		return x.put(ctx, m, limit)
	case "chats":
		list, more := chatList(x.acc.Chats)
		return " entries=" + strconv.Itoa(len(list)), x.send(message{T: "listing", Entries: list, More: more})
	case "chat":
		return x.chat(m)
	}
	return x.terminal(ctx, m)
}

func (x *session) get(ctx context.Context, m *message, limit int64) (string, error) {
	o, err := openFolder(x.acc.Folders, m.Path, false)
	if err != nil {
		return "", err
	}
	defer o.close()
	f, size, err := o.open(limit)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := x.send(message{T: "file", Size: size}); err != nil {
		return "", err
	}
	h, buf := sha256.New(), make([]byte, maxData)
	for left := size; left > 0; {
		if ctx.Err() != nil {
			return "", refuse(RefusedEnded, "ended")
		}
		n, err := f.Read(buf[:min(left, maxData)])
		if n == 0 || err != nil && !errors.Is(err, io.EOF) {
			return "", refuse(RefusedChanged, "the file became shorter while it was read")
		}
		h.Write(buf[:n])
		if err := x.write('D', buf[:n]); err != nil {
			return "", refuse(RefusedNoSession, "the other machine left")
		}
		left -= int64(n)
	}
	return " bytes=" + strconv.FormatInt(size, 10), x.send(message{T: "done", Sum: hex.EncodeToString(h.Sum(nil))})
}

func (x *session) put(ctx context.Context, m *message, limit int64) (string, error) {
	o, err := openFolder(x.acc.Folders, m.Path, true)
	if err != nil {
		return "", err
	}
	defer o.close()
	in, err := o.create(m.Size, limit, m.Expect)
	if err != nil {
		return "", err
	}
	if err := x.send(message{T: "go"}); err != nil {
		in.discard()
		return "", err
	}
	for {
		_ = x.c.SetReadDeadline(time.Now().Add(stepWait))
		if ctx.Err() != nil { // after the line above, or its deadline could undo the one of end
			in.discard()
			return "", refuse(RefusedEnded, "ended")
		}
		data, d, err := x.next()
		if err == nil && d == nil {
			err = in.add(data)
		}
		if err == nil && d != nil && d.T != "done" {
			err = refuse(RefusedMalformed, "not the end of a file")
		}
		if err != nil {
			in.discard()
			return "", err
		}
		if d == nil {
			continue
		}
		may := func() error { // SECURITY: also after an "end now" that came while the last bytes were on their way
			if ctx.Err() != nil {
				return refuse(RefusedEnded, "ended")
			}
			return x.s.still(x.Device, FilesWrite)
		}
		if err := in.commit(d.Sum, may); err != nil {
			return "", err
		}
		return " bytes=" + strconv.FormatInt(in.size, 10), x.send(message{T: "done", Sum: d.Sum})
	}
}

// chat reads one conversation, cleaned like one that is shared with a guest: a device with "chats" and without "files_read"
// gets no secrets out of it that the scan knows, no tool output and no system text (CWE-200).
func (x *session) chat(m *message) (string, error) {
	o, err := openFolder(x.acc.Chats, m.Path, false)
	if err != nil {
		return "", err
	}
	defer o.close()
	f, _, err := o.open(convo.MaxFile)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, _, err := convo.ReadOpen(f)
	if err != nil {
		return "", refuse(RefusedFailed, "the conversation cannot be read")
	}
	title, msgs, _, err := convo.Parse(b)
	if err != nil {
		return "", refuse(RefusedFailed, "this is no conversation this version can read")
	}
	cl, err := convo.NewCleaner(nil, true)
	if err != nil {
		return "", err
	}
	title, _ = cl.Text(title)
	msgs, _ = cl.Clean(msgs)
	out := message{T: "conversation", Title: convo.PlainLine(title, 120)}
	first, size := len(msgs), 0
	for first > 0 { // the newest ones that fit
		b, _ := json.Marshal(msgs[first-1])
		if size += len(b) + 1; size > maxJSON-4096 {
			out.More = true
			break
		}
		first--
	}
	out.Messages = msgs[first:]
	return " messages=" + strconv.Itoa(len(out.Messages)), x.send(out)
}

// terminal runs the shell of the access file until it ends, the other side leaves, or the session is ended.
//
// Security: this is a login to this account. It needs the switch of the command line and the line of the device; the shell
// comes from the access file, never from the other machine (CWE-78), and gets a short list of variables, so that keys in
// this program's environment are not handed on (CWE-526).
func (x *session) terminal(ctx context.Context, m *message) (string, error) {
	if m.Term == "" || len(m.Term) > 40 || strings.Trim(m.Term, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-+.") != "" {
		m.Term = "xterm"
	}
	t, err := startTerminal(x.acc.Terminal, m.Term, x.ID, max(m.Rows, 1), max(m.Cols, 1))
	if err != nil {
		return "", err
	}
	defer t.stop()
	defer context.AfterFunc(ctx, t.stop)()
	if err := x.send(message{T: "go"}); err != nil {
		return "", err
	}
	_ = x.c.SetReadDeadline(time.Time{}) // idle time is counted by watch
	if ctx.Err() != nil {
		return "", refuse(RefusedEnded, "ended")
	}
	go func() {
		defer t.stop() // SECURITY: a caller that left does not leave its shell behind (CWE-404)
		for {
			data, m, err := x.next()
			if err != nil {
				return
			}
			x.touch()
			switch {
			case m == nil:
				if _, err := t.Write(data); err != nil {
					return
				}
			case m.T == "resize":
				t.resize(max(m.Rows, 1), max(m.Cols, 1))
			case m.T == "eof":
				if _, err := t.Write([]byte{4}); err != nil {
					return
				}
			default:
				return
			}
		}
	}()
	buf := make([]byte, maxData)
	for {
		n, err := t.Read(buf)
		if n > 0 {
			x.touch()
			if err := x.write('D', buf[:n]); err != nil {
				return "", refuse(RefusedNoSession, "the other machine left")
			}
		}
		if err != nil {
			break // the shell ended, and with it the last user of its terminal
		}
	}
	code := t.wait()
	if ctx.Err() != nil {
		return "", refuse(RefusedEnded, "ended")
	}
	return " exit=" + strconv.Itoa(code), x.send(message{T: "done", Exit: code})
}
