package hostapi

// client.go -- the machine that asks.
//
// Inputs / trust boundaries: the other machine is a member of the person's fleet, but what it sends is still judged: names in
// lists, sizes, hashes and words. Its answers go to a file the person named or to standard output. Outputs: files, text.
//
// Security controls: CWE-295 (only the device with the key To can answer), CWE-863 (nothing goes to a device that was removed),
// CWE-354 (a file counts only with the right hash), CWE-59 / CWE-73 (a download is a new file with a name the person chose,
// never one the other machine chose), CWE-150 (names and conversations are plain text; a terminal is not, as with SSH),
// CWE-770, NIST SC-8, IA-3.
//
// Dependencies: Go standard library; internal/reach, internal/fleet, internal/convo.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"slices"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convo"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// Client asks one other machine. Dial opens the connection to its server.
type Client struct {
	Key   ed25519.PrivateKey
	Fleet *fleet.Keeper
	To    string // the key of the other machine, 64 hex
	Dial  func(ctx context.Context) (net.Conn, error)
	Now   func() time.Time
}

// Abilities is what this device may do on the other machine.
type Abilities struct {
	Can     []string `json:"can"`
	Folders []Entry  `json:"folders,omitempty"`
	Chats   []Entry  `json:"chats,omitempty"`
}

// open starts a session. ability is what the question needs, "" for none.
func (c *Client) open(ctx context.Context, ability string) (*link, *Abilities, func(), error) {
	no := func(err error) (*link, *Abilities, func(), error) { return nil, nil, nil, err }
	if err := member(c.Fleet, c.Now(), keyHex(c.Key), c.To); err != nil {
		return no(err)
	}
	pub, err := hex.DecodeString(c.To)
	if err != nil {
		return no(refuse(RefusedMalformed, "the device key is not 64 hex characters"))
	}
	cfg, err := reach.DeviceClientTLS(c.Key, ALPN, pub)
	if err != nil {
		return no(refuse(RefusedMalformed, "the device key is not an Ed25519 key"))
	}
	raw, err := c.Dial(ctx)
	if err != nil {
		return no(refuse(RefusedNoSession, err.Error()))
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	shut := func() { stop(); _ = raw.Close() }
	conn := tls.Client(raw, cfg)
	_ = conn.SetDeadline(time.Now().Add(handshakeWait))
	if err := conn.HandshakeContext(ctx); err != nil {
		shut()
		detail := `nothing that serves host access answered there. Is "p2pnode --host-op serve" running on the other machine, and is the way to it open?`
		if err.Error() == reach.DeviceKeyMismatch {
			detail = "another device answered than the one you named"
		}
		return no(refuse(RefusedNoSession, detail))
	}
	_ = conn.SetDeadline(time.Now().Add(stepWait))
	l := newLink(conn)
	m, err := l.message("ready")
	if err != nil {
		shut()
		return no(err)
	}
	a := &Abilities{Can: m.Can, Folders: m.Folders, Chats: m.Chats}
	if !plainNames(a.Folders) || !plainNames(a.Chats) || slices.ContainsFunc(a.Can, func(s string) bool { return s != Chats && s != FilesRead && s != FilesWrite && s != Terminal }) {
		shut()
		return no(refuse(RefusedMalformed, "the other machine sent names that do not fit"))
	}
	if ability != "" && !slices.Contains(a.Can, ability) {
		shut()
		return no(refuse(RefusedNotAllowed, said(RefusedNotAllowed)))
	}
	return l, a, shut, nil
}

// plainNames judges names before a person sees them (CWE-150).
func plainNames(list []Entry) bool {
	return !slices.ContainsFunc(list, func(e Entry) bool {
		return e.Name == "" || convo.PlainLine(e.Name, 2048) != e.Name || e.Kind != "file" && e.Kind != "folder" && e.Kind != "other"
	})
}

// Abilities asks what this device may do there.
func (c *Client) Abilities(ctx context.Context) (*Abilities, error) {
	_, a, shut, err := c.open(ctx, "")
	if err != nil {
		return nil, err
	}
	shut()
	return a, nil
}

func (c *Client) listing(ctx context.Context, ability string, q message) ([]Entry, bool, error) {
	l, _, shut, err := c.open(ctx, ability)
	if err != nil {
		return nil, false, err
	}
	defer shut()
	_ = l.send(q) // when this fails, the answer says why
	m, err := l.message("listing")
	if err != nil {
		return nil, false, err
	}
	if !plainNames(m.Entries) {
		return nil, false, refuse(RefusedMalformed, "the other machine sent names that do not fit")
	}
	return m.Entries, m.More, nil
}

// List returns the entries of a folder there; more says that the list was cut off.
func (c *Client) List(ctx context.Context, path string) (list []Entry, more bool, err error) {
	if _, _, err := splitPath(path); err != nil {
		return nil, false, err
	}
	return c.listing(ctx, FilesRead, message{T: "ls", Path: path})
}

// Conversations returns the conversations there, the newest first.
func (c *Client) Conversations(ctx context.Context) (list []Entry, more bool, err error) {
	return c.listing(ctx, Chats, message{T: "chats"})
}

// Conversation returns one conversation; more says that older messages were left out.
func (c *Client) Conversation(ctx context.Context, path string) (title string, msgs []convo.Message, more bool, err error) {
	if _, _, err := splitPath(path); err != nil {
		return "", nil, false, err
	}
	l, _, shut, err := c.open(ctx, Chats)
	if err != nil {
		return "", nil, false, err
	}
	defer shut()
	_ = l.send(message{T: "chat", Path: path})
	m, err := l.message("conversation")
	if err != nil {
		return "", nil, false, err
	}
	if convo.Check(m.Messages) != nil || convo.PlainLine(m.Title, 120) != m.Title {
		return "", nil, false, refuse(RefusedMalformed, "the other machine sent text that cannot be shown")
	}
	return m.Title, m.Messages, m.More, nil
}

// Get writes a file from there to w and returns its size and hash. When it returns an error, what w got is worth nothing.
func (c *Client) Get(ctx context.Context, path string, limit int64, w io.Writer) (size int64, sum string, err error) {
	if _, _, err := splitPath(path); err != nil {
		return 0, "", err
	}
	l, _, shut, err := c.open(ctx, FilesRead)
	if err != nil {
		return 0, "", err
	}
	defer shut()
	_ = l.send(message{T: "get", Path: path})
	m, err := l.message("file")
	if err != nil {
		return 0, "", err
	}
	if m.Size < 0 || m.Size > limit {
		return 0, "", refuse(RefusedTooLarge, "the file is larger than this command takes")
	}
	size = m.Size
	h, got := sha256.New(), int64(0)
	for {
		_ = l.c.SetReadDeadline(time.Now().Add(stepWait))
		data, m, err := l.next()
		switch {
		case err != nil:
			return 0, "", err
		case m == nil:
			if got += int64(len(data)); got > size {
				return 0, "", refuse(RefusedDamaged, "the other machine sent more than it said")
			}
			h.Write(data)
			if _, err := w.Write(data); err != nil {
				return 0, "", errors.New("the file cannot be written here")
			}
			continue
		case m.T == "refused":
			return 0, "", heard(m.Word)
		}
		if sum = hex.EncodeToString(h.Sum(nil)); m.T != "done" || got != size || m.Sum != sum {
			return 0, "", refuse(RefusedDamaged, "the file did not arrive whole")
		}
		return size, sum, nil
	}
}

// Put sends size bytes of r to a file there. expect is "" for a new file, else the hash of the content it replaces.
func (c *Client) Put(ctx context.Context, path, expect string, size int64, r io.Reader) (sum string, err error) {
	if _, _, err := splitPath(path); err != nil {
		return "", err
	}
	l, _, shut, err := c.open(ctx, FilesWrite)
	if err != nil {
		return "", err
	}
	defer shut()
	_ = l.send(message{T: "put", Path: path, Size: size, Expect: expect})
	if _, err := l.message("go"); err != nil {
		return "", err
	}
	h, buf := sha256.New(), make([]byte, maxData)
	for left := size; left > 0; {
		n, err := r.Read(buf[:min(left, maxData)])
		if n == 0 && err != nil {
			return "", errors.New("the file here became shorter while it was read; nothing was changed there")
		}
		h.Write(buf[:n])
		if l.write('D', buf[:n]) != nil {
			break // the answer says why
		}
		left -= int64(n)
	}
	sum = hex.EncodeToString(h.Sum(nil))
	_ = l.send(message{T: "done", Sum: sum})
	_ = l.c.SetReadDeadline(time.Now().Add(stepWait))
	m, err := l.message("done")
	if err != nil {
		return "", err
	}
	if m.Sum != sum {
		return "", refuse(RefusedDamaged, "the other machine wrote something else than was sent")
	}
	return sum, nil
}

// Size is the size of a terminal.
type Size struct{ Rows, Cols uint16 }

// Terminal connects in and out with a shell there and returns its exit code. sizes tells when the terminal here changes.
// Ctrl-] in in ends the session.
//
// Security: what the shell prints is not judged, as with SSH: whoever is in that account can write to this terminal.
func (c *Client) Terminal(ctx context.Context, term string, size Size, sizes <-chan Size, in io.Reader, out io.Writer) (exit int, err error) {
	l, _, shut, err := c.open(ctx, Terminal)
	if err != nil {
		return 0, err
	}
	defer shut()
	if l.send(message{T: "terminal", Rows: size.Rows, Cols: size.Cols, Term: term}) != nil {
		return 0, refuse(RefusedNoSession, "the connection to the other machine ended")
	}
	if _, err := l.message("go"); err != nil {
		return 0, err
	}
	_ = l.c.SetReadDeadline(time.Time{})
	over, left := make(chan struct{}), make(chan struct{})
	defer close(over)
	go func() {
		for {
			select {
			case <-over:
				return
			case z := <-sizes:
				_ = l.send(message{T: "resize", Rows: z.Rows, Cols: z.Cols})
			}
		}
	}()
	go func() { // a read of in cannot be stopped: this goroutine ends with the program or with in
		buf := make([]byte, 4096)
		for {
			n, err := in.Read(buf)
			b := buf[:n]
			if i := slices.Index(b, 0x1d); i >= 0 {
				_ = l.write('D', b[:i])
				close(left)
				_ = l.c.Close()
				return
			}
			if n > 0 && l.write('D', b) != nil {
				return
			}
			if err != nil {
				_ = l.send(message{T: "eof"})
				return
			}
		}
	}()
	for {
		data, m, err := l.next()
		if err != nil {
			select {
			case <-left:
				return 0, nil
			default:
			}
			return 0, err
		}
		switch {
		case m == nil:
			if _, err := out.Write(data); err != nil {
				return 0, errors.New("the output here was closed")
			}
		case m.T == "refused":
			return 0, heard(m.Word)
		case m.T == "done":
			return m.Exit, nil
		default:
			return 0, refuse(RefusedMalformed, "the other machine sent a message that does not fit")
		}
	}
}
