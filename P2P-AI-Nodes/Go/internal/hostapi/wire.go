package hostapi

// wire.go -- what two machines say to each other inside the TLS session.
//
// One session is one question. The server speaks first, then the caller asks, then the answer follows:
//
//	caller                              server
//	                                 <- ready {can, folders, chats}
//	  ls {path}                      -> listing {entries}
//	  chats | chat {path}            -> listing {entries} | conversation {title, messages}
//	  get {path}                     -> file {size}, data..., done {sha256}
//	  put {path, size, expect}       -> go; data..., done {sha256} -> done {sha256}
//	  terminal {rows, cols, term}    -> go; data both ways; resize, eof from the caller; done {exit}
//	                                 any time: refused {word}
//
// A frame is one byte for the kind ('J' a JSON message, 'D' data), four bytes for the length, and the content.
//
// Security controls: CWE-130 / CWE-770 (a length over the limit ends the session before anything is kept), CWE-20 (strict JSON,
// one form for each message).
//
// Dependencies: Go standard library; internal/ownfile, internal/convo.

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convo"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

const (
	maxData = 32 << 10
	maxJSON = 4 << 20
)

// Entry is one file or folder in a list.
type Entry struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"` // "file", "folder" or "other"
	Size     int64  `json:"size,omitempty"`
	Modified int64  `json:"modified,omitempty"` // unix seconds
	Write    bool   `json:"write,omitempty"`    // of a named folder
}

type message struct {
	T        string          `json:"t"`
	Word     string          `json:"word,omitempty"`
	Can      []string        `json:"can,omitempty"`
	Folders  []Entry         `json:"folders,omitempty"`
	Chats    []Entry         `json:"chats,omitempty"`
	Path     string          `json:"path,omitempty"`
	Entries  []Entry         `json:"entries,omitempty"`
	More     bool            `json:"more,omitempty"` // the list was cut off
	Size     int64           `json:"size,omitempty"`
	Sum      string          `json:"sha256,omitempty"`
	Expect   string          `json:"expect,omitempty"`
	Title    string          `json:"title,omitempty"`
	Messages []convo.Message `json:"messages,omitempty"`
	Rows     uint16          `json:"rows,omitempty"`
	Cols     uint16          `json:"cols,omitempty"`
	Term     string          `json:"term,omitempty"`
	Exit     int             `json:"exit,omitempty"`
}

// link is one session. Reading is for one goroutine, writing for any.
type link struct {
	c   net.Conn
	r   *bufio.Reader
	mu  sync.Mutex
	buf []byte
}

func newLink(c net.Conn) *link { return &link{c: c, r: bufio.NewReaderSize(c, maxData+5)} }

func (l *link) write(kind byte, b []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(append(l.buf[:0], kind, 0, 0, 0, 0), b...)
	binary.BigEndian.PutUint32(l.buf[1:], uint32(len(b))) // #nosec G115 -- at most maxJSON
	// SECURITY: CWE-400; somebody who does not read cannot hold the session for longer than this.
	_ = l.c.SetWriteDeadline(time.Now().Add(stepWait))
	_, err := l.c.Write(l.buf)
	return err
}

func (l *link) send(m message) error {
	b, err := json.Marshal(m)
	if err != nil || len(b) > maxJSON {
		return refuse(RefusedTooLarge, "the answer is too large")
	}
	return l.write('J', b)
}

// next reads one frame: either data or a message.
func (l *link) next() (data []byte, m *message, err error) {
	var head [5]byte
	if _, err := io.ReadFull(l.r, head[:]); err != nil {
		return nil, nil, refuse(RefusedNoSession, "the connection to the other machine ended")
	}
	n, most := binary.BigEndian.Uint32(head[1:]), uint32(maxJSON)
	switch head[0] {
	case 'D':
		most = maxData
	case 'J':
	default:
		return nil, nil, refuse(RefusedMalformed, "the other machine sent something that is no message")
	}
	if n > most {
		return nil, nil, refuse(RefusedTooLarge, "the other machine sent more than fits")
	}
	// SECURITY: CWE-789; space is taken as the bytes come, not for the length somebody claims.
	b, err := io.ReadAll(io.LimitReader(l.r, int64(n)))
	if err != nil || len(b) != int(n) {
		return nil, nil, refuse(RefusedNoSession, "the connection to the other machine ended")
	}
	if head[0] == 'D' {
		return b, nil, nil
	}
	m = &message{}
	if ownfile.Strict(b, m) != nil {
		return nil, nil, refuse(RefusedMalformed, "the other machine sent a message that does not fit")
	}
	return nil, m, nil
}

// message reads the next frame, which must be the message t. A refusal becomes an error.
func (l *link) message(t string) (*message, error) {
	_, m, err := l.next()
	switch {
	case err != nil:
		return nil, err
	case m == nil:
		return nil, refuse(RefusedMalformed, "the other machine sent data where a message belongs")
	case m.T == "refused":
		return nil, heard(m.Word)
	case m.T != t:
		return nil, refuse(RefusedMalformed, "the other machine sent a message that does not fit")
	}
	return m, nil
}

// heard makes an error of a word from the other machine. Only words from the list are repeated (CWE-117).
func heard(word string) error {
	if text := said(word); text != "" {
		return refuse(word, text)
	}
	return refuse(RefusedFailed, "the other machine refused for a reason this version does not know")
}
