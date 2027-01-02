package fleetview

// link.go -- the exchange between two machines of one fleet.
//
// Purpose: a Server answers on a loopback port. The other machine reaches that port through a reach port forward (SHP-N15),
// so nothing new listens on the network. Inside that stream both open the same kind of TLS session as teleport
// (reach.DeviceServerTLS / DeviceClientTLS): each proves its device key, always with the post-quantum key exchange. One
// session is one question and one answer, each one line of JSON:
//
//	caller                                 server
//	  <------ mutual TLS 1.3, both device keys, post-quantum hybrid ------>
//	  <- ready {share, changes, have}        have: digest of the caller's records that are here already
//	  layout_get                          -> layout {layout}
//	  layout_put {expect, layout}         -> layout {layout} | refused {changed_meanwhile}
//	  usage_sync {have, records | same}   -> usage {records | same}
//
// Inputs / trust boundaries: on both sides everything the other one sends is untrusted. Whose records arrive is decided by
// the key of the session alone. The caller believes a refusal only as a word from the fixed list. Outputs: changes to the
// two files, audit lines of fixed words, short ids and counts.
//
// Security controls: CWE-287 / CWE-306 (keys proven on both sides), CWE-863 (fleet membership read again for every session
// and right before every change, so a removed device is out at once), CWE-1188 (nothing is shared that the person did not
// name, and changes need a yes of their own), CWE-319 / CWE-757 (TLS 1.3, hybrid always), CWE-668 (loopback only), CWE-400 /
// CWE-770 (bytes, time, sessions at once), CWE-117 / CWE-209 (fixed words), NIST AC-3, AC-6, AU-2, AU-3, IA-3, SC-8.
//
// Dependencies: Go standard library; internal/reach, internal/fleet; internal/teleport for the membership check.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	// ALPN is the TLS protocol name of this exchange.
	ALPN = "nexus-fleet-view/1"

	maxLine       = 2 << 20 // a full index of one machine is about 1.6 MiB
	handshakeWait = 10 * time.Second
	sessionLimit  = 60 * time.Second
	maxSessions   = 16 // at once
	maxPerDevice  = 2
)

// The two views.
const (
	ViewLayout = "layout"
	ViewUsage  = "usage"
)

type message struct {
	T       string   `json:"t"`
	Share   []string `json:"share,omitempty"`
	Changes bool     `json:"changes,omitempty"`
	Word    string   `json:"word,omitempty"`
	Expect  string   `json:"expect,omitempty"`
	Layout  *Layout  `json:"layout,omitempty"`
	Have    string   `json:"have,omitempty"`
	Same    bool     `json:"same,omitempty"`
	Records []Record `json:"records,omitempty"`
}

func writeMessage(c net.Conn, m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = c.Write(append(b, '\n'))
	return err
}

// readMessage reads one line.
//
// Security: CWE-770; the line is collected in small pieces and given up as soon as it is over the limit.
func readMessage(br *bufio.Reader) (m message, err error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		if len(line)+len(part) > maxLine {
			return m, refuse(RefusedTooLarge, "the other machine sent more than fits")
		}
		line = append(line, part...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return m, refuse(RefusedNoSession, "the connection to the other machine ended")
		}
	}
	return m, decodeStrict(line, &m)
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

func keyHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

// Server answers the other machines of the fleet. A store that is nil is not shared.
type Server struct {
	Key     ed25519.PrivateKey
	Fleet   *fleet.Keeper
	Layout  *LayoutStore
	Changes bool // others may change the layout
	Usage   *UsageStore
	Now     func() time.Time
	Audit   func(line string) // one line per decision: fixed words, short ids, counts

	mu   sync.Mutex
	open map[string]int // sessions of each device
}

func (s *Server) audit(peer, what string) {
	if s.Audit != nil {
		if len(peer) > 12 {
			peer = peer[:12]
		} else {
			peer = "unknown"
		}
		s.Audit("fleet view audit: from=" + peer + " " + what)
	}
}

// Serve answers on ln until ctx ends. ln must be a loopback listener (reach.ListenLoopback).
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() { // SECURITY: CWE-668
		return errors.New("fleet views are served on a loopback address only")
	}
	cfg, err := reach.DeviceServerTLS(s.Key, ALPN)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	slots := make(chan struct{}, maxSessions)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("the fleet view port stopped listening")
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

// enter counts a session of peer; false when it has too many.
func (s *Server) enter(peer string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = map[string]int{}
	}
	if s.open[peer] >= maxPerDevice {
		return false
	}
	s.open[peer]++
	return true
}

func (s *Server) leave(peer string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[peer]--; s.open[peer] <= 0 {
		delete(s.open, peer)
	}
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
	peer, self := hex.EncodeToString(pub), keyHex(s.Key)
	_ = c.SetDeadline(time.Now().Add(sessionLimit))
	no := func(err error) {
		s.audit(peer, "refused word="+Word(err))
		if writeMessage(c, message{T: "refused", Word: Word(err)}) == nil {
			_ = c.CloseWrite()
			// Read what is still on its way, so that this machine's system does not cut the answer off.
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			drain(c)
		}
	}
	// SECURITY: the session proved a key; the fleet log, read now, says whether it is one of the person's machines.
	may := func() error { return member(s.Fleet, s.Now(), self, peer) }
	if err := may(); err != nil {
		no(err)
		return
	}
	if !s.enter(peer) {
		no(refuse(RefusedBusy, "too many sessions of this device"))
		return
	}
	defer s.leave(peer)
	ready := message{T: "ready", Changes: s.Changes && s.Layout != nil}
	if s.Layout != nil {
		ready.Share = append(ready.Share, ViewLayout)
	}
	if s.Usage != nil {
		ready.Share = append(ready.Share, ViewUsage)
		rs, err := s.Usage.Of(peer)
		if err != nil {
			no(err)
			return
		}
		ready.Have = Digest(rs)
	}
	if writeMessage(c, ready) != nil {
		return
	}
	m, err := readMessage(bufio.NewReader(c))
	if err != nil {
		no(err)
		return
	}
	answer, did, err := s.answer(m, peer, may)
	if err != nil {
		no(err)
		return
	}
	s.audit(peer, did)
	if writeMessage(c, *answer) == nil {
		_ = c.CloseWrite()
	}
}

// drain reads what the other side already sent, up to a limit and the deadline of c.
func drain(c net.Conn) {
	buf := make([]byte, 4096)
	for left := 2 * maxLine; left > 0; {
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		left -= n
	}
}

// answer does what a member asked for. may is the membership check for the moment of a change.
func (s *Server) answer(m message, peer string, may func() error) (*message, string, error) {
	switch m.T {
	case "layout_get", "layout_put":
		if s.Layout == nil {
			return nil, "", refuse(RefusedNotShared, "the layout is not shared")
		}
		if m.T == "layout_get" {
			l, err := s.Layout.Load()
			if err != nil {
				return nil, "", err
			}
			return &message{T: "layout", Layout: l}, "layout read", nil
		}
		if !s.Changes { // SECURITY: reading and changing are two decisions (NIST AC-6)
			return nil, "", refuse(RefusedNoChanges, "others may not change the layout")
		}
		if m.Layout == nil || !ValidTag(m.Expect) {
			return nil, "", refuse(RefusedMalformed, "a change needs a layout and a tag")
		}
		l, err := s.Layout.Put(m.Expect, m.Layout, s.Now(), may)
		if err != nil {
			return nil, "", err
		}
		return &message{T: "layout", Layout: l}, "layout changed rev=" + strconv.FormatInt(l.Rev, 10), nil
	case "usage_sync":
		if s.Usage == nil {
			return nil, "", refuse(RefusedNotShared, "the use of this machine is not shared")
		}
		if !m.Same {
			// SECURITY: filed under the key of this session, whatever the caller calls itself (CWE-290).
			if err := s.Usage.Merge(peer, m.Records, may); err != nil {
				return nil, "", err
			}
		}
		own, _, err := s.Usage.Load()
		if err != nil {
			return nil, "", err
		}
		out := &message{T: "usage", Records: own}
		if Digest(own) == m.Have {
			out.Same, out.Records = true, nil
		}
		return out, "use exchanged came=" + strconv.Itoa(len(m.Records)) + " went=" + strconv.Itoa(len(out.Records)), nil
	}
	return nil, "", refuse(RefusedMalformed, "an unknown question")
}

// Client asks one other machine. Dial opens the connection to its server, usually the near end of a port forward.
type Client struct {
	Key   ed25519.PrivateKey
	Fleet *fleet.Keeper
	To    string // the key of the other machine, 64 hex
	Dial  func(ctx context.Context) (net.Conn, error)
	Now   func() time.Time
}

func (c *Client) may() error {
	return member(c.Fleet, c.Now(), keyHex(c.Key), c.To)
}

// ask runs one session: it waits for "ready", sends what question makes of it and returns the answer.
//
// Security: the other machine must be a member too, so nothing goes to a device that was removed (CWE-863), and only the
// device with the key To can answer (CWE-295).
func (c *Client) ask(ctx context.Context, want string, question func(ready message) (message, error)) (m message, err error) {
	if err := c.may(); err != nil {
		return m, err
	}
	pub, err := hex.DecodeString(c.To)
	if err != nil {
		return m, refuse(RefusedMalformed, "the device key is not 64 hex characters")
	}
	cfg, err := reach.DeviceClientTLS(c.Key, ALPN, pub)
	if err != nil {
		return m, refuse(RefusedMalformed, "the device key is not an Ed25519 key")
	}
	ctx, cancel := context.WithTimeout(ctx, sessionLimit)
	defer cancel()
	raw, err := c.Dial(ctx)
	if err != nil {
		return m, refuse(RefusedNoSession, err.Error())
	}
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	conn := tls.Client(raw, cfg)
	_ = conn.SetDeadline(time.Now().Add(handshakeWait))
	if err := conn.HandshakeContext(ctx); err != nil {
		detail := `nothing that serves fleet views answered there. Is the other machine running "serve", and is the port forward open?`
		if err.Error() == reach.DeviceKeyMismatch {
			detail = "another device answered than the one you named"
		}
		return m, refuse(RefusedNoSession, detail)
	}
	_ = conn.SetDeadline(time.Now().Add(sessionLimit))
	br := bufio.NewReader(conn)
	if m, err = next(br, "ready"); err != nil {
		return m, err
	}
	if !slices.Contains(m.Share, want) {
		return m, refuse(RefusedNotShared, refusalText(RefusedNotShared))
	}
	q, err := question(m)
	if err != nil {
		return m, err
	}
	_ = writeMessage(conn, q) // when this fails, the answer says why
	return next(br, want)
}

// next reads the message with the name want; a refusal becomes an error.
func next(br *bufio.Reader, want string) (message, error) {
	m, err := readMessage(br)
	switch {
	case err != nil:
		return m, err
	case m.T == "refused":
		// SECURITY: only a word from the list is believed, and only as a word (CWE-117).
		if text := refusalText(m.Word); text != "" {
			return m, refuse(m.Word, text)
		}
		return m, refuse(RefusedFailed, "the other machine refused for a reason this version does not know")
	case m.T != want:
		return m, refuse(RefusedMalformed, "the other machine sent an answer that does not fit")
	}
	return m, nil
}

// refusalText is the sentence a person reads for a word from the other machine, "" for a word that is not on the list.
func refusalText(word string) string {
	switch word {
	case RefusedMalformed:
		return "the other machine did not accept the message. Are both programs the same version?"
	case RefusedTooLarge:
		return "the other machine refused it as too large"
	case RefusedConflict:
		return "the layout there was changed by somebody else in the meantime"
	case RefusedNotMember:
		return `this device is not in the other machine's copy of the fleet log. Run "p2pnode --fleet-op sync" there`
	case RefusedRemoved:
		return "this device was removed from the fleet"
	case RefusedSelf:
		return "the other machine is not a member in its own copy of the fleet log"
	case RefusedNotShared:
		return "the other machine does not share this view (--view-share)"
	case RefusedNoChanges:
		return "the other machine lets nobody else change its layout (--view-changes)"
	case RefusedBusy:
		return "the other machine has too many sessions with this device right now"
	case RefusedFailed:
		return "the other machine could not do it. Look at its own messages"
	}
	return ""
}

func (c *Client) layout(m message, err error) (*Layout, error) {
	if err != nil {
		return nil, err
	}
	if m.Layout == nil {
		return nil, refuse(RefusedMalformed, "the other machine sent no layout")
	}
	m.Layout.clean()
	if err := m.Layout.Check(); err != nil { // SECURITY: titles are judged before a person sees them (CWE-150)
		return nil, err
	}
	return m.Layout, nil
}

// GetLayout returns the layout of the other machine.
func (c *Client) GetLayout(ctx context.Context) (*Layout, error) {
	return c.layout(c.ask(ctx, ViewLayout, func(message) (message, error) { return message{T: "layout_get"}, nil }))
}

// PutLayout replaces the layout of the other machine when it still has the tag expect.
func (c *Client) PutLayout(ctx context.Context, expect string, l *Layout) (*Layout, error) {
	return c.layout(c.ask(ctx, ViewLayout, func(ready message) (message, error) {
		if !ready.Changes {
			return message{}, refuse(RefusedNoChanges, refusalText(RefusedNoChanges))
		}
		return message{T: "layout_put", Expect: expect, Layout: l}, nil
	}))
}

// Synced says what an exchange of use records moved.
type Synced struct {
	Sent     int `json:"sent"`
	Received int `json:"received"`
}

// SyncUsage gives the other machine this machine's own records and files those of the other machine under its key.
func (c *Client) SyncUsage(ctx context.Context, s *UsageStore) (*Synced, error) {
	own, _, err := s.Load()
	if err != nil {
		return nil, err
	}
	theirs, err := s.Of(c.To)
	if err != nil {
		return nil, err
	}
	did := &Synced{}
	m, err := c.ask(ctx, ViewUsage, func(ready message) (message, error) {
		q := message{T: "usage_sync", Have: Digest(theirs)}
		if q.Same = ready.Have == Digest(own); !q.Same {
			q.Records, did.Sent = own, len(own)
		}
		return q, nil
	})
	if err != nil {
		return nil, err
	}
	did.Received = len(m.Records)
	if m.Same {
		m.Records = nil // nothing new, but Merge notes the time
	}
	return did, s.Merge(c.To, m.Records, c.may)
}
