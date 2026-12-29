package convshare

// send.go -- making a share: a fixed copy of what the person has read and allowed, or a copy that grows.
//
// Purpose: Draft is what the person reads, changes in an editor and then shares; nothing that is not in it leaves. Start
// seals it once for every guest and sends the parts. Follow looks at the conversation again and again and sends what is
// new, after the person's yes.
//
// Inputs / trust boundaries: the draft file and the conversation file are the person's own; their texts are untrusted and
// are cleaned again. Outputs: envelopes for the carrier, links for the person. There is no way back from a guest: this
// program never reads anything that a guest wrote, and the agent never hears of the share.
//
// Security controls: CWE-200 (a draft with a key in it is refused; new messages need a yes, or a clean result when the
// person chose the automatic way), CWE-362 (list first, then carrier; a share ended meanwhile loses the part again),
// CWE-770 (sizes, parts, guests), CWE-841 (part 0 goes last, so a half-sent share cannot be opened), NIST AC-4, AC-22.
//
// Dependencies: Go standard library; internal/convo.

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convo"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

// MaxDraft bounds a draft file.
const MaxDraft = 8 << 20

// maxFixedParts bounds the copy at the start (about 3.7 MiB of JSON).
const maxFixedParts = 16

// Source says where a draft came from, for a share that grows.
type Source struct {
	File string `json:"file"`
	Seen int    `json:"seen"` // messages of the file that were there when the draft was made
	Mark string `json:"mark"` // hash of these messages: a file that was rewritten is not followed
}

// Draft is the file between "prepare" and "start".
type Draft struct {
	V        int             `json:"v"`
	Title    string          `json:"title"`
	Messages []convo.Message `json:"messages"`
	Source   Source          `json:"source"`
}

// readSource reads a conversation file.
func readSource(path string) (title string, msgs []convo.Message, left convo.LeftOut, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", nil, left, errors.New("the conversation file cannot be opened")
	}
	defer f.Close()
	b, _, err := convo.ReadOpen(f)
	if err != nil {
		return "", nil, left, err
	}
	return convo.Parse(b)
}

func markOf(msgs []convo.Message) string {
	h := sha256.New()
	_ = json.NewEncoder(h).Encode(msgs)
	return hex.EncodeToString(h.Sum(nil))
}

// Prepare makes a draft of the conversation in the file at path. kinds counts what the cleaner took out.
func Prepare(path, title string, c *convo.Cleaner) (d *Draft, left convo.LeftOut, kinds map[string]int, err error) {
	if path, err = filepath.Abs(path); err != nil {
		return nil, left, nil, errors.New("the conversation file cannot be found")
	}
	own, msgs, left, err := readSource(path)
	if err != nil {
		return nil, left, nil, err
	}
	if title == "" {
		title = own
	}
	title, _ = c.Text(title)
	if title = convo.PlainLine(title, 120); title == "" {
		title = "Conversation"
	}
	d = &Draft{V: 1, Title: title, Source: Source{File: path, Seen: len(msgs), Mark: markOf(msgs)}}
	if d.Messages, kinds = c.Clean(msgs); len(d.Messages) == 0 {
		return nil, left, kinds, errors.New("nothing is left to share")
	}
	return d, left, kinds, nil
}

// Save writes the draft to a new file.
func (d *Draft) Save(path string) error {
	b, err := json.MarshalIndent(d, "", " ")
	if err != nil || len(b) >= MaxDraft {
		return errors.New("the draft is too large")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // SECURITY: never over a file or through a link (CWE-59)
	if err != nil {
		return errors.New("the draft file could not be created (it must not exist yet)")
	}
	_, err = f.Write(append(b, '\n'))
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(path)
		return errors.New("the draft file could not be written")
	}
	return nil
}

// LoadDraft reads a draft that the person may have changed.
//
// Security: the scan runs once more. Text the person typed can hold a key as well, and then nothing is sent (CWE-200).
func LoadDraft(path string, c *convo.Cleaner) (*Draft, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("the draft file cannot be opened")
	}
	defer f.Close()
	if st, serr := f.Stat(); serr != nil || !st.Mode().IsRegular() || st.Size() > MaxDraft {
		return nil, errors.New("the draft is no plain file of at most 8 MiB")
	}
	b, _, err := convo.ReadOpen(f)
	if err != nil {
		return nil, err
	}
	d := &Draft{}
	if ownfile.Strict(ownfile.NoBOM(b), d) != nil || d.V != 1 || len(d.Messages) == 0 {
		return nil, errors.New("this is no draft of --share-op prepare")
	}
	for i := range d.Messages { // an editor may add line ends of its own
		d.Messages[i].Text = strings.TrimSpace(convo.Plain(d.Messages[i].Text))
	}
	if convo.Check(d.Messages) != nil || convo.PlainLine(d.Title, 120) != d.Title || d.Title == "" {
		return nil, errors.New("the draft has an empty message, a role other than person, agent or tool, or a title over 120 characters")
	}
	for i, m := range append([]convo.Message{{Text: d.Title}}, d.Messages...) {
		if _, kinds := c.Text(m.Text); len(kinds) > 0 {
			where := "the title"
			if i > 0 {
				where = "message " + itoa(i)
			}
			return nil, errors.New("nothing was sent: " + where + " of the draft holds " + strings.Join(kinds, ", ") + ". Take it out of the draft")
		}
	}
	return d, nil
}

// split divides messages over parts that fit an envelope.
func split(msgs []convo.Message) [][]convo.Message {
	const room = maxPlain - 4096 // for the other fields
	var out [][]convo.Message
	size := room + 1
	for _, m := range msgs {
		b, _ := json.Marshal(m)
		if size+len(b)+1 > room {
			out, size = append(out, nil), 0
		}
		out[len(out)-1] = append(out[len(out)-1], m)
		size += len(b) + 1
	}
	return out
}

// Guest is one person who gets a link.
type Guest struct {
	Name string
	Card string // the guest's public key, or ""
}

// Sender makes shares.
type Sender struct {
	List    *List
	Carrier *Carrier
	Now     func() time.Time
	Expires time.Time
	Views   int
	Live    bool
}

// Made is a new share with the link for its guest, and what is needed to add to it.
type Made struct {
	Share Share
	Link  Link
	keys  *keys
	ended bool
	queue []convo.Message // allowed, and not sent yet
	batch []convo.Message // the first of queue, on their way
	again bool            // batch was sent before and no answer came
}

// Start sends the draft for one guest.
func (s *Sender) Start(ctx context.Context, d *Draft, g Guest) (*Made, error) {
	var pub hpke.PublicKey
	if g.Card != "" {
		var err error
		if pub, err = parseCard(g.Card); err != nil {
			return nil, err
		}
	}
	parts := split(d.Messages)
	if len(parts) > maxFixedParts {
		return nil, errors.New("the conversation is too long to share: leave messages out")
	}
	secret, revoke, local := newSecret(), newSecret(), newSecret()[:8]
	k, err := newKeys(secret, pub)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	m := &Made{Link: Link{Carrier: s.Carrier.Base, Secret: secret}, keys: k, Share: Share{ID: hex.EncodeToString(local), Guest: g.Name, Title: d.Title,
		Carrier: s.Carrier.Base, Made: now.Unix(), Expires: s.Expires.Unix(), Views: s.Views, Live: s.Live, Bound: k.bound, Parts: len(parts),
		Messages: len(d.Messages), State: StateOpen, IDs: hex.EncodeToString(k.ids), Revoke: hex.EncodeToString(revoke)}}
	if err := s.List.add(now, m.Share); err != nil {
		return nil, err
	}
	for n := len(parts) - 1; n >= 0; n-- {
		p := Part{N: n, Messages: parts[n]}
		if n == 0 {
			p.Title, p.Made, p.Expires, p.Live, p.Parts = d.Title, now.Unix(), m.Share.Expires, s.Live, len(parts)
		}
		if err := s.send(ctx, m, p); err != nil {
			if eerr := s.List.End(context.WithoutCancel(ctx), s.Carrier, m.Share.ID, s.Now); eerr != nil {
				return nil, errors.Join(err, eerr)
			}
			return nil, err
		}
	}
	return m, nil
}

func (s *Sender) send(ctx context.Context, m *Made, p Part) error {
	env, err := m.keys.seal(p)
	if err != nil {
		return err
	}
	id, token := m.Share.place(p.N)
	return s.Carrier.put(ctx, id, env, m.Share.Expires, m.Share.Views, token)
}

// grow sends one more part. A share that was ended meanwhile gets nothing: see the end of the function.
func (s *Sender) grow(ctx context.Context, m *Made, msgs []convo.Message) error {
	n, err := s.List.reserve(s.Now(), m.Share.ID, len(msgs))
	if err != nil {
		return err
	}
	err = s.send(ctx, m, Part{N: n, Messages: msgs})
	if errors.Is(err, errTaken) && m.again {
		err = nil // the same messages had arrived the first time; only the answer was lost
	}
	m.again = err != nil
	if err != nil {
		// The place stays empty for good, or the guest could not find what comes after it: give it back.
		_, _ = s.List.edit(s.Now(), m.Share.ID, func(x *Share) error {
			if x.State == StateOpen && x.Parts == n+1 {
				x.Parts, x.Messages = n, x.Messages-len(msgs)
			}
			return nil
		})
		return err
	}
	m.Share.Parts = n + 1
	// SECURITY: CWE-362; the person may have ended the share while the part was on its way, and its removal may have come
	// first. The part is then taken away here.
	if st, err := s.state(m); err != nil || st != StateOpen {
		id, token := m.Share.place(n)
		return errors.Join(errEnded, s.Carrier.remove(context.WithoutCancel(ctx), id, token))
	}
	return nil
}

func (s *Sender) state(m *Made) (string, error) {
	all, err := s.List.Shares()
	if err != nil {
		return "", err
	}
	for _, x := range all {
		if x.ID == m.Share.ID {
			return x.Now(s.Now()), nil
		}
	}
	return StateRevoked, nil
}

// finish tells the guest of a live share that nothing more comes. The word carries no message, so it is also sent after
// a revocation, to a reader who still waits.
func (s *Sender) finish(ctx context.Context, m *Made, why string) {
	n := m.Share.Parts
	if why != EndStopped && m.again {
		// SECURITY: CWE-459; a part whose answer was lost gave its place back, so List.End did not know it. It goes here.
		id, token := m.Share.place(n)
		_ = s.Carrier.remove(ctx, id, token)
	}
	for {
		if why == EndStopped {
			var err error
			if n, err = s.List.reserve(s.Now(), m.Share.ID, 0); err != nil {
				return
			}
		}
		err := s.send(ctx, m, Part{N: n, End: why})
		if why != EndStopped || !m.again || !errors.Is(err, errTaken) {
			break
		}
		// The last messages did arrive and only the answer was lost (the program was stopped in that moment), so they
		// hold this place. The word goes behind them, or the guest would wait until the share expires.
		m.again = false
	}
	if why == EndStopped {
		_, _ = s.List.edit(s.Now(), m.Share.ID, func(x *Share) error {
			if x.State == StateOpen {
				x.State = StateStopped
			}
			return nil
		})
	}
}

// Follower keeps live shares up to date.
type Follower struct {
	Sender *Sender
	Source Source
	Clean  *convo.Cleaner
	// Allow is asked for every batch of new messages, cleaned already. kinds is what the cleaner took out. false leaves
	// the batch out for good.
	Allow func(ctx context.Context, msgs []convo.Message, kinds map[string]int) (bool, error)
	Say   func(string)
	Every time.Duration // between two looks, default 2 s
	Retry time.Duration // after a part that could not be sent, default 10 s
}

// ErrRewritten ends a live share whose conversation file does not begin with the same messages any more.
var ErrRewritten = errors.New("the conversation file was rewritten or replaced, so nothing more is shared from it")

// Follow runs until ctx ends, all shares ended, or the source cannot be followed any more. Every share is told its end.
//
// Security: only messages behind the ones the person saw are taken, and a message counts only when it was the same in two
// looks, so half-written text is not shown (CWE-367).
func (f *Follower) Follow(ctx context.Context, made []*Made) error {
	if f.Every <= 0 {
		f.Every = 2 * time.Second
	}
	if f.Retry <= 0 {
		f.Retry = 10 * time.Second
	}
	s := f.Sender
	defer func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		for _, m := range made {
			if !m.ended {
				s.finish(end, m, EndStopped)
			}
		}
	}()
	var last time.Time
	var size int64 = -1
	var before []convo.Message // new messages at the last look
	slow := time.Time{}
	for {
		open := 0
		for _, m := range made {
			if m.ended {
				continue
			}
			st, err := s.state(m)
			switch {
			case err != nil:
				return err
			case st == StateOpen:
				open++
			default:
				m.ended = true
				if st != StateExpired {
					f.Say("the share for " + m.Share.Guest + " was ended")
					s.finish(ctx, m, EndRevoked)
				}
			}
		}
		if open == 0 {
			return nil
		}
		st, err := os.Stat(f.Source.File)
		if err != nil {
			return errors.New("the conversation file is gone, so nothing more is shared from it")
		}
		if len(before) > 0 || !st.ModTime().Equal(last) || st.Size() != size {
			last, size = st.ModTime(), st.Size()
			_, msgs, _, err := readSource(f.Source.File)
			switch {
			case err != nil: // the program is writing it: look again
				size = -1
			case len(msgs) < f.Source.Seen || markOf(msgs[:f.Source.Seen]) != f.Source.Mark:
				return ErrRewritten
			case len(msgs) > f.Source.Seen:
				fresh := msgs[f.Source.Seen:]
				n := 0
				for n < len(fresh) && n < len(before) && fresh[n] == before[n] {
					n++
				}
				before = fresh[n:]
				if fresh = fresh[:n]; n == 0 {
					break
				}
				f.Source.Seen += n
				f.Source.Mark = markOf(msgs[:f.Source.Seen])
				if out, kinds := f.Clean.Clean(fresh); len(out) > 0 {
					yes, err := f.Allow(ctx, out, kinds)
					if err != nil {
						return err
					}
					for _, m := range made {
						if yes && !m.ended {
							m.queue = append(m.queue, out...)
						}
					}
				}
			}
		}
		if s.Now().After(slow) {
			for _, m := range made {
				if m.ended || len(m.queue) == 0 {
					continue
				}
				if !m.again {
					m.batch = split(m.queue)[0]
				}
				err := s.grow(ctx, m, m.batch)
				switch {
				case errors.Is(err, errEnded): // told at the next look
				case errors.Is(err, errSlow):
					slow = s.Now().Add(time.Minute)
					f.Say("the gateway asks to wait; new messages follow in a minute")
				case err != nil:
					slow = s.Now().Add(f.Retry)
					f.Say("not sent yet: " + err.Error())
				default:
					m.queue = m.queue[len(m.batch):]
				}
			}
		}
		t := time.NewTimer(f.Every)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}
