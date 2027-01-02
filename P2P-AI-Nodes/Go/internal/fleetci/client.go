package fleetci

// client.go -- the machine that asks.
//
// Purpose: Look finds out what a runner offers, Send hands it a commit and follows the job, Follow, List and Cancel are for a
// job that was sent before. Every call uses a connection that already leads to the runner (a reach port forward).
//
// Inputs / trust boundaries: the runner's messages are untrusted. A result counts only when it has the runner's signature and
// answers the ask this machine wrote down before it sent anything (result.go Fits, store.go Settle).
// Outputs: offers, states, a checked Result.
//
// Security controls: CWE-295 (the runner's key is pinned), CWE-345 / CWE-294 (result.go), CWE-117 / CWE-150 (words from fixed
// lists, texts held to their rules), CWE-770, NIST IA-3, SC-8. Dependencies: Go standard library; internal/reach,
// internal/teleport.

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// Client talks to one runner.
type Client struct {
	Key    ed25519.PrivateKey
	Runner string // the runner's key, 64 hex
	// Dial connects to the loopback end of the port forward that leads there.
	Dial func(ctx context.Context) (net.Conn, error)
	// OnState, when set, hears of every change while a job is followed.
	OnState func(state string, ahead int)
	alpn    string // "" is ALPN; a lender of boxes has its own (box.go)
}

// session makes the session. The returned function closes it.
func (c *Client) session(ctx context.Context) (*link, func(), error) {
	pub, err := hex.DecodeString(c.Runner)
	if err != nil {
		return nil, nil, refuse(teleport.RefusedMalformed, "the device key is not 64 hex characters")
	}
	cfg, err := reach.DeviceClientTLS(c.Key, cmp.Or(c.alpn, ALPN), pub)
	if err != nil {
		return nil, nil, refuse(teleport.RefusedMalformed, "the device key is not an Ed25519 key")
	}
	raw, err := c.Dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	done := func() { stop(); _ = raw.Close() }
	_ = raw.SetDeadline(time.Now().Add(handshakeWait))
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		done()
		// Only this module's own texts are told apart; the rest may hold bytes the other side chose (CWE-117).
		what := "nothing that runs checks answered there. Is the other machine running \"--ci-op offer\", and is the port forward open?"
		if errors.Is(err, reach.ErrPostQuantumRequired) {
			what = "it has no post-quantum key exchange; is an old program answering there?"
		} else if err.Error() == reach.DeviceKeyMismatch {
			what = "another device answered than the one you named"
		}
		return nil, nil, refuse(teleport.RefusedFailed, "no session with that device: %s", what)
	}
	_ = conn.SetDeadline(time.Time{})
	l := &link{c: conn, w: stepConn{conn}, peer: c.Runner}
	l.br = bufio.NewReaderSize(l.w, maxMessage)
	return l, done, nil
}

// open makes the session and sends the request. The caller closes the connection with the returned function.
func (c *Client) open(ctx context.Context, m message) (*link, func(), error) {
	l, done, err := c.session(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := l.say(m); err != nil {
		done()
		return nil, nil, refuse(teleport.RefusedCut, "the connection to the other machine ended")
	}
	return l, done, nil
}

// next returns the next message that is not "wait"; a refusal becomes an error.
func (l *link) next() (message, error) {
	for {
		m, err := readMessage(l.br, maxMessage)
		switch {
		case err != nil:
			return m, err
		case m.T == "refused":
			return m, explain(m.Word)
		case m.T != "wait":
			return m, nil
		}
	}
}

// expect is next for one kind of message.
func (l *link) expect(kind string) (message, error) {
	m, err := l.next()
	if err == nil && m.T != kind {
		err = refuse(teleport.RefusedMalformed, "the other machine sent an answer that does not fit")
	}
	return m, err
}

// Look asks the runner what it offers.
func (c *Client) Look(ctx context.Context) (*Offer, error) {
	l, done, err := c.open(ctx, message{T: "offer"})
	if err != nil {
		return nil, err
	}
	defer done()
	m, err := l.expect("offer")
	if err != nil {
		return nil, err
	}
	if m.Offer == nil || !m.Offer.valid() {
		return nil, refuse(teleport.RefusedMalformed, "the other machine sent an answer that does not fit")
	}
	return m.Offer, nil
}

// AskFor is the record of a job that p would be.
func AskFor(p *teleport.Pack, check string) Ask {
	m := &p.Manifest
	return Ask{Job: m.PackID, FleetID: m.FleetID, From: m.From, Runner: m.To, Check: check, Commit: m.Head, Tree: m.Tree.SHA256, Digest: p.Digest}
}

// Send hands the commit in p to the runner as the job a, follows it and returns the result. a must be in store before, so
// that no result is ever believed for an ask nobody wrote down. sent says whether the job may be there: it is false when the
// runner certainly did not take it.
func (c *Client) Send(ctx context.Context, store *Store, p *teleport.Pack, a Asked) (r *Result, sent bool, err error) {
	if err := store.remember(a); err != nil {
		return nil, false, err
	}
	defer func() {
		if !sent && err != nil {
			_ = removeTree(store.at(a.Job))
		}
	}()
	l, done, err := c.open(ctx, message{T: "run", Job: a.Job, Check: a.Check})
	if err != nil {
		return nil, false, err
	}
	defer done()
	if _, err := l.expect("ready"); err != nil {
		return nil, false, err
	}
	_, _ = l.w.Write(p.Head()) // when this fails, the answer below says why
	if _, err := l.expect("go"); err != nil {
		return nil, false, err
	}
	werr := p.WriteBody(l.w)
	var own *teleport.Refusal
	if errors.As(werr, &own) {
		return nil, false, werr // this machine's own temporary files; the runner got half a pack and drops it
	}
	if _, err := l.expect("accepted"); err != nil {
		var no *teleport.Refusal
		cut := errors.As(err, &no) && no.Word == teleport.RefusedCut && werr == nil
		return nil, cut, err
	}
	r, err = c.wait(l, store, a.Job)
	return r, true, err
}

// Follow waits for the result of a job that was sent before, and keeps it in store.
func (c *Client) Follow(ctx context.Context, store *Store, job string) (*Result, error) {
	l, done, err := c.open(ctx, message{T: "follow", Job: job})
	if err != nil {
		return nil, err
	}
	defer done()
	return c.wait(l, store, job)
}

func (c *Client) wait(l *link, store *Store, job string) (*Result, error) {
	for {
		m, err := l.next()
		if err != nil {
			return nil, err
		}
		switch {
		case m.T == "state" && (m.State == StateQueued || m.State == StateRunning) && m.Ahead >= 0:
			if c.OnState != nil {
				c.OnState(m.State, m.Ahead)
			}
		case m.T == "result" && m.Result != nil:
			// SECURITY: CWE-345 / CWE-294; the runner's signature and every field of the own ask.
			if m.Result.Job != job {
				return nil, refuse(teleport.RefusedForged, "the result does not answer this ask: another job")
			}
			if _, err := store.Settle(m.Result); err != nil {
				return nil, err
			}
			return m.Result, nil
		default:
			return nil, refuse(teleport.RefusedMalformed, "the other machine sent an answer that does not fit")
		}
	}
}

// List returns this device's jobs on the runner.
func (c *Client) List(ctx context.Context) ([]Job, error) {
	l, done, err := c.open(ctx, message{T: "list"})
	if err != nil {
		return nil, err
	}
	defer done()
	m, err := l.expect("jobs")
	if err != nil {
		return nil, err
	}
	self := hex.EncodeToString(c.Key.Public().(ed25519.PublicKey))
	if len(m.Jobs) > maxListJobs {
		m.Jobs = m.Jobs[:maxListJobs]
	}
	for i := range m.Jobs {
		// SECURITY: these texts reach a terminal: only what fits its rules, and only this device's own (CWE-150).
		j := &m.Jobs[i]
		if !j.valid() || j.From != self || j.Runner != c.Runner || (!Final(j.State) && j.State != StateQueued && j.State != StateRunning) {
			return nil, refuse(teleport.RefusedMalformed, "the other machine sent an answer that does not fit")
		}
		j.Repo, j.Label = oneLine(j.Repo), oneLine(j.Label)
		j.Queued, j.Started, j.Ended = oneLine(j.Queued), oneLine(j.Started), oneLine(j.Ended)
	}
	return m.Jobs, nil
}

// Cancel ends a job of this device on the runner. Its result says "canceled" and can be fetched.
func (c *Client) Cancel(ctx context.Context, job string) error {
	l, done, err := c.open(ctx, message{T: "cancel", Job: job})
	if err != nil {
		return err
	}
	defer done()
	_, err = l.expect("done")
	return err
}
