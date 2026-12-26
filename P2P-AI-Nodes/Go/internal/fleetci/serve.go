package fleetci

// serve.go -- the network half of a runner.
//
// Purpose: Serve answers on a loopback port that other machines of the fleet reach through a reach port forward (SHP-N15), as
// teleport's accept does. wire.go has the messages.
//
// Inputs / trust boundaries: every connection is untrusted until both ends proved a device key and the fleet log knows the
// other one; after that, the other device may use the five requests, for its own jobs only. Outputs: messages, audit lines.
//
// Security controls: CWE-306 / CWE-287 (mutual TLS 1.3 by device key, post-quantum hybrid always), CWE-863 (fleet log read
// for every connection and while it stays open), CWE-639 / CWE-203 (another device's job and a job that never was get the
// same answer), CWE-668 (loopback listener only), CWE-400 / CWE-770 (connections, per device too, and time), CWE-354 / CWE-345
// (the pack's own checks, and it must be the job that was announced), NIST AC-3, IA-3, SC-8.
//
// Dependencies: Go standard library; internal/fleet, internal/reach, internal/teleport.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	maxConns    = 64
	maxPerPeer  = 16
	maxListJobs = 50
)

// Serve offers the checks on ln until ctx ends; then it ends the jobs and returns. ln must be a loopback listener.
//
// Security: CWE-668; on any other address it refuses to start.
func (r *Runner) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		return errors.New("a runner listens on a loopback address only")
	}
	// SECURITY: one runner per folder, or two would clean up each other's jobs (CWE-362).
	unlock, err := fleet.LockFile(filepath.Join(r.Dir, "runner.lock"), 0)
	if err != nil {
		return errors.New("another runner uses this folder already")
	}
	defer unlock()
	cfg, err := reach.DeviceServerTLS(r.Key, ALPN)
	if err != nil {
		return err
	}
	r.recover()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	open, closeAll := context.WithCancel(context.WithoutCancel(ctx)) // the connections outlive ctx until the jobs are over
	defer closeAll()
	var conns sync.WaitGroup
	conns.Go(func() { r.tend(ctx) })
	pending, peers := make(chan struct{}, maxConns), &peerCount{n: map[string]int{}}
	for {
		c, aerr := ln.Accept()
		if aerr != nil {
			if ctx.Err() == nil {
				err = errors.New("the runner stopped listening")
			}
			break
		}
		select {
		case pending <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		conns.Go(func() {
			defer func() { <-pending }()
			defer c.Close()
			r.serve(open, c, cfg, peers)
		})
	}
	cancel()
	r.stop() // the connections stay open meanwhile, so that whoever waits still gets the result
	closeAll()
	conns.Wait()
	return err
}

// peerCount counts connections per device.
type peerCount struct {
	mu sync.Mutex
	n  map[string]int
}

func (p *peerCount) add(peer string, d int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if d > 0 && p.n[peer] >= maxPerPeer {
		return false
	}
	if p.n[peer] += d; p.n[peer] <= 0 {
		delete(p.n, peer)
	}
	return true
}

// link is one connection of a member.
type link struct {
	c    *tls.Conn
	w    stepConn
	br   *bufio.Reader
	peer string
	mu   sync.Mutex // a ticker and the handler both write
}

func (l *link) say(m message) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return writeMessage(l.w, m)
}

// serve handles one connection.
func (r *Runner) serve(ctx context.Context, raw net.Conn, cfg *tls.Config, peers *peerCount) {
	// When the runner stops, connections get a moment to bring the last result out.
	hard, cancel := context.WithTimeout(context.WithoutCancel(ctx), followLimit)
	defer cancel()
	defer context.AfterFunc(ctx, func() {
		select {
		case <-hard.Done():
		case <-time.After(3 * time.Second):
			_ = raw.Close()
		}
	})()
	_ = raw.SetDeadline(time.Now().Add(handshakeWait))
	conn := tls.Server(raw, cfg)
	if err := conn.HandshakeContext(hard); err != nil {
		r.audit("", "refused word=no_session") // a port scan, a wrong program, a session without the hybrid
		return
	}
	pub, _ := reach.PeerKey(conn.ConnectionState()) // DeviceServerTLS let no other session through
	l := &link{c: conn, w: stepConn{conn}, peer: hex.EncodeToString(pub)}
	l.br = bufio.NewReaderSize(l.w, 64<<10)
	_ = conn.SetDeadline(time.Time{})
	// SECURITY: the session proved a key; now the fleet log says whether it belongs to one of the person's devices.
	if _, _, err := teleport.Members(r.Fleet, r.Now(), r.self, l.peer); err != nil {
		r.no(l, err)
		return
	}
	if !peers.add(l.peer, 1) {
		r.no(l, refuse(teleport.RefusedBusy, "too many connections of one device"))
		return
	}
	defer peers.add(l.peer, -1)
	m, err := readMessage(l.br, maxRequest)
	if err != nil {
		r.no(l, err)
		return
	}
	switch m.T {
	case "offer":
		_ = l.say(message{T: "offer", Offer: r.offer(hard)})
	case "run":
		if err = r.arrive(hard, l, m); err == nil {
			err = r.follow(hard, l, m.Job)
		}
	case "follow":
		err = r.follow(hard, l, m.Job)
	case "list":
		_ = l.say(message{T: "jobs", Jobs: r.list(l.peer)})
	case "cancel":
		if !r.end(m.Job, l.peer, StateCanceled) {
			err = refuse(RefusedNoJob, "no such job")
		} else {
			r.audit(l.peer, "cancel job="+m.Job[:8])
			_ = l.say(message{T: "done"})
		}
	default:
		err = refuse(teleport.RefusedMalformed, "an unknown request")
	}
	if err != nil {
		r.no(l, err)
		return
	}
	_ = conn.CloseWrite()
}

// no tells the other side a refusal, as one fixed word.
func (r *Runner) no(l *link, err error) {
	word := teleport.Word(err)
	r.audit(l.peer, "refused word="+word)
	if l.say(message{T: "refused", Word: word}) == nil {
		// Wait a moment for the other side to stop, so that its system does not throw the answer away.
		_ = l.c.CloseWrite()
		_ = l.c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.Copy(io.Discard, io.LimitReader(l.c, 64<<20))
	}
}

// offer describes this runner. The commands of a check are not part of it.
func (r *Runner) offer(ctx context.Context) *Offer {
	o := &Offer{Sandbox: r.Config.Sandbox, System: runtime.GOOS + "/" + runtime.GOARCH, Slots: r.Config.Parallel, Queue: r.Config.Queue,
		Max: int64(r.Config.MaxPackMB) << 20, Have: r.receiver("").Have(ctx)}
	for _, n := range r.Config.Names() {
		k := r.Config.Checks[n]
		o.Checks = append(o.Checks, CheckInfo{Name: n, Digest: r.Config.digest(n), TimeoutS: k.TimeoutS, DiskMB: k.MaxDiskMB})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	o.Running, o.Queued = r.active, len(r.queue)
	for _, n := range r.arriving {
		o.Queued += n
	}
	return o
}

func (r *Runner) list(peer string) []Job {
	jobs := slices.DeleteFunc(r.store.Jobs(), func(j Job) bool { return j.From != peer })
	return jobs[max(0, len(jobs)-maxListJobs):]
}

// receiver is teleport's receiving side for one job.
func (r *Runner) receiver(folder string) *teleport.Receiver {
	return &teleport.Receiver{Key: r.Key, Fleet: r.Fleet, Log: r.packs, Into: folder, Name: srcFolder, Clones: r.Config.Clones,
		MaxBytes: int64(r.Config.MaxPackMB) << 20, Now: r.Now}
}

// arrive takes one job in: it reserves a place, unpacks the commit into a fresh folder and puts the job into the queue.
//
// Security: teleport checks the pack (signature, both devices, fleet, dates, sizes, names, content, used before). Here the
// check has to be one of the owner's, the pack has to be the announced job and a plain commit, and it has to leave room for
// the check in its share of the disk.
func (r *Runner) arrive(ctx context.Context, l *link, m message) (err error) {
	check, ok := r.Config.Checks[m.Check]
	if !ok { // SECURITY: deny by default; the name is only looked up, never used as text (CWE-78, CWE-117)
		return refuse(RefusedCheck, "no such check")
	}
	if !isHex(m.Job, 32) {
		return refuse(teleport.RefusedMalformed, "not a job id")
	}
	if err := r.reserve(l.peer); err != nil {
		return err
	}
	defer r.release(l.peer)
	if err := os.Mkdir(r.store.at(m.Job), 0o700); err != nil {
		if os.IsExist(err) {
			return refuse(teleport.RefusedReplay, "a job with this id is here already")
		}
		return refuse(teleport.RefusedFailed, "cannot write to the folder of the runner")
	}
	taken := false
	defer func() {
		if !taken {
			_ = removeTree(r.store.at(m.Job))
		}
	}()
	folder := r.store.at(m.Job, runFolder)
	if err := os.Mkdir(folder, 0o700); err != nil {
		return refuse(teleport.RefusedFailed, "cannot write to the folder of the runner")
	}
	if l.say(message{T: "ready"}) != nil {
		return refuse(teleport.RefusedCut, "the connection ended")
	}
	ctx, cancel := context.WithTimeout(ctx, uploadLimit)
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = l.c.NetConn().Close() })()
	in, err := r.receiver(folder).Accept(ctx, l.br, l.peer)
	if err != nil {
		return err
	}
	p := &in.Manifest
	switch {
	case p.PackID != m.Job:
		return refuse(teleport.RefusedForged, "the pack is not the announced job")
	case len(p.Files) > 0 || len(p.LeftOut) > 0:
		return refuse(teleport.RefusedMalformed, "a job is a commit, without uncommitted changes")
	case p.Tree.Bytes+2*p.Bundle.Size > int64(check.MaxDiskMB)<<20:
		return refuse(teleport.RefusedTooLarge, "the checkout is larger than the check may take on the disk")
	}
	if l.say(message{T: "go"}) != nil {
		return refuse(teleport.RefusedCut, "the connection ended")
	}
	quiet := l.alive(ctx)
	_, err = in.Unpack(ctx, l.br)
	quiet()
	if err != nil {
		return err
	}
	j := Job{Ask: Ask{Job: m.Job, FleetID: p.FleetID, From: p.From, Runner: r.self, Check: m.Check, Commit: p.Head, Tree: p.Tree.SHA256, Digest: in.Digest},
		Label: in.Label, Repo: p.Repo}
	if err := r.enqueue(j); err != nil {
		return err
	}
	taken = true
	r.audit(l.peer, "queued check="+m.Check+" commit="+short(p.Head)+" job="+m.Job[:8])
	_ = l.say(message{T: "accepted"}) // when nobody listens any more, the job runs all the same: "fetch" brings its result
	return nil
}

// alive tells the other side every few seconds that this one is still there. The returned function ends that.
func (l *link) alive(ctx context.Context) func() {
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(waitEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if l.say(message{T: "wait"}) != nil {
					return
				}
			}
		}
	}()
	return func() { stop(); <-done }
}

// follow reports the state of a job of the peer until it is over, then its result.
func (r *Runner) follow(ctx context.Context, l *link, id string) error {
	var last Job
	spoke, asked := time.Now(), time.Now()
	for {
		j, res, ok := r.view(id, l.peer)
		if !ok {
			return refuse(RefusedNoJob, "no such job")
		}
		if res != nil {
			_ = l.say(message{T: "result", Result: res})
			return nil
		}
		m := message{T: "wait"}
		if j.State != last.State || j.Ahead != last.Ahead {
			m = message{T: "state", State: j.State, Ahead: j.Ahead}
		}
		if last = j; m.T == "state" || time.Since(spoke) >= waitEvery {
			if l.say(m) != nil {
				return nil // nobody listens any more; the job goes on
			}
			spoke = time.Now()
		}
		// SECURITY: a device that is removed while it waits hears nothing more (CWE-613).
		if time.Since(asked) >= memberEvery {
			if _, _, err := teleport.Members(r.Fleet, r.Now(), r.self, l.peer); err != nil {
				return err
			}
			asked = time.Now()
		}
		select {
		case <-ctx.Done():
			return refuse(teleport.RefusedCut, "this took too long")
		case <-time.After(200 * time.Millisecond):
		}
	}
}
