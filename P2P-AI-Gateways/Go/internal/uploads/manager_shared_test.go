// manager_shared_test.go covers shared mode (PRC-A-02 / PRC-B-09, 2026-12-12): two managers,
// standing for two gateway replicas, on one root with one in-memory coordinator (the gateway
// uses Redis, shared_files.go). Security coverage: no lost index updates between replicas
// (CWE-362); a part write or completion in progress on one replica makes the session busy on
// the other, and its lease expires if that replica dies (CWE-367, CWE-636); start-up orphan
// cleanup leaves another replica's work alone; a lost lock never replaces the index; no
// coordinator, no write (fail closed).
package uploads

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sharedindex"
)

// memCoord is an in-memory Coordinator with switches for failures.
type memCoord struct {
	mu       sync.Mutex
	locked   bool
	ver      int64
	down     bool // every call fails (the lock service is unreachable)
	loseLock bool // Check reports the lock lost
	cond     *sync.Cond
}

func newMemCoord() *memCoord { c := &memCoord{}; c.cond = sync.NewCond(&c.mu); return c }

func (c *memCoord) Lock() (sharedindex.Held, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down {
		return nil, sharedindex.ErrUnavailable
	}
	for c.locked {
		c.cond.Wait()
	}
	c.locked = true
	return &memHeld{c: c}, nil
}

func (c *memCoord) Version() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down {
		return 0, sharedindex.ErrUnavailable
	}
	return c.ver, nil
}

type memHeld struct {
	c    *memCoord
	once sync.Once
}

func (h *memHeld) Check() error {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	if h.c.loseLock {
		return sharedindex.ErrLockLost
	}
	return nil
}

func (h *memHeld) Bump() (int64, error) {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	h.c.ver++
	return h.c.ver, nil
}

func (h *memHeld) Release() {
	h.once.Do(func() {
		h.c.mu.Lock()
		h.c.locked = false
		h.c.cond.Broadcast()
		h.c.mu.Unlock()
	})
}

// sharedPair opens two shared managers on one root.
func sharedPair(t *testing.T) (*Manager, *Manager, *memCoord, string) {
	t.Helper()
	dir := t.TempDir()
	p, err := NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := newMemCoord()
	open := func() *Manager {
		m, err := OpenManager(dir, testLimits(), p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.EnableShared(c); err != nil {
			t.Fatal(err)
		}
		return m
	}
	return open(), open(), c, dir
}

func TestSharedUploadAcrossManagers(t *testing.T) {
	a, b, _, dir := sharedPair(t)
	content := textContent(150 << 10) // 3 parts
	s, err := a.Create(CreateRequest{OwnerID: "k1", Filename: "notes.txt", Size: int64(len(content)), SHA256: digest(content)})
	if err != nil {
		t.Fatal(err)
	}
	// Parts alternate between the replicas; each sees the other's parts.
	for n, off := 1, 0; off < len(content); n, off = n+1, off+int(s.PartSize) {
		end := min(off+int(s.PartSize), len(content))
		m := a
		if n%2 == 0 {
			m = b
		}
		if _, err := m.PutPart("k1", s.ID, n, bytesReader(content[off:end]), digest(content[off:end])); err != nil {
			t.Fatalf("part %d: %v", n, err)
		}
	}
	got, err := a.Get("k1", s.ID)
	if err != nil || len(got.Parts) != 3 {
		t.Fatalf("A sees %v parts (%v)", got, err)
	}
	var fin []Assembled
	done, err := b.Complete("k1", s.ID, storeFinalizer(t, dir, &fin))
	if err != nil || done.State != StateCompleted || done.FileID != "file-1" {
		t.Fatalf("complete on B: %+v %v", done, err)
	}
	// A sees the completion and completing again on A is idempotent.
	again, err := a.Complete("k1", s.ID, nil)
	if err != nil || again.FileID != "file-1" {
		t.Fatalf("A after B completed: %+v %v", again, err)
	}
	// Another owner still gets not found on either replica (CWE-639).
	if _, err := b.Get("k2", s.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner on B: %v", err)
	}
}

func TestSharedUploadNoLostUpdates(t *testing.T) {
	a, b, _, _ := sharedPair(t)
	l := testLimits()
	_ = l
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 20; i++ {
		for _, m := range []*Manager{a, b} {
			wg.Add(1)
			go func(m *Manager, i int) {
				defer wg.Done()
				owner := fmt.Sprintf("owner-%d", i) // one owner per pair: stays under MaxOpenPerOwner
				if _, err := m.Create(CreateRequest{OwnerID: owner, Filename: "a.txt", Size: 10, SHA256: digest([]byte("0123456789"))}); err != nil {
					errs <- err
				}
			}(m, i)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("create: %v", err)
	}
	for _, m := range []*Manager{a, b} {
		total := 0
		for i := 0; i < 20; i++ {
			n, _ := m.OwnerUsage(fmt.Sprintf("owner-%d", i))
			total += n
		}
		if total != 40 {
			t.Fatalf("a replica sees %d of 40 sessions: index updates were lost", total)
		}
	}
}

// slowReader streams part bytes only after release is closed.
type slowReader struct {
	data    []byte
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *slowReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	<-r.release
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestSharedUploadLeasesMakeSessionsBusy(t *testing.T) {
	a, b, _, dir := sharedPair(t)
	content := textContent(100 << 10) // 2 parts
	s, err := a.Create(CreateRequest{OwnerID: "k1", Filename: "notes.txt", Size: int64(len(content)), SHA256: digest(content)})
	if err != nil {
		t.Fatal(err)
	}
	p1 := content[:s.PartSize]
	if _, err := b.PutPart("k1", s.ID, 1, bytesReader(p1), digest(p1)); err != nil {
		t.Fatal(err)
	}
	p2 := content[s.PartSize:]
	sr := &slowReader{data: append([]byte(nil), p2...), started: make(chan struct{}), release: make(chan struct{})}
	res := make(chan error, 1)
	go func() {
		_, err := a.PutPart("k1", s.ID, 2, sr, digest(p2))
		res <- err
	}()
	<-sr.started
	// A part write on A in progress: B must not abort, purge, sweep or complete the session (CWE-367).
	if err := b.Abort("k1", s.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("abort on B during A's write: %v", err)
	}
	if _, busy, _ := b.PurgeOwner("k1"); busy != 1 {
		t.Fatalf("purge on B during A's write: busy=%d", busy)
	}
	// If A dies, its lease expires: B's clock past the lease sees the session free again.
	b.mu.Lock()
	b.now = func() time.Time { return time.Now().Add(writerLease + time.Minute) }
	b.mu.Unlock()
	if sess, _ := b.Get("k1", s.ID); sess == nil {
		// Get uses now for expiry too; the session TTL is longer than the lease.
		t.Fatal("session vanished on B")
	}
	b.mu.Lock()
	b.syncReadLocked()
	busy := b.sessions[s.ID].busy(b.now())
	b.mu.Unlock()
	if busy {
		t.Fatal("an expired writer lease still makes the session busy")
	}
	b.mu.Lock()
	b.now = time.Now
	b.mu.Unlock()
	close(sr.release)
	if err := <-res; err != nil {
		t.Fatalf("A's part write: %v", err)
	}
	// Completion lease: while A completes (finalizer blocked), B answers busy and B's start-up
	// cleanup keeps A's assembly file.
	inFinal, release := make(chan struct{}), make(chan struct{})
	doneA := make(chan error, 1)
	go func() {
		_, err := a.Complete("k1", s.ID, func(as Assembled) (string, error) {
			close(inFinal)
			<-release
			return "f", os.Rename(as.Path, filepath.Join(dir, "final"))
		})
		doneA <- err
	}()
	<-inFinal
	if _, err := b.Complete("k1", s.ID, nil); !errors.Is(err, ErrBusy) {
		t.Fatalf("complete on B during A's completion: %v", err)
	}
	if err := b.Abort("k1", s.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("abort on B during A's completion: %v", err)
	}
	b.mu.Lock()
	b.removeOrphansLocked()
	b.mu.Unlock()
	if _, err := os.Stat(filepath.Join(dir, s.ID+".assemble")); err != nil {
		t.Fatalf("B's cleanup removed A's assembly file: %v", err)
	}
	close(release)
	if err := <-doneA; err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Get("k1", s.ID); got == nil || got.State != StateCompleted {
		t.Fatalf("B after A completed: %+v", got)
	}
}

func TestSharedUploadFailsClosed(t *testing.T) {
	a, _, c, _ := sharedPair(t)
	s, err := a.Create(CreateRequest{OwnerID: "k1", Filename: "a.txt", Size: 10, SHA256: digest([]byte("0123456789"))})
	if err != nil {
		t.Fatal(err)
	}
	// Lock service down: no write (busy), reads keep the last loaded copy.
	c.mu.Lock()
	c.down = true
	c.mu.Unlock()
	if _, err := a.Create(CreateRequest{OwnerID: "k1", Filename: "b.txt", Size: 10, SHA256: digest([]byte("0123456789"))}); !errors.Is(err, ErrBusy) {
		t.Fatalf("create without the lock service: %v", err)
	}
	if _, err := a.Get("k1", s.ID); err != nil {
		t.Fatalf("read without the lock service: %v", err)
	}
	c.mu.Lock()
	c.down, c.loseLock = false, true
	c.mu.Unlock()
	// A lost lock never replaces the index.
	before, _ := os.ReadFile(a.index)
	if err := a.Abort("k1", s.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("abort with a lost lock: %v", err)
	}
	after, _ := os.ReadFile(a.index)
	if string(before) != string(after) {
		t.Fatal("the index was replaced without the lock")
	}
	c.mu.Lock()
	c.loseLock = false
	c.mu.Unlock()
	if _, err := a.Get("k1", s.ID); err != nil {
		t.Fatalf("a failed abort still dropped the session from memory: %v", err)
	}
	if _, err := OpenManager(t.TempDir(), testLimits(), a.policy, nil); err != nil {
		t.Fatal(err)
	}
	if err := (&Manager{}).EnableShared(nil); err == nil {
		t.Fatal("EnableShared accepted a nil coordinator")
	}
}

func bytesReader(b []byte) io.Reader { return &sliceReader{b: b} }

type sliceReader struct{ b []byte }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// TestSharedUploadWriterLeaseRenewsAndLapsesSoon covers the PC-RS-1 finding (2026-12-12): a
// replica killed mid-part left a 15-minute writer lease, so completion on the other replica
// answered 409 busy for 15 minutes. Now a live write renews a short lease while it streams
// (the session stays busy everywhere, CWE-367), and a dead writer's lease lapses within
// writerLease, after which completion goes ahead (CWE-636).
func TestSharedUploadWriterLeaseRenewsAndLapsesSoon(t *testing.T) {
	if writerLease > 2*time.Minute {
		t.Fatalf("writerLease %v: a dead replica would block completion too long", writerLease)
	}
	old := writerRenewEvery
	writerRenewEvery = 10 * time.Millisecond
	t.Cleanup(func() { writerRenewEvery = old })

	a, b, _, dir := sharedPair(t)
	content := textContent(100 << 10) // 2 parts
	s, err := a.Create(CreateRequest{OwnerID: "k1", Filename: "notes.txt", Size: int64(len(content)), SHA256: digest(content)})
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := content[:s.PartSize], content[s.PartSize:]
	if _, err := b.PutPart("k1", s.ID, 1, bytesReader(p1), digest(p1)); err != nil {
		t.Fatal(err)
	}

	// 1. A live, slow write on A: A's renewals push its lease forward (A's clock jumps 10 min
	// so a renewal is visible in whole seconds), and B, even past the first lease, sees busy.
	sr := &slowReader{data: append([]byte(nil), p2...), started: make(chan struct{}), release: make(chan struct{})}
	res := make(chan error, 1)
	go func() {
		_, err := a.PutPart("k1", s.ID, 2, sr, digest(p2))
		res <- err
	}()
	<-sr.started
	jump := time.Now().Add(10 * time.Minute)
	a.mu.Lock()
	a.now = func() time.Time { return jump }
	a.mu.Unlock()
	renewed := false
	for i := 0; i < 200 && !renewed; i++ {
		time.Sleep(10 * time.Millisecond)
		b.mu.Lock()
		b.syncReadLocked()
		for _, exp := range b.sessions[s.ID].Writers {
			if exp >= jump.Add(writerLease).Unix()-1 {
				renewed = true
			}
		}
		b.mu.Unlock()
	}
	if !renewed {
		t.Fatal("a streaming write did not renew its lease")
	}
	b.mu.Lock()
	b.now = func() time.Time { return time.Now().Add(writerLease + time.Minute) }
	b.mu.Unlock()
	if _, err := b.Complete("k1", s.ID, nil); !errors.Is(err, ErrBusy) {
		t.Fatalf("complete on B during A's renewed write: %v", err)
	}
	close(sr.release)
	if err := <-res; err != nil {
		t.Fatalf("A's part write: %v", err)
	}
	a.mu.Lock()
	a.now = time.Now
	a.mu.Unlock()

	// 2. A writer that died right after taking its lease (no renewals): B answers busy now,
	// and completes once writerLease has passed, not after 15 minutes.
	a.mu.Lock()
	h, err := a.beginWriteLocked()
	if err != nil {
		a.mu.Unlock()
		t.Fatal(err)
	}
	a.sessions[s.ID].Writers = map[string]int64{"dead-replica": a.now().Add(writerLease).Unix()}
	if err := a.saveLocked(); err != nil {
		t.Fatal(err)
	}
	a.endWriteLocked(h)
	a.mu.Unlock()
	b.mu.Lock()
	b.now = time.Now
	b.mu.Unlock()
	if _, err := b.Complete("k1", s.ID, nil); !errors.Is(err, ErrBusy) {
		t.Fatalf("complete on B with a fresh dead lease: %v", err)
	}
	b.mu.Lock()
	b.now = func() time.Time { return time.Now().Add(writerLease + 2*time.Second) }
	b.mu.Unlock()
	got, err := b.Complete("k1", s.ID, func(as Assembled) (string, error) {
		return "f", os.Rename(as.Path, filepath.Join(dir, "final"))
	})
	if err != nil || got.State != StateCompleted {
		t.Fatalf("complete on B after the dead lease lapsed: %+v %v", got, err)
	}
}
