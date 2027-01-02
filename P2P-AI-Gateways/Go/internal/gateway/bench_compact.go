package gateway

// bench_compact.go -- NBS-15 follow-up: compaction of the signed benchmark queue log (GATEWAY_BENCH_QUEUE_FILE).
//
// Security (read first): NIST AU-9 / AU-10 and CWE-345 (every checkpoint line is signed with the queue key and
// continues the hash chain of the archived file, so the chain from the first line ever written stays checkable across
// the archive and the new file); NIST AU-11 (nothing is deleted: the old file is kept beside the new one as
// <file>.to-<n>.archived); CWE-367 / CWE-362 (the new file is written under the queue lock, fsynced, replayed into a
// scratch book and only then moved into place with an atomic rename; the old file gets its archive name first, so a
// crash at any step leaves one complete queue file); CWE-20 / CWE-502 (snapshot lines are re-checked field by field like request
// input when replayed); CWE-636 (a checkpoint without its end line refuses to load; a queue file that cannot be opened
// again after the switch stops the queue with 503); NIST AC-6 (full admin key only).
//
// Windows: a file cannot be replaced while it is open. The queue closes its own handle before the switch and opens the
// file again afterwards. Somebody else's handle, for example a replica that is reading GET /v1/bench/log, makes the
// switch fail; the queue then goes on with the old file, and the compaction can be asked for again. It was also seen to
// refuse, now and then and for longer than a second, to replace a file that has a second name (a hard link). So the
// archive is a copy there, and a second name of the same file on other systems.
//
// Purpose: the queue file grows by one line per submit, lease, release, result, verdict and so on, and a restart
// replays every line. Compaction writes the state the gateway holds now (jobs kept in memory, their shards, provider
// strikes and verified-shard tallies) as a checkpoint at the end of the chain and starts a new file with it:
//
//	checkpoint      N = head+1, prev = head hash, snap {seq, jobs, shards, tallies}
//	snap_job        one per job: the submit fields plus cancelled / primary
//	snap_shard      one per shard: state, holder, token hash, result, verification fields
//	snap_tally      one per provider key with strikes or verified shards
//	checkpoint_end  the same counts, so a cut-off checkpoint is refused
//
// Inputs / trust boundaries: POST /v1/bench/compact takes no body. Replay trusts only lines signed by this gateway's
// queue key, and still re-checks every value.
//
// Replicas (NBS-19, bench_log.go): the checkpoint lines are ordinary chained lines after the old head, so a replica
// that is up to date simply reads them next. GET /v1/bench/log answers 410 "compacted" for lines before the new file.
//
// Dependencies: Go standard library only.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
)

// benchSnap is the snapshot part of a checkpoint line. Only the fields of the line's op are set.
type benchSnap struct {
	// checkpoint / checkpoint_end
	Seq     int64 `json:"seq,omitempty"`
	Jobs    int   `json:"jobs,omitempty"`
	Shards  int   `json:"shards,omitempty"`
	Tallies int   `json:"tallies,omitempty"`
	// snap_job
	Cancelled bool `json:"cancelled,omitempty"`
	Primary   int  `json:"primary,omitempty"`
	// snap_shard
	State    string `json:"state,omitempty"`
	Provider string `json:"provider,omitempty"`
	Token    string `json:"token_sha256,omitempty"`
	Leased   int64  `json:"leased,omitempty"` // Unix ms
	Attempts int    `json:"attempts,omitempty"`
	Result   string `json:"result_sha256,omitempty"`
	Bytes    int64  `json:"result_bytes,omitempty"`
	Node     string `json:"node,omitempty"`
	Role     string `json:"role,omitempty"`
	Of       int    `json:"of,omitempty"`
	Verdict  string `json:"verdict,omitempty"`
	Use      int    `json:"use,omitempty"`
	// snap_tally
	Strikes int `json:"strikes,omitempty"`
	Credits int `json:"credits,omitempty"`
}

const (
	benchSnapMaxCount = 1_000_000 // CWE-770: bound on any count or tally in a checkpoint
	benchSnapShards   = benchMaxShards * 3
)

var benchShardStates = map[string]bool{"queued": true, "leased": true, "running": true, "submitted": true}

// applySnap applies the checkpoint ops. It reports done=true when e was one of them. Caller holds b.mu (or loads).
//
// Security: checkpoint ops are accepted only as one unbroken block at the start of a file (CWE-345: an old snapshot
// cannot be spliced into the middle of a chain), and each value is checked like request input (CWE-20).
func (b *benchBook) applySnap(e *benchLogEntry) (bool, error) {
	isSnap := e.Op == "checkpoint" || e.Op == "snap_job" || e.Op == "snap_shard" || e.Op == "snap_tally" ||
		e.Op == "checkpoint_end"
	if !isSnap {
		if b.snapOpen {
			return true, errors.New("a queue entry inside a checkpoint")
		}
		return false, nil
	}
	s := e.Snap
	if s == nil {
		return true, errors.New("checkpoint entry without snap")
	}
	bad := func() (bool, error) { return true, fmt.Errorf("bad %s entry", e.Op) }
	if e.Op == "checkpoint" {
		// Only the first line of a file (replay sets logBase from it) and only into an empty book.
		if b.file != nil || b.snapOpen || len(b.jobs) > 0 || e.N != b.logBase+1 || s.Seq < 0 ||
			s.Jobs < 0 || s.Jobs > benchSnapMaxCount || s.Shards < 0 || s.Shards > benchSnapMaxCount ||
			s.Tallies < 0 || s.Tallies > benchSnapMaxCount {
			return bad()
		}
		b.snapOpen, b.snapGot, b.seq = true, benchSnap{}, s.Seq
		return true, nil
	}
	if !b.snapOpen {
		return true, errors.New("a checkpoint entry outside a checkpoint")
	}
	switch e.Op {
	case "snap_job":
		// SECURITY: the same checks as a submit line (CWE-20), plus the snapshot's own counts.
		if !benchJobIDRe.MatchString(e.Job) || b.jobs[e.Job] != nil || !benchCIDRe.MatchString(e.Model) ||
			!benchSuiteRe.MatchString(e.Suite) || !benchTiers[e.Tier] || e.Count < 1 || e.Count > benchSnapShards ||
			s.Primary < 1 || s.Primary > benchMaxShards || s.Primary > e.Count || e.Needs == nil ||
			!benchNeedsOK(*e.Needs) || e.Key == "" || len(e.Key) > 128 || e.Seq < 1 || e.Seq > b.seq ||
			(e.ReqID != "" && !benchReqIDRe.MatchString(e.ReqID)) ||
			(e.Reference != "" && !benchTokenRe.MatchString(e.Reference)) || len(e.Receipt) > 256 {
			return bad()
		}
		j := &benchJob{ID: e.Job, KeyID: e.Key, ModelCID: e.Model, Suite: e.Suite, Tier: e.Tier, RequestID: e.ReqID,
			Needs: *e.Needs, OrderAt: e.OrderAt, Seq: e.Seq, Receipt: e.Receipt, Cancelled: s.Cancelled,
			Primary: s.Primary, Verify: e.Verify, Reference: e.Reference}
		for i := 0; i < e.Count; i++ {
			j.Shards = append(j.Shards, nil) // filled by snap_shard lines; a missing one fails checkpoint_end
		}
		b.jobs[j.ID] = j
		i := sort.Search(len(b.order), func(i int) bool { return benchBefore(j, b.order[i]) })
		b.order = append(b.order, nil)
		copy(b.order[i+1:], b.order[i:])
		b.order[i] = j
		b.snapGot.Jobs++
	case "snap_shard":
		j := b.jobs[e.Job]
		if j == nil || e.Shard < 0 || e.Shard >= len(j.Shards) || j.Shards[e.Shard] != nil || !benchShardStates[s.State] ||
			len(s.Provider) > 128 || (s.Node != "" && !benchTokenRe.MatchString(s.Node)) ||
			s.Attempts < 0 || s.Attempts > benchSnapMaxCount || s.Bytes < 0 || s.Bytes > benchMaxResult ||
			(s.Verdict != "" && !benchVerdicts[s.Verdict]) || s.Use < 0 || s.Use >= len(j.Shards) {
			return bad()
		}
		moving := s.State == "leased" || s.State == "running"
		switch {
		case moving && (!benchTokenRe.MatchString(s.Token) || s.Provider == ""),
			!moving && s.Token != "",
			s.State == "submitted" && (!benchTokenRe.MatchString(s.Result) || s.Bytes < 1 || s.Provider == ""),
			s.State != "submitted" && s.Result != "",
			e.Shard < j.Primary && (s.Role != "" || s.Of != 0),
			e.Shard >= j.Primary && ((s.Role != "verify" && s.Role != "tiebreak") || s.Of < 0 || s.Of >= j.Primary),
			e.Shard >= j.Primary && (s.Verdict != "" || s.Use != 0):
			return bad()
		}
		j.Shards[e.Shard] = &benchShard{State: s.State, Provider: s.Provider, TokenHash: s.Token,
			Leased: time.UnixMilli(s.Leased), Attempts: s.Attempts, Result: s.Result, Bytes: s.Bytes, Node: s.Node,
			Role: s.Role, Of: s.Of, Verdict: s.Verdict, Use: s.Use}
		b.snapGot.Shards++
	case "snap_tally":
		if e.Key == "" || len(e.Key) > 128 || s.Strikes < 0 || s.Strikes > benchSnapMaxCount || s.Credits < 0 ||
			s.Credits > benchSnapMaxCount || (s.Strikes == 0 && s.Credits == 0) {
			return bad()
		}
		if _, dup := b.strikes[e.Key]; dup {
			return bad()
		}
		if _, dup := b.credits[e.Key]; dup {
			return bad()
		}
		if s.Strikes > 0 {
			b.strikes[e.Key] = s.Strikes
		}
		if s.Credits > 0 {
			b.credits[e.Key] = s.Credits
		}
		b.snapGot.Tallies++
	case "checkpoint_end":
		// SECURITY: every announced job, shard and tally arrived (a cut-off checkpoint fails closed, CWE-636).
		if s.Jobs != b.snapGot.Jobs || s.Shards != b.snapGot.Shards || s.Tallies != b.snapGot.Tallies {
			return bad()
		}
		for _, j := range b.jobs {
			for _, sh := range j.Shards {
				if sh == nil {
					return bad()
				}
			}
		}
		b.snapOpen, b.snapEnd = false, e.N
	}
	return true, nil
}

// snapshotEntries is the checkpoint block for the book's current state. Caller holds b.mu.
func (b *benchBook) snapshotEntries() []*benchLogEntry {
	out := []*benchLogEntry{}
	shards := 0
	for _, j := range b.order {
		needs := j.Needs
		out = append(out, &benchLogEntry{Op: "snap_job", Job: j.ID, Key: j.KeyID, Model: j.ModelCID, Suite: j.Suite,
			Tier: j.Tier, ReqID: j.RequestID, Count: len(j.Shards), Needs: &needs, OrderAt: j.OrderAt, Seq: j.Seq,
			Receipt: j.Receipt, Verify: j.Verify, Reference: j.Reference,
			Snap: &benchSnap{Cancelled: j.Cancelled, Primary: j.Primary}})
		for i, s := range j.Shards {
			sn := &benchSnap{State: s.State, Provider: s.Provider, Token: s.TokenHash, Attempts: s.Attempts,
				Result: s.Result, Bytes: s.Bytes, Node: s.Node, Role: s.Role, Of: s.Of, Verdict: s.Verdict, Use: s.Use}
			if !s.Leased.IsZero() {
				sn.Leased = s.Leased.UnixMilli()
			}
			out = append(out, &benchLogEntry{Op: "snap_shard", Job: j.ID, Shard: i, Snap: sn})
			shards++
		}
	}
	keys := map[string]bool{}
	for k := range b.strikes {
		keys[k] = true
	}
	for k := range b.credits {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		if b.strikes[k] > 0 || b.credits[k] > 0 {
			sorted = append(sorted, k)
		}
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		out = append(out, &benchLogEntry{Op: "snap_tally", Key: k, Snap: &benchSnap{Strikes: b.strikes[k], Credits: b.credits[k]}})
	}
	counts := benchSnap{Jobs: len(b.order), Shards: shards, Tallies: len(sorted)}
	head := counts
	head.Seq = b.seq
	end := counts
	return append(append([]*benchLogEntry{{Op: "checkpoint", Snap: &head}}, out...),
		&benchLogEntry{Op: "checkpoint_end", Snap: &end})
}

// compact writes the checkpoint to a new file, checks it by replaying it, keeps the old file as an archive and
// switches the queue to the new file. Caller holds b.mu. It returns the archive's file name and the bytes written.
//
// Security: see the file header (CWE-367 ordering: write + fsync + verify, link the old file, rename the new one).
func (b *benchBook) compact() (string, int64, error) {
	if b.closed {
		return "", 0, errBenchClosed
	}
	if b.file == nil {
		return "", 0, errors.New("no queue file")
	}
	if b.n == 0 || b.n == b.snapEnd {
		return "", 0, errors.New("nothing to compact (empty, or nothing new since the last compaction)")
	}
	path := b.file.Name()
	archive := path + ".to-" + strconv.FormatInt(b.n, 10) + ".archived"
	named := false // the archive is there already
	if old, err := os.Lstat(archive); err == nil {
		// An earlier compaction made the archive and then stopped before the switch, so it is right and is used now. Any
		// other file under this name is evidence and stays as it is (NIST AU-11).
		if named = benchSameContent(path, archive, old); !named {
			return "", 0, errors.New("nothing to compact since the last compaction")
		}
	}
	tmp := path + ".compact.tmp"
	_ = os.Remove(tmp)                                                    // a leftover from a crash during an earlier compaction
	fh, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // SECURITY: new, owner-only (CWE-732)
	if err != nil {
		return "", 0, errors.New("cannot create the compacted file")
	}
	w := bufio.NewWriter(fh)
	n, prev, at := b.n, b.prev, b.now().UnixMilli()
	var size int64
	for _, e := range b.snapshotEntries() {
		n++
		e.N, e.Prev, e.At = n, prev, at
		line, err := b.signEntry(e)
		if err == nil && len(line) >= benchLineLimit {
			err = errors.New("a job is too large for one checkpoint line")
		}
		if err != nil {
			fh.Close()
			os.Remove(tmp)
			return "", 0, err
		}
		h := sha256.Sum256(line)
		prev = hex.EncodeToString(h[:])
		w.Write(line)
		w.WriteByte('\n')
		size += int64(len(line)) + 1
	}
	if err := w.Flush(); err != nil || fh.Sync() != nil || fh.Close() != nil {
		os.Remove(tmp)
		return "", 0, errors.New("cannot write the compacted file")
	}
	// Check: the new file must replay into the same queue before it replaces anything.
	check := &benchBook{jobs: map[string]*benchJob{}, strikes: map[string]int{}, credits: map[string]int{},
		priv: b.priv, pub: b.pub, prev: zeroHash64, leaseFor: b.leaseFor, now: b.now}
	if err := check.openFile(tmp); err != nil {
		os.Remove(tmp)
		return "", 0, fmt.Errorf("the compacted file does not replay: %v", err)
	}
	check.file.Close()
	if check.n != n || check.prev != prev || len(check.jobs) != len(b.jobs) {
		os.Remove(tmp)
		return "", 0, errors.New("the compacted file does not match the queue")
	}
	// SECURITY: keep the old file (NIST AU-11) before the atomic switch; a crash here leaves the old file in place.
	if !named {
		if err := benchKeepArchive(path, archive); err != nil {
			os.Remove(tmp)
			return "", 0, errors.New("cannot keep the old queue file as an archive")
		}
	}
	// Our own handle goes first, because Windows does not replace an open file. Its lines were synced one by one, so
	// closing it loses nothing. The lock is held: no entry can arrive while there is no open file.
	b.file.Close()
	if err := b.rename(tmp, path); err != nil {
		os.Remove(archive) // may fail for the same reason as the rename; the next compaction uses the name, see above
		os.Remove(tmp)
		if err := b.reopen(path, b.fileSize); err != nil {
			return "", 0, err
		}
		return "", 0, errors.New("cannot move the compacted file into place; the queue goes on with the old one")
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync() // the rename is durable before the answer
		d.Close()
	}
	if err := b.reopen(path, size); err != nil {
		return "", 0, err
	}
	b.fileSize, b.logBase, b.n, b.prev, b.snapEnd = size, b.n, n, prev, n
	return filepath.Base(archive), size, nil
}

// benchLinkArchive says whether the archive may be a second name of the queue file (see the file header). A variable, so
// that the tests can check the copy on every system.
var benchLinkArchive = runtime.GOOS != "windows"

// benchKeepArchive keeps the queue file at path under the name archive too, which nobody uses yet: as a second name, or
// as a copy where the system or the disk is no good for that.
//
// Security: a copy gets its name only when it is complete and on the disk, so a crash never leaves a part of the log
// that looks like an archive (NIST AU-9, AU-11). It is owner-only (CWE-732).
func benchKeepArchive(path, archive string) error {
	if benchLinkArchive && os.Link(path, archive) == nil {
		return nil
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := archive + ".tmp"
	_ = os.Remove(tmp) // a leftover from a crash
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Sync(), out.Close()); err == nil {
		err = replacefile.Rename(tmp, archive)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// benchSameContent says whether the file archive, whose Lstat answer is st, is the queue file at path or a complete copy
// of it.
//
// Security: a link is never followed (CWE-59).
func benchSameContent(path, archive string, st os.FileInfo) bool {
	cur, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != cur.Size() {
		return false
	}
	if os.SameFile(st, cur) {
		return true
	}
	var sums [2][sha256.Size]byte
	for i, name := range []string{path, archive} {
		f, err := os.Open(name)
		if err != nil {
			return false
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return false
		}
		h.Sum(sums[i][:0])
	}
	return sums[0] == sums[1]
}

// reopen opens the queue file for appends again after compact closed it. want is the length the file must have; the
// caller holds b.mu and sets the other fields that belong to the file.
//
// Security: the file on disk is complete in every case, but this process may append only to the very file it knows. If
// the file does not open, is a link (CWE-59) or has another length, every route answers 503 until a restart, which
// reads and checks the file from the start (fail closed, CWE-636). Going on without a file would take jobs and lose
// them.
func (b *benchBook) reopen(path string, want int64) error {
	var fh *os.File
	st, err := os.Lstat(path)
	if err == nil && st.Mode().IsRegular() {
		fh, err = replacefile.OpenFile(path, os.O_RDWR|os.O_APPEND, 0o600) // a virus scanner may look at the new file first
	}
	if fh != nil {
		if now, err := fh.Stat(); err == nil && os.SameFile(st, now) && now.Size() == want {
			b.file = fh
			return nil
		}
		fh.Close()
	}
	b.loadErr = errors.New("the queue file could not be opened again after a compaction; restart the gateway")
	log.Printf("bench: %v", b.loadErr)
	return b.loadErr
}

const zeroHash64 = "0000000000000000000000000000000000000000000000000000000000000000"

// benchCompact serves POST /v1/bench/compact (full admin key).
func (g *Gateway) benchCompact(w http.ResponseWriter, b *benchBook, k *APIKey) *apiErr {
	if k.Role != "admin" {
		return newErr(403, "a full admin key is required", "forbidden") // SECURITY: AC-6
	}
	if b.file == nil {
		return newErr(409, "the queue has no log file (GATEWAY_BENCH_QUEUE_FILE is not set)", "not_durable")
	}
	if b.sh != nil {
		return newErr(409, "compaction is not available for a shared queue (GATEWAY_REDIS_URL)", "shared_queue")
	}
	before, base := b.fileSize, b.n
	archive, size, err := b.compact()
	if err != nil {
		log.Printf("bench: compaction refused or failed: %v", err)
		return newErr(409, "compaction did not run: "+err.Error(), "compaction_failed")
	}
	// NIST AU-2: who compacted, and where the old lines are kept.
	log.Printf("bench: queue log compacted by key %s at line %d (%d -> %d bytes; old file kept as %s)", k.ID, base,
		before, size, archive)
	return ok(w, Map{"object": "bench.compaction", "first_line": base + 1, "head": b.n, "bytes_before": before,
		"bytes_after": size, "archived": archive, "jobs": len(b.jobs)})
}
