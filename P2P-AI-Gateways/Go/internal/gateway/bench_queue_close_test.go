package gateway

// bench_queue_close_test.go — tests for the queue file's life around a stop and a compaction (bench_queue.go close and
// benchBook, bench_compact.go compact and reopen, bench_log.go): a stopped queue takes nothing, in the file or in
// memory (CWE-636); one loader at a time (CWE-362, CWE-772); the queue's own handle is closed before the compacted
// file replaces the old one, because Windows does not replace an open file; a switch that fails leaves the old queue
// working and nothing behind; a file that cannot be opened again stops the queue, and so does a second gateway on the
// same file; log pages keep their line numbers while compactions run (CWE-367).

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// openHandles lists the files below dir that this process has open (Linux only, from /proc; nil elsewhere). It lets
// Linux find what only Windows punishes: a file that is still open cannot be moved or deleted there.
func openHandles(t *testing.T, dir string) []string {
	t.Helper()
	if !haveProc() {
		return nil // Windows reports the same fault itself
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		real = dir
	}
	out := []string{}
	for _, fd := range fds {
		if to, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil && strings.HasPrefix(to, real+"/") {
			out = append(out, to)
		}
	}
	return out
}

func haveProc() bool { return runtime.GOOS == "linux" }

func TestBenchQueueClosedTakesNothing(t *testing.T) {
	for _, file := range []bool{true, false} {
		t.Run(fmt.Sprintf("file=%v", file), func(t *testing.T) {
			dir := t.TempDir()
			cfg := benchOnCfg
			if file {
				cfg = benchFileCfg(dir)
			}
			e := setup(t, cfg)
			sub := e.userKey(-1)
			benchSubmit(t, e, sub, "gsm8k", 1)
			b := e.gw.benchBook()
			e.gw.Close()
			e.gw.closeBenchBook() // again: nothing happens
			b.close()
			n, jobs := b.n, len(b.jobs)
			b.mu.Lock()
			_, _, ae := b.enqueueLocked("another-key", benchCID, "bbh", "quick", "", 1, benchNeeds{Modality: "text"}, b.now())
			_, _, cerr := b.compact()
			b.mu.Unlock()
			if ae == nil || ae.status != 503 {
				t.Fatalf("a stopped queue took a job: %v", ae)
			}
			if !errors.Is(cerr, errBenchClosed) || !errors.Is(b.down(), errBenchClosed) {
				t.Fatalf("compact: %v, down: %v", cerr, b.down())
			}
			if b.n != n || len(b.jobs) != jobs {
				t.Fatalf("the queue changed after the stop: line %d -> %d, jobs %d -> %d", n, b.n, jobs, len(b.jobs))
			}
			// A request that outlives the stop is told so. This server is the test's own and still answers.
			for _, path := range []string{"/v1/bench/queue", "/v1/bench/log?from=1"} {
				if r := e.call("GET", path, adminKey, nil); r.status != 503 || !strings.Contains(r.text, "stopping") {
					t.Fatalf("%s after the stop: %d %s", path, r.status, r.text)
				}
			}
			if left := openHandles(t, dir); len(left) > 0 {
				t.Fatalf("still open after the stop: %v", left)
			}
		})
	}
}

func TestBenchBookFirstUseAfterTheStop(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, benchFileCfg(dir))
	e.gw.Close()
	if b := e.gw.benchBook(); !errors.Is(b.down(), errBenchClosed) {
		t.Fatalf("a queue loaded after the stop works: %v", b.down())
	}
	if left := openHandles(t, dir); len(left) > 0 {
		t.Fatalf("still open: %v", left)
	}
}

func TestBenchBookHasOneLoader(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, benchFileCfg(dir))
	const n = 32
	books := make([]*benchBook, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range books {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			books[i] = e.gw.benchBook()
		}()
	}
	close(start)
	wg.Wait()
	for _, b := range books {
		if b != books[0] || b == nil {
			t.Fatal("two queues for one gateway")
		}
	}
	if open := openHandles(t, dir); haveProc() && len(open) != 1 {
		t.Fatalf("the queue file is open %d times: %v", len(open), open)
	}
}

// compactEnv is a gateway with a queue file and a few lines in it.
func compactEnv(t *testing.T) (*env, *benchBook, string, string) {
	t.Helper()
	dir := t.TempDir()
	e := setup(t, benchFileCfg(dir))
	sub := e.userKey(-1)
	for i := 0; i < 3; i++ {
		benchSubmit(t, e, sub, fmt.Sprintf("suite-%d", i), 1)
	}
	return e, e.gw.benchBook(), sub, filepath.Join(dir, "bench-queue.jsonl")
}

// folder lists the names beside the queue file.
func folder(t *testing.T, path string) string {
	t.Helper()
	list, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, x := range list {
		names = append(names, x.Name())
	}
	return strings.Join(names, " ")
}

func TestBenchCompactClosesItsHandleBeforeTheSwitch(t *testing.T) {
	e, b, _, path := compactEnv(t)
	calls := 0
	b.rename = func(from, to string) error {
		calls++
		if open := openHandles(t, filepath.Dir(path)); len(open) > 0 {
			t.Errorf("open while the file is replaced (Windows refuses that): %v", open)
		}
		if _, err := b.file.Stat(); err == nil {
			t.Error("the queue still holds the old file open")
		}
		return os.Rename(from, to)
	}
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 200 || calls != 1 {
		t.Fatalf("compact: %d %s (%d renames)", r.status, r.text, calls)
	}
	if open := openHandles(t, filepath.Dir(path)); haveProc() && len(open) != 1 {
		t.Fatalf("after the switch the queue file must be open once: %v", open)
	}
}

func TestBenchCompactGoesOnWhenTheSwitchFails(t *testing.T) {
	e, b, sub, path := compactEnv(t)
	before, names := readText(t, path), folder(t, path)
	b.rename = func(string, string) error {
		return errors.New("the process cannot access the file because it is being used by another process")
	}
	n, prev, size, base := b.n, b.prev, b.fileSize, b.logBase
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 409 || !strings.Contains(r.text, "goes on with the old one") {
		t.Fatalf("compact: %d %s", r.status, r.text)
	}
	if readText(t, path) != before || folder(t, path) != names {
		t.Fatalf("left behind: %s (before: %s)", folder(t, path), names)
	}
	if b.n != n || b.prev != prev || b.fileSize != size || b.logBase != base || b.down() != nil {
		t.Fatalf("the queue moved: line %d -> %d, size %d -> %d, down %v", n, b.n, size, b.fileSize, b.down())
	}
	// New work goes into the old file, and a restart reads all of it.
	benchSubmit(t, e, sub, "after-the-failure", 1)
	restartBench(e)
	r := e.call("GET", "/v1/bench/jobs", sub, nil)
	if r.status != 200 || len(r.json["data"].([]any)) != 4 {
		t.Fatalf("after a restart: %d %s", r.status, r.text)
	}
	// And the next compaction works.
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 200 {
		t.Fatalf("compact again: %d %s", r.status, r.text)
	}
}

// The same with a copy as the archive, which is what Windows gets (and a disk that knows no second names).
func TestBenchCompactKeepsACopy(t *testing.T) {
	was := benchLinkArchive
	benchLinkArchive = false
	defer func() { benchLinkArchive = was }()
	e, b, _, path := compactEnv(t)
	archive := path + ".to-" + strconv.FormatInt(b.n, 10) + ".archived"
	old := readText(t, path)
	b.rename = func(string, string) error { return errors.New("refused") }
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 409 || readText(t, path) != old {
		t.Fatalf("compact: %d %s", r.status, r.text)
	}
	if _, err := os.Lstat(archive); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the copy stays behind: %s", folder(t, path))
	}
	// A complete copy from a compaction that stopped before the switch is used.
	if err := os.WriteFile(archive, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	b.rename = os.Rename
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 200 {
		t.Fatalf("compact beside a copy: %d %s", r.status, r.text)
	}
	a, errA := os.Stat(archive)
	q, errQ := os.Stat(path)
	if errA != nil || errQ != nil || os.SameFile(a, q) || readText(t, archive) != old {
		t.Fatalf("the archive: %s", folder(t, path))
	}
	// SECURITY: a file of the same length with other content is evidence (NIST AU-11): it is never touched.
	e, b, _, path = compactEnv(t)
	archive = path + ".to-" + strconv.FormatInt(b.n, 10) + ".archived"
	other := strings.Repeat("x", len(readText(t, path)))
	if err := os.WriteFile(archive, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 409 || readText(t, archive) != other {
		t.Fatalf("compact over another file: %d %s", r.status, r.text)
	}
}

// A compaction that stopped before the switch leaves the second name of the file behind. The next one uses it.
func TestBenchCompactUsesAnOldSecondName(t *testing.T) {
	e, b, _, path := compactEnv(t)
	archive := path + ".to-" + strconv.FormatInt(b.n, 10) + ".archived"
	if err := os.Link(path, archive); err != nil {
		t.Fatal(err)
	}
	old := readText(t, path)
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 200 {
		t.Fatalf("compact beside a second name of the same file: %d %s", r.status, r.text)
	}
	if readText(t, archive) != old {
		t.Fatal("the archive is not the old file")
	}

	// SECURITY: an archive that is another file is evidence (NIST AU-11): it is never touched.
	e, b, _, path = compactEnv(t)
	archive = path + ".to-" + strconv.FormatInt(b.n, 10) + ".archived"
	if err := os.WriteFile(archive, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 409 || readText(t, archive) != "kept" {
		t.Fatalf("compact over a real archive: %d %s", r.status, r.text)
	}
}

func TestBenchCompactStopsWhenTheFileCannotBeReopened(t *testing.T) {
	for name, after := range map[string]func(path string) error{
		"gone":           os.Remove,
		"another length": func(p string) error { return os.WriteFile(p, []byte("{}\n"), 0o600) },
		"a folder": func(p string) error {
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.Mkdir(p, 0o700)
		},
	} {
		for _, switched := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, switched=%v", name, switched), func(t *testing.T) {
				e, b, sub, path := compactEnv(t)
				b.rename = func(from, to string) error {
					if switched {
						if err := os.Rename(from, to); err != nil {
							return err
						}
						return after(path)
					}
					if err := after(path); err != nil {
						t.Error(err)
					}
					return errors.New("refused")
				}
				if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 409 || !strings.Contains(r.text, "restart") {
					t.Fatalf("compact: %d %s", r.status, r.text)
				}
				// SECURITY: no job is taken any more, not even in memory (CWE-636).
				jobs := len(b.jobs)
				if r := e.call("POST", "/v1/bench/jobs", sub, Map{"model_cid": benchCID, "suite": "late", "shards": 1,
					"needs": Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"}}); r.status != 503 {
					t.Fatalf("a job after the failure: %d %s", r.status, r.text)
				}
				b.mu.Lock()
				_, _, ae := b.enqueueLocked("k", benchCID, "late", "quick", "", 1, benchNeeds{Modality: "text"}, b.now())
				b.mu.Unlock()
				if ae == nil || len(b.jobs) != jobs {
					t.Fatal("a request that was already running got its job into memory")
				}
			})
		}
	}
}

func TestBenchQueueStopsAfterATornLine(t *testing.T) {
	e, b, sub, path := compactEnv(t)
	before := readText(t, path)
	good := b.file
	ro, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	job := func(suite string) resp {
		return e.call("POST", "/v1/bench/jobs", sub, Map{"model_cid": benchCID, "suite": suite, "shards": 1,
			"needs": Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"}})
	}
	// A write that fails without leaving a trace: this job is refused, the next one is taken.
	b.mu.Lock()
	b.file = ro
	b.mu.Unlock()
	if r := job("refused"); r.status != 503 || readText(t, path) != before || b.down() != nil {
		t.Fatalf("failed write: %d %s, down %v", r.status, r.text, b.down())
	}
	b.mu.Lock()
	b.file = good
	b.mu.Unlock()
	if r := job("taken"); r.status != 201 {
		t.Fatalf("after the failed write: %d %s", r.status, r.text)
	}
	// A write that fails while the file holds bytes this gateway did not write: nothing more is written.
	if err := os.WriteFile(path, []byte(readText(t, path)+strings.Repeat("x", 9000)), 0o600); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.file = ro
	b.mu.Unlock()
	if r := job("torn"); r.status != 503 {
		t.Fatalf("torn write: %d %s", r.status, r.text)
	}
	b.mu.Lock()
	b.file = good
	b.mu.Unlock()
	if r := job("after"); r.status != 503 || !errors.Is(b.down(), errTornLine) {
		t.Fatalf("after a torn write: %d %s, down %v", r.status, r.text, b.down())
	}
}

// TestBenchTwoGatewaysOnOneFile: somebody starts the new gateway before the old one has ended. The one that writes
// second stops with 503. It used to put its line behind that of the other, and then neither of them could be started.
func TestBenchTwoGatewaysOnOneFile(t *testing.T) {
	dir := t.TempDir()
	first, second := setup(t, benchFileCfg(dir)), setup(t, benchFileCfg(dir))
	for _, e := range []*env{first, second} {
		eq(t, e.call("GET", "/v1/bench/queue", adminKey, nil).status, 200, "both have read the file")
	}
	job := Map{"model_cid": benchCID, "suite": "of-the-second", "shards": 1, "needs": Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"}}
	benchSubmit(t, first, adminKey, "of-the-first", 1)
	for range 2 {
		eq(t, second.call("POST", "/v1/bench/jobs", adminKey, job).status, 503, "the gateway that writes second")
	}
	benchSubmit(t, first, adminKey, "of-the-first-again", 1)
	restartBench(second)
	if r := second.call("GET", "/v1/bench/jobs", adminKey, nil); r.status != 200 || len(r.json["data"].([]any)) != 2 {
		t.Fatalf("the file afterwards: %d %s", r.status, r.text)
	}
}

// The page opens the file while it still holds the queue's lock. A named pipe stands in the file's place here: opening
// it waits for a writer, so the test can look at the lock at exactly that moment. The queue keeps its own open file.
func TestBenchLogPageOpensTheFileUnderTheLock(t *testing.T) {
	if isWindows() {
		t.Skip("needs a named pipe in a folder (mkfifo) and an open file that can be renamed")
	}
	e, b, _, path := compactEnv(t)
	text := readText(t, path)
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("mkfifo", "-m", "600", path).CombinedOutput(); err != nil {
		t.Skipf("mkfifo: %v %s", err, out)
	}
	w := httptest.NewRecorder()
	done := make(chan *apiErr, 1)
	go func() {
		done <- e.gw.benchLogPage(w, httptest.NewRequest("GET", "/v1/bench/log?from=1", nil), b, &APIKey{Role: "admin"})
	}()
	free := func() bool {
		if b.mu.TryLock() {
			b.mu.Unlock()
			return true
		}
		return false
	}
	for end := time.Now().Add(5 * time.Second); free(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the page did not hold the lock while it waited for the file")
		}
	}
	for range 50 {
		time.Sleep(2 * time.Millisecond)
		if free() {
			t.Fatal("the lock was given back before the file was open")
		}
	}
	in, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, werr := in.WriteString(text)
	in.Close()
	if ae := <-done; ae != nil || werr != nil || strings.Count(w.Body.String(), "bj_") != 3 {
		t.Fatalf("page: %v, write: %v, answer %.300s", ae, werr, w.Body.String())
	}
}

func TestBenchLogPagesKeepTheirNumbersDuringCompactions(t *testing.T) {
	e, b, _, _ := compactEnv(t)
	// The route's own function is called here: over HTTP the rate limiter would answer most of these requests.
	page := func(from int64) (int, []string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/v1/bench/log?limit=20&from="+strconv.FormatInt(from, 10), nil)
		if ae := e.gw.benchLogPage(w, r, b, &APIKey{Role: "admin"}); ae != nil {
			return ae.status, nil
		}
		var ans struct{ Lines []string }
		if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
			t.Errorf("page from %d: %v", from, err)
		}
		return w.Code, ans.Lines
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var read atomic.Int64
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				b.mu.Lock()
				from := b.logBase + 1 // the first line of the file in use now; it may be compacted away in a moment
				b.mu.Unlock()
				status, lines := page(from)
				if status == 410 {
					continue
				}
				if status != 200 || len(lines) == 0 {
					t.Errorf("page from %d: %d with %d lines", from, status, len(lines))
					return
				}
				for i, raw := range lines {
					var le benchLogEntry
					if json.Unmarshal([]byte(raw), &le) != nil || le.N != from+int64(i) {
						t.Errorf("line %d of the page from %d is entry %d", i, from, le.N)
						return
					}
				}
				read.Add(1)
			}
		}()
	}
	done, seen, deadline := 0, int64(0), time.Now().Add(20*time.Second)
	for i := 0; i < 40; i++ {
		b.mu.Lock()
		_, _, ae := b.enqueueLocked("k"+strconv.Itoa(i), benchCID, "more", "quick", "", 1, benchNeeds{Modality: "text"}, b.now())
		_, _, err := b.compact()
		b.mu.Unlock()
		// On Windows a reader that has the file open makes the switch fail; everywhere else every one works.
		if ae != nil || (err != nil && !isWindows()) {
			t.Errorf("round %d: job %v, compaction %v", i, ae, err)
			break
		}
		if err == nil {
			done++
		}
		// On a busy computer the compactions get the lock every time, and the readers only ever ask for lines that are
		// gone. So the next round begins after one more page; the other readers are in the middle of theirs then.
		for read.Load() == seen && !t.Failed() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		seen = read.Load()
	}
	close(stop)
	wg.Wait()
	if done == 0 || read.Load() == 0 {
		t.Fatalf("nothing was tested: %d compactions, %d pages", done, read.Load())
	}
	t.Logf("%d compactions, %d pages read meanwhile", done, read.Load())
}
