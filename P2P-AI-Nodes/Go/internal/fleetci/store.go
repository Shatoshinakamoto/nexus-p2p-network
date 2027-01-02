package fleetci

// store.go -- the folder with one sub-folder per job, on the runner and on the asking machine.
//
//	jobs/<id>/job.json      what the job is and its state           (runner)
//	jobs/<id>/log.txt       the whole log, for the owner of the runner
//	jobs/<id>/cancel        made by `p2pnode --ci-op cancel` on the runner itself
//	jobs/<id>/run/          the checkout, home and temporary files; removed at the end
//	jobs/<id>/result.json   the signed result
//	asks/<id>/ask.json, result.json                                 (asking machine)
//
// Purpose: every file has one writer and is replaced as a whole, so the program that runs the jobs and a command a person
// types need no common lock. Two runners in one folder are kept apart by runner.lock.
//
// Inputs / trust boundaries: names are job ids (32 hex), checked before they become a path. Files are read back with limits
// and strict JSON. Outputs: owner-only files (0600) in owner-only folders (0700).
//
// Security controls: CWE-22 (hex names only), CWE-362 (one writer per file, unique temporary name, rename), CWE-59 / CWE-732
// (own regular files, no links), CWE-459 / CWE-770 (old jobs are removed), CWE-294 (the first result of a job counts),
// NIST AU-9, AU-11. Dependencies: Go standard library; internal/fleet (file rules).

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	keepJobs   = 40 // finished jobs, with their logs, on a runner
	keepAsks   = 400
	resultFile = "result.json"
	jobFile    = "job.json"
	askFile    = "ask.json"
	logFile    = "log.txt"
	cancelFile = "cancel"
	runFolder  = "run"
)

// Job is one job as the runner keeps and shows it.
type Job struct {
	Ask
	Label   string `json:"label"` // the asker's label in the fleet log
	Repo    string `json:"repo"`  // name of the folder it came from
	State   string `json:"state"`
	Ahead   int    `json:"ahead"` // jobs before it in the queue
	Queued  string `json:"queued"`
	Started string `json:"started"`
	Ended   string `json:"ended"`
}

// Asked is one ask as the asking machine keeps and shows it.
type Asked struct {
	Ask
	Label  string  `json:"label"` // the runner's label in the fleet log
	Repo   string  `json:"repo"`
	Made   string  `json:"made"`
	Result *Result `json:"result,omitempty"` // nil: none came back yet
}

// Store is one such folder.
type Store struct{ dir string }

// OpenStore makes the folder dir, and its parent, when needed.
func OpenStore(dir string) (*Store, error) {
	abs, err := filepath.Abs(dir)
	if err == nil {
		err = os.MkdirAll(abs, 0o700)
	}
	if st, serr := os.Lstat(abs); err != nil || serr != nil || !st.IsDir() {
		return nil, refuse(teleport.RefusedFailed, "the folder %s cannot be used", dir)
	}
	// SECURITY: resolved once, so that the names compared and cut out of logs later are the real ones.
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return nil, refuse(teleport.RefusedFailed, "the folder %s cannot be used", dir)
	}
	return &Store{dir: abs}, nil
}

// at is the folder of a job, or a file in it. id must have been checked with isHex.
func (s *Store) at(id string, name ...string) string {
	return filepath.Join(append([]string{s.dir, id}, name...)...)
}

// ids lists the jobs in the folder.
func (s *Store) ids() []string {
	var out []string
	entries, _ := os.ReadDir(s.dir)
	for _, e := range entries {
		if e.IsDir() && isHex(e.Name(), 32) {
			out = append(out, e.Name())
		}
	}
	return out
}

// writeFile replaces name as a whole. Windows blocks the rename for a moment while another program reads the old file.
func writeFile(name string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".new-*") // 0600, O_EXCL, random name (CWE-377)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	for try := 0; err == nil; try++ {
		if err = os.Rename(f.Name(), name); err == nil {
			return nil
		}
		if try < 20 {
			time.Sleep(100 * time.Millisecond)
			err = nil
		}
	}
	_ = os.Remove(f.Name())
	return err
}

func (s *Store) put(id, name string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err == nil {
		err = writeFile(s.at(id, name), append(b, '\n'))
	}
	if err != nil {
		// The system's own words say why (no space, access denied, file in use). SECURITY: only those words, not the
		// paths inside the error, because this text can reach the machine that asked for the job (CWE-209).
		var le *os.LinkError
		var pe *os.PathError
		switch {
		case errors.As(err, &le):
			err = le.Err
		case errors.As(err, &pe):
			err = pe.Err
		}
		return refuse(teleport.RefusedFailed, "cannot write to %s: %v", s.dir, err)
	}
	return nil
}

func (s *Store) get(id, name string, v any) error {
	f, err := fleet.OpenOwnerOnly(s.at(id, name))
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxResult+1))
	if err != nil || len(b) > MaxResult {
		return errors.New("unreadable")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// result returns the stored result of a job, checked again.
func (s *Store) result(id string) *Result {
	r := &Result{}
	if s.get(id, resultFile, r) != nil || r.Job != id || r.check() != nil {
		return nil
	}
	return r
}

// Jobs lists the jobs of a runner, oldest first. A folder that cannot be read is left out.
func (s *Store) Jobs() []Job {
	out := []Job{}
	for _, id := range s.ids() {
		var j Job
		if s.get(id, jobFile, &j) == nil && j.Job == id && j.valid() {
			out = append(out, j)
		}
	}
	slices.SortStableFunc(out, func(a, b Job) int { return strings.Compare(a.Queued, b.Queued) })
	return out
}

// Asks lists what this machine asked for, oldest first.
func (s *Store) Asks() []Asked {
	out := []Asked{}
	for _, id := range s.ids() {
		if a, err := s.Find(id); err == nil {
			out = append(out, a)
		}
	}
	slices.SortStableFunc(out, func(a, b Asked) int { return strings.Compare(a.Made, b.Made) })
	return out
}

// Find returns one ask with its result, if there is one that fits it.
func (s *Store) Find(id string) (Asked, error) {
	var a Asked
	if !isHex(id, 32) || s.get(id, askFile, &a) != nil || a.Job != id || !a.valid() {
		return Asked{}, refuse(RefusedNoJob, "this machine made no such ask")
	}
	a.Result = nil
	if r := s.result(id); r != nil && r.Fits(a.Ask) == nil {
		a.Result = r
	}
	return a, nil
}

// remember writes a new ask down, before anything of it leaves the machine.
func (s *Store) remember(a Asked) error {
	if old := s.Asks(); len(old) >= keepAsks {
		_ = removeTree(s.at(old[0].Job))
	}
	if err := os.Mkdir(s.at(a.Job), 0o700); err != nil {
		return refuse(teleport.RefusedFailed, "cannot write to %s", s.dir)
	}
	return s.put(a.Job, askFile, a)
}

// Settle keeps r when it answers an ask of this machine, and returns that ask.
//
// Security: the first result counts. A second one that says something else is refused: the same job cannot have failed today
// and passed tomorrow (CWE-294).
func (s *Store) Settle(r *Result) (Asked, error) {
	a, err := s.Find(r.Job)
	if err != nil {
		return a, err
	}
	if err := r.Fits(a.Ask); err != nil {
		return a, err
	}
	if a.Result != nil {
		if *a.Result != *r {
			return a, refuse(teleport.RefusedReplay, "there is another result for this job already")
		}
		return a, nil
	}
	a.Result = r
	return a, s.put(r.Job, resultFile, r)
}

// AskCancel leaves the wish to end a job of the runner in this folder. The runner looks for it every second.
func (s *Store) AskCancel(id string) error {
	var j Job
	if !isHex(id, 32) || s.get(id, jobFile, &j) != nil {
		return refuse(RefusedNoJob, "there is no such job on this machine")
	}
	if Final(j.State) {
		return refuse(RefusedNoJob, "the job is over: %s", j.State)
	}
	return s.put(id, cancelFile, true)
}

// prune removes the oldest finished jobs of a runner.
func (s *Store) prune() {
	var done []string
	for _, j := range s.Jobs() {
		if Final(j.State) {
			done = append(done, j.Job)
		}
	}
	for ; len(done) > keepJobs; done = done[1:] {
		_ = removeTree(s.at(done[0]))
	}
}

// removeTree removes dir and everything in it. Folders without the right to write (a Go module cache has them) get it back
// first. A program that still has a file open blocks this on Windows for a moment.
func removeTree(dir string) error {
	var err error
	for try := 0; try < 40; try++ {
		if err = os.RemoveAll(dir); err == nil {
			return nil
		}
		openFolders(dir)
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// openFolders gives this account the right to every folder in dir.
//
// Security: CWE-59 / CWE-367; the names were chosen by a job. They are used below an os.Root, so a link, also one that is put
// there between the look and the change, never leads out of dir.
func openFolders(dir string) {
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return
	}
	_ = os.Chmod(dir, 0o700) // #nosec G302 -- a folder needs the x bit; it is this account's own and is removed next
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, _ error) error {
		if d != nil && d.IsDir() {
			_ = root.Chmod(p, 0o700)
		}
		return nil
	})
}
