package main

// train_provide.go: `p2pai train provide`, the loop that lets a machine with `nexus-runtime lora-provider` work for a
// training board (plan row LTS-6; docs/commands/p2pai-train.md). It carries files between the board and the provider's
// inbox and outbox; the provider program decides what it takes and does the work.
//
//	outbox/offer.json          -> the board (and taken back when the provider removes it)
//	open jobs on the board     -> inbox/<job>.json
//	outbox/<job>/claim.json .. -> the board, with the data key and the benchmark proof
//	sealed data for the claim  -> inbox/<job>.nxl
//	outbox/<job>/result.json   -> the board, then adapter and receipt; after the verdict the folder is removed
//
// Inputs / trust boundaries: the board's answers (UNTRUSTED); the folders of the local provider program.
//
// Security controls:
//   - NIST CM-7: works only while the provider's own signed offer lies in the outbox, so its switch also stops this loop.
//   - CWE-22: only content ids become names. CWE-400 / CWE-770: at most provideMaxJobs jobs wait in the inbox; a failed
//     round is repeated at the same pace, never faster.
//   - CWE-459: only files this loop brought itself, or folders of jobs it brought, are removed; the list of them is
//     board-state.json in the outbox.
//   - CWE-532: prints content ids and the gateway's fixed codes.
//
// Dependencies: Go standard library and ../../p2pai.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-clients/go/p2pai"
)

const (
	provideMaxJobs   = 256 // jobs in the inbox that this machine has not claimed
	provideMinPace   = 5 * time.Second
	provideStateFile = "board-state.json"
	provideMaxState  = 4 << 20
	provideOfferFile = "offer.json"
)

// provideJob is what the loop knows about a job it brought.
type provideJob struct {
	Claim string `json:"claim,omitempty"` // posted, with everything that belongs to it
	Done  bool   `json:"done,omitempty"`  // the result and its files are on the board
	Over  string `json:"over,omitempty"`  // the board refused the claim or the result with this code
}

// provideState is board-state.json.
type provideState struct {
	Offer string                 `json:"offer,omitempty"` // the offer that is on the board
	Jobs  map[string]*provideJob `json:"jobs"`
}

// provider is one running loop.
type provider struct {
	c             *cli
	inbox, outbox string
	st            provideState
}

func (c *cli) trainProvide(ctx context.Context, args []string) error {
	fs := newFlags("train provide")
	inbox, outbox := fs.String("inbox", "", ""), fs.String("outbox", "", "")
	every, once := fs.Duration("every", 30*time.Second, ""), fs.Bool("once", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *inbox == "" || *outbox == "" || *every < provideMinPace {
		return usagef("train provide: usage: p2pai train provide --inbox DIR --outbox DIR [--every 30s (at least 5s)] [--once]")
	}
	p := &provider{c: c, inbox: *inbox, outbox: *outbox}
	if err := p.load(); err != nil {
		return err
	}
	board, err := c.client.Training(ctx)
	if err != nil {
		return err // no board, or no access: nothing a repetition can heal
	}
	c.say("board %s, account %s", board.Board, board.Account)
	return c.repeat(ctx, *every, *once, func() error {
		err := p.round(ctx, board)
		if serr := saveState(filepath.Join(p.outbox, provideStateFile), p.st); serr != nil {
			return errors.Join(err, serr)
		}
		return err
	})
}

// repeat runs round once, or again every pace until the context ends. An error is printed and tried again; with once it
// is returned.
func (c *cli) repeat(ctx context.Context, pace time.Duration, once bool, round func() error) error {
	for {
		err := round()
		if once || ctx.Err() != nil {
			return err
		}
		if err != nil {
			fmt.Fprintln(c.errw, "p2pai:", sanitize(err.Error()))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pace):
		}
	}
}

func (c *cli) say(format string, a ...any) { fmt.Fprintln(c.out, sanitize(fmt.Sprintf(format, a...))) }

func (p *provider) load() error {
	p.st = provideState{Jobs: map[string]*provideJob{}}
	raw, err := readCapped(filepath.Join(p.outbox, provideStateFile), provideMaxState)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || json.Unmarshal(raw, &p.st) != nil {
		return errors.New("board-state.json in the outbox cannot be read; move it away to start afresh")
	}
	if p.st.Jobs == nil {
		p.st.Jobs = map[string]*provideJob{}
	}
	for id, j := range p.st.Jobs {
		if !p2pai.ValidContentID(id) || j == nil { // SECURITY: these ids become paths that are removed (CWE-22)
			return errors.New("board-state.json in the outbox holds a bad entry")
		}
	}
	return nil
}

// saveState writes v as JSON to path, over an older one: whole or not at all, owner-only.
//
// The new file is written under its own name and then renamed. It is not made with writeNew: on Windows the rename of a
// file that was linked a moment before is often refused ("Access is denied"), also after a second of tries.
func saveState(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	part := path + ".new"
	defer os.Remove(part) // gone already when the rename went through
	err = writePart(part, func(w io.Writer) error {
		_, err := w.Write(raw)
		return err
	})
	if err == nil {
		err = os.Rename(part, path)
	}
	if err != nil {
		return fmt.Errorf("%s cannot be written", filepath.Base(path))
	}
	return nil
}

// offerFile is the part of the provider's own offer the loop needs.
type offerFile struct {
	Body struct {
		Board   string   `json:"board"`
		Account string   `json:"account"`
		Bases   []string `json:"bases"`
		Price   int64    `json:"price"`
	} `json:"body"`
}

// round carries everything that is ready, once. An error of one job does not stop the others.
func (p *provider) round(ctx context.Context, board *p2pai.TrainingBoard) error {
	offer, err := p.offer(ctx, board)
	if err != nil {
		return err
	}
	if offer != nil {
		if err := p.bringJobs(ctx, offer); err != nil {
			return err
		}
	}
	var first error
	ids := make([]string, 0, len(p.st.Jobs))
	for id := range p.st.Jobs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := p.serve(ctx, id, p.st.Jobs[id]); err != nil && first == nil {
			first = fmt.Errorf("job %s: %w", id, err)
		}
	}
	return first
}

// offer keeps the board's copy of the provider's offer equal to the file, and returns it; nil means that the provider
// offers nothing, so no new jobs are brought. Claims that were made are still served.
func (p *provider) offer(ctx context.Context, board *p2pai.TrainingBoard) (*offerFile, error) {
	raw, err := readCapped(filepath.Join(p.outbox, provideOfferFile), p2pai.MaxTrainingRecord)
	if errors.Is(err, os.ErrNotExist) {
		if p.st.Offer == "" {
			return nil, nil
		}
		if err := p.c.client.DeleteTrainingRecord(ctx, p.st.Offer); err != nil && !apiStatus(err, 404) {
			return nil, err
		}
		p.c.say("offer withdrawn")
		p.st.Offer = ""
		return nil, nil
	}
	var o offerFile
	if err != nil || json.Unmarshal(raw, &o) != nil {
		return nil, errors.New("offer.json in the outbox cannot be read")
	}
	if o.Body.Board != board.Board || o.Body.Account != board.Account {
		return nil, fmt.Errorf(`the offer is for another board or account; set "board": {"id": "%s", "account": "%s"} in the provider file`,
			board.Board, board.Account)
	}
	if cid := contentIDOf(raw); cid != p.st.Offer {
		if _, err := p.c.client.PostTrainingRecord(ctx, raw, ""); err != nil {
			return nil, fmt.Errorf("offer: %w", err)
		}
		p.st.Offer = cid
		p.c.say("offer posted %s", cid)
	}
	return &o, nil
}

// bringJobs puts jobs this machine may claim into the inbox and removes those that are gone. The provider program
// checks each job itself; the choice here only keeps hopeless ones out.
func (p *provider) bringJobs(ctx context.Context, o *offerFile) error {
	list, err := p.c.client.TrainingRecords(ctx, p2pai.TrainingFilter{Kind: trainKinds["job"]})
	if err != nil {
		return err
	}
	bases := map[string]bool{}
	for _, b := range o.Body.Bases {
		bases[b] = true
	}
	waiting, free := 0, map[string]bool{}
	for id := range p.st.Jobs {
		if !exists(filepath.Join(p.outbox, id, fileClaim)) {
			waiting++
		}
	}
	for _, j := range list {
		// Several providers may claim one job; its requester chooses among them.
		if (j.State != "open" && j.State != "claimed") || past(j.ExpiresAt) || !p2pai.ValidContentID(j.CID) {
			continue
		}
		free[j.CID] = true
		if p.st.Jobs[j.CID] != nil || waiting >= provideMaxJobs || j.PriceCap < o.Body.Price ||
			(len(bases) > 0 && !bases[j.Base]) {
			continue
		}
		if err := p.c.fetchRecord(ctx, j.CID, p.in(j.CID, ".json")); err != nil {
			return err
		}
		p.st.Jobs[j.CID] = &provideJob{}
		waiting++
		p.c.say("job brought %s", j.CID)
	}
	for id := range p.st.Jobs {
		if !free[id] && !exists(filepath.Join(p.outbox, id, fileClaim)) {
			p.forget(id)
		}
	}
	return nil
}

func (p *provider) in(job, ext string) string { return filepath.Join(p.inbox, job+ext) }

// forget removes what the loop brought or carried for a job.
func (p *provider) forget(job string) {
	_ = os.Remove(p.in(job, ".json"))
	_ = os.Remove(p.in(job, ".nxl"))
	_ = os.RemoveAll(filepath.Join(p.outbox, job)) // removes links, never follows them (CWE-59)
	delete(p.st.Jobs, job)
}

// serve carries what one claimed job needs next.
func (p *provider) serve(ctx context.Context, id string, j *provideJob) error {
	dir := filepath.Join(p.outbox, id)
	if !exists(filepath.Join(dir, fileClaim)) {
		return nil // not claimed (yet)
	}
	if j.Claim == "" && j.Over == "" {
		if err := p.postClaim(ctx, dir, j); err != nil {
			return p.refused(id, j, "claim", err)
		}
		p.c.say("claimed %s", id)
	}
	if j.Over == "" && !j.Done && exists(filepath.Join(dir, fileResult)) {
		if err := p.postResult(ctx, dir); err != nil {
			return p.refused(id, j, "result", err)
		}
		j.Done = true
		p.c.say("result delivered %s", id)
	}
	list, err := p.c.client.TrainingRecords(ctx, p2pai.TrainingFilter{Job: id})
	if err != nil {
		return err
	}
	var claim *p2pai.TrainingRecord
	judged := false
	for i, r := range list {
		switch {
		case r.CID == j.Claim:
			claim = &list[i]
		case r.Kind == trainKinds["verdict"]:
			judged = judged || p.isOurs(list, r.Result)
		}
	}
	switch {
	case judged || (j.Done && claim == nil):
		p.c.say("finished %s", id)
		p.forget(id)
	case j.Done:
		// The adapter waits for the requester.
	case claim == nil || (!claim.DataSent && past(claim.ExpiresAt)):
		// Refused, taken back, or the requester chose another provider. Without the job's file the provider program no
		// longer counts the claim as open, so it can take the next job; it ends the claim itself.
		if err := os.Remove(p.in(id, ".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("a job that is over cannot be removed from the inbox")
		}
		if raw, err := readCapped(filepath.Join(dir, fileClaim), p2pai.MaxTrainingRecord); err == nil && claimOver(raw) {
			p.forget(id)
		}
	case claim.DataHere:
		if !exists(p.in(id, ".nxl")) {
			// The package lies under the claim's id; the provider program checks every byte of it.
			if err := p.c.fetchFile(ctx, j.Claim, p.in(id, ".nxl"), false); err != nil {
				return err
			}
			p.c.say("data arrived %s", id)
		}
	}
	return nil
}

// isOurs reports whether the result with id cid was posted with this account.
func (p *provider) isOurs(list []p2pai.TrainingRecord, cid string) bool {
	for _, r := range list {
		if r.CID == cid {
			return r.Mine
		}
	}
	return false
}

// refused keeps a final no of the board, so it is not asked again; other errors are tried again in the next round.
func (p *provider) refused(id string, j *provideJob, what string, err error) error {
	var api *p2pai.APIError
	if errors.As(err, &api) {
		if api.Code == "no_offer" {
			p.st.Offer = "" // the board lost or dropped the offer: post it again
		} else if api.Status == 400 || api.Status == 403 || api.Status == 409 {
			if j.Over = what + "_refused"; api.Code != "" {
				j.Over = api.Code
			}
			p.c.say("%s refused %s", what, id)
		}
	}
	return err
}

// postClaim posts the claim and then what belongs to it. Posting twice is harmless.
func (p *provider) postClaim(ctx context.Context, dir string, j *provideJob) error {
	raw, err := readRecordFile(filepath.Join(dir, fileClaim))
	if err != nil {
		return err
	}
	cid := contentIDOf(raw)
	if _, err := p.c.client.PostTrainingRecord(ctx, raw, ""); err != nil {
		return err
	}
	names, err := os.ReadDir(dir)
	if err != nil {
		return errors.New("the outbox cannot be read")
	}
	for _, e := range names {
		n := e.Name()
		if n != fileDataKey && !(filepath.Ext(n) == ".json" && p2pai.ValidContentID(n[:len(n)-len(".json")])) {
			continue
		}
		raw, err := readRecordFile(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		if _, err := p.c.client.PostTrainingRecord(ctx, raw, cid); err != nil {
			return err
		}
	}
	j.Claim = cid
	return nil
}

// postResult posts the signed result and, when the adapter was kept, sends it with its receipt.
func (p *provider) postResult(ctx context.Context, dir string) error {
	raw, err := readRecordFile(filepath.Join(dir, fileResult))
	if err != nil {
		return err
	}
	r, err := p.c.client.PostTrainingRecord(ctx, raw, "")
	if err != nil || !r.Kept {
		return err
	}
	for _, f := range []struct{ name, cid string }{{fileAdapter, r.Adapter}, {fileReceipt, r.Receipt}} {
		if err := p.send(ctx, f.cid, filepath.Join(dir, f.name)); err != nil {
			return err
		}
	}
	return nil
}

func (p *provider) send(ctx context.Context, cid, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%s is missing in the outbox", filepath.Base(path))
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("%s in the outbox is not a regular file", filepath.Base(path))
	}
	return p.c.client.UploadTrainingFile(ctx, cid, f, st.Size())
}

// claimOver reports whether the claim in raw has run out.
func claimOver(raw []byte) bool {
	var c struct {
		Body struct {
			Until string `json:"valid_until"`
		} `json:"body"`
	}
	return json.Unmarshal(raw, &c) == nil && past(c.Body.Until)
}

func apiStatus(err error, status int) bool {
	var api *p2pai.APIError
	return errors.As(err, &api) && api.Status == status
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// readCapped reads a small file; a larger one is an error. The error of a missing file is os.ErrNotExist.
func readCapped(path string, most int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > most {
		return nil, errors.New("not a small regular file")
	}
	return os.ReadFile(path)
}
