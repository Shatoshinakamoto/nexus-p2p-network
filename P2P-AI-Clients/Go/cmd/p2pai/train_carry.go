package main

// train_carry.go: `p2pai train carry`, the requester's side of the training board without typing content ids (plan row
// LTS-8, docs/commands/p2pai-train.md): it carries files between a gateway and the exchange folder that NEXUS Desktop
// (nexus-runtime, lora_orders.rs) writes and reads.
//
//	FOLDER/out/<job>.json          the signed job              -> posted
//	FOLDER/out/<job>.nxl, .claim   sealed data, and for whom   -> sent once per claim
//	FOLDER/out/<job>.verdict.json  the signed verdict          -> posted, which ends the job here
//	FOLDER/in/<job>/<claim>/...    claims, results, adapters   <- fetched, one folder per claim
//	FOLDER/carry-state.json        which jobs this loop posted, and which data is sent
//
// Inputs / trust boundaries: the exchange folder (written by the person's own runtime); records and files from the gateway
// (UNTRUSTED; the runtime verifies every one of them before use).
//
// Security controls:
//   - NIST AC-4, CWE-200: this loop decides nothing. Data leaves only as the sealed package that the person released, to the
//     claim named beside it; `trainSend` refuses anything that is not sealed.
//   - CWE-22: only a file whose name is a content id counts, and a job's name must be the id of its bytes (CWE-345).
//   - CWE-400: at most carryMaxJobs jobs; one broken job does not stop the others.
//   - CWE-459: a job that the person removed is taken back from the board while its data is still here.
//
// Dependencies: Go standard library and ../../p2pai.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-clients/go/p2pai"
)

const (
	carryStateFile = "carry-state.json"
	carryMaxJobs   = 200
)

// carryJob is what was done for a job.
type carryJob struct {
	Sent string `json:"sent,omitempty"` // the claim its data went to
	Done bool   `json:"done,omitempty"` // the verdict is on the board
	Over string `json:"over,omitempty"` // the board's final no to the job
}

type carrier struct {
	c      *cli
	folder string
	Jobs   map[string]*carryJob `json:"jobs"`
}

func (c *cli) trainCarry(ctx context.Context, args []string) error {
	fs := newFlags("train carry")
	folder := fs.String("folder", "", "")
	every, once := fs.Duration("every", 30*time.Second, ""), fs.Bool("once", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *folder == "" || *every < provideMinPace {
		return usagef("train carry: usage: p2pai train carry --folder DIR [--every 30s (at least 5s)] [--once]")
	}
	// A folder without "out" is a typing mistake, not an empty list: say so instead of waiting for ever.
	if st, err := os.Stat(filepath.Join(*folder, "out")); err != nil || !st.IsDir() {
		return usagef(`train carry: %s has no folder "out"; use the exchange folder that NEXUS Desktop shows`, sanitize(*folder))
	}
	p := &carrier{c: c, folder: *folder}
	if err := p.load(); err != nil {
		return err
	}
	if _, err := c.client.Training(ctx); err != nil {
		return err // no board, or no access: nothing a repetition can heal
	}
	return c.repeat(ctx, *every, *once, func() error {
		err := p.round(ctx)
		if serr := saveState(filepath.Join(p.folder, carryStateFile), p); serr != nil {
			return errors.Join(err, serr)
		}
		return err
	})
}

func (p *carrier) load() error {
	raw, err := readCapped(filepath.Join(p.folder, carryStateFile), provideMaxState)
	if err == nil {
		err = json.Unmarshal(raw, p)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("carry-state.json cannot be read; move it away to start afresh")
	}
	if p.Jobs == nil {
		p.Jobs = map[string]*carryJob{}
	}
	for id, j := range p.Jobs {
		if !p2pai.ValidContentID(id) || j == nil {
			return errors.New("carry-state.json holds a bad entry")
		}
	}
	return nil
}

func (p *carrier) out(name string) string { return filepath.Join(p.folder, "out", name) }

// round carries everything that is ready, once. An error of one job does not stop the others.
func (p *carrier) round(ctx context.Context) error {
	names, err := os.ReadDir(filepath.Join(p.folder, "out"))
	if err != nil {
		return errors.New("the exchange folder cannot be read")
	}
	here := map[string]bool{}
	for _, e := range names {
		// "<id>.verdict.json" is no content id after the cut, so only jobs are left (CWE-22).
		if id, isJSON := strings.CutSuffix(e.Name(), ".json"); isJSON && p2pai.ValidContentID(id) {
			here[id] = true
		}
	}
	if len(here) > carryMaxJobs {
		return fmt.Errorf("more than %d jobs in the exchange folder; remove old ones in NEXUS Desktop", carryMaxJobs)
	}
	ids := make([]string, 0, len(here)+len(p.Jobs))
	for id := range here {
		ids = append(ids, id)
	}
	for id := range p.Jobs {
		if !here[id] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	var first error
	for _, id := range ids {
		step := p.serve
		if !here[id] {
			step = p.takeBack
		}
		if err := step(ctx, id); err != nil && first == nil {
			first = fmt.Errorf("job %s: %w", id, err)
		}
	}
	return first
}

// serve carries what one job needs next.
func (p *carrier) serve(ctx context.Context, id string) error {
	j := p.Jobs[id]
	if j == nil {
		raw, err := readRecordFile(p.out(id + ".json"))
		if err != nil {
			return err
		}
		if contentIDOf(raw) != id {
			return errors.New("the job file does not hold the job of its name")
		}
		j = &carryJob{}
		if _, err := p.c.client.PostTrainingRecord(ctx, raw, ""); err != nil {
			// Refused for good: remember it, so that it is not asked every half minute. A full board may have room later.
			var api *p2pai.APIError
			if errors.As(err, &api) && (api.Status == 400 || api.Status == 403) {
				j.Over = "refused"
				p.Jobs[id] = j
			}
			return err
		}
		p.Jobs[id] = j
		p.c.say("job posted %s", id)
	}
	if j.Done || j.Over != "" {
		return nil
	}
	folders, err := p.c.fetchJob(ctx, id, filepath.Join(p.folder, "in", id))
	if err != nil {
		return err
	}
	if err := p.sendData(ctx, id, j, folders); err != nil {
		return err
	}
	verdict := p.out(id + ".verdict.json")
	if !exists(verdict) {
		return nil
	}
	raw, err := readRecordFile(verdict)
	if err != nil {
		return err
	}
	if _, err := p.c.client.PostTrainingRecord(ctx, raw, ""); err != nil {
		return err
	}
	j.Done = true
	p.c.say("verdict posted %s", id)
	return nil
}

// sendData sends the package to the claim that the person released it to, once.
func (p *carrier) sendData(ctx context.Context, id string, j *carryJob, folders []string) error {
	raw, err := readCapped(p.out(id+".claim"), 256)
	if errors.Is(err, os.ErrNotExist) {
		return nil // nothing released yet
	}
	claim := strings.TrimSpace(string(raw))
	if err != nil || !p2pai.ValidContentID(claim) {
		return errors.New("the release note beside the package cannot be read")
	}
	if claim == j.Sent {
		return nil
	}
	// SECURITY: only a claim that this board showed for this job gets the package (NIST AC-4).
	if !slices.Contains(folders, filepath.Join(p.folder, "in", id, claim)) {
		return errors.New("the chosen claim is not on this board")
	}
	if err := p.c.trainSend(ctx, claim, p.out(id+".nxl")); err != nil {
		// "conflict": it is there already, sent in a round whose end was not written down.
		var api *p2pai.APIError
		if !errors.As(err, &api) || api.Code != "conflict" {
			return err
		}
	}
	j.Sent = claim
	p.c.say("data sent %s", id)
	return nil
}

// takeBack ends a job whose file is gone. With its data still here it is withdrawn from the board; otherwise the board
// keeps it, because the provider's work and the verdict belong to both sides.
func (p *carrier) takeBack(ctx context.Context, id string) error {
	if j := p.Jobs[id]; j.Sent == "" && !j.Done && j.Over == "" {
		err := p.c.client.DeleteTrainingRecord(ctx, id)
		if err != nil && !apiStatus(err, 404) && !apiStatus(err, 409) {
			return err
		}
		p.c.say("job withdrawn %s", id)
	}
	delete(p.Jobs, id)
	return nil
}
