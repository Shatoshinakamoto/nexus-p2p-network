package main

// resync_test.go — tests of the line protocol's "resync" answer (ENW-31, yield and resume) in progExec.
//
// Covers: after a pause the program gets {"ok": false, "error": "resync", "resync": true}, may send its step line
// again and then finishes normally; a program that does not know the word and exits on ok:false is reported as
// embodiedhands.ErrResync (the provider turns that into the person's stop, not an executor failure); any other
// refusal still ends the task at once.
//
// The executor program is this test binary itself, started in helper mode by an environment variable (the usual Go
// pattern), so no script or shell is involved (CWE-78).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

const helperEnv = "P2PHANDS_TEST_HELPER"

// TestMain turns the test binary into a line-protocol executor when helperEnv is set.
func TestMain(m *testing.M) {
	if mode := os.Getenv(helperEnv); mode != "" {
		os.Exit(helperExecutor(mode))
	}
	os.Exit(m.Run())
}

// helperExecutor speaks the executor side of the line protocol for two steps. mode "resume" re-sends a step
// after a resync answer; mode "naive" exits on any ok:false, like a program written before ENW-31.
func helperExecutor(mode string) int {
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() { // the task line
		return 2
	}
	for i := 0; i < 2; i++ {
		for {
			fmt.Printf(`{"step":{"intent":"click","app":"notepad","reversibility":"undoable"}}` + "\n")
			if !in.Scan() {
				return 2
			}
			var ans struct {
				OK     bool `json:"ok"`
				Resync bool `json:"resync"`
			}
			if json.Unmarshal(in.Bytes(), &ans) != nil {
				return 2
			}
			if ans.OK {
				break
			}
			if !ans.Resync || mode != "resume" {
				return 0
			}
		}
	}
	fmt.Println(`{"done":true,"receipt_digest":"` + strings.Repeat("ab", 32) + `"}`)
	return 0
}

func TestProgExecResync(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(mode string, answers []error) (string, error, int) {
		t.Setenv(helperEnv, mode)
		calls := 0
		gate := func(embodiedscope.Step) error {
			calls++
			if calls <= len(answers) {
				return answers[calls-1]
			}
			return nil
		}
		d, err := progExec{path: self}.Run(context.Background(), embodiedhands.Task{ID: "ht_test"}, gate)
		return d, err, calls
	}
	// Step 1 admitted, step 2 paused once, asked again, admitted.
	if d, err, calls := run("resume", []error{nil, embodiedhands.ErrResync}); err != nil || len(d) != 64 || calls != 3 {
		t.Fatalf("resume: digest %q err %v gate calls %d", d, err, calls)
	}
	// A program that exits on the resync answer: reported as ErrResync, not as a protocol error.
	if _, err, calls := run("naive", []error{nil, embodiedhands.ErrResync}); !errors.Is(err, embodiedhands.ErrResync) || calls != 2 {
		t.Fatalf("naive: err %v gate calls %d", err, calls)
	}
	// Any other refusal ends the task at once, also for a program that would resume.
	if _, err, calls := run("resume", []error{nil, embodiedhands.ErrOwnerPresent}); !errors.Is(err, embodiedhands.ErrOwnerPresent) || calls != 2 {
		t.Fatalf("stop: err %v gate calls %d", err, calls)
	}
}
