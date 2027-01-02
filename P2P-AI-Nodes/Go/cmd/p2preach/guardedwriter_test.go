// Purpose: the command's standard error is shared safely with the global logger (run under go test -race).
// Inputs: none from outside. Security: regression test for a data race between fmt and log writes (CWE-362).
package main

import (
	"bytes"
	"log"
	"sync"
	"testing"
)

// TestStderrIsSharedSafelyWithTheLogger keeps logging from another goroutine, as a connection that is still open
// does, while commands that write to a plain bytes.Buffer start, fail and are read.
func TestStderrIsSharedSafelyWithTheLogger(t *testing.T) {
	prev := log.Writer()
	defer log.SetOutput(prev)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				log.Print("late line")
			}
		}
	}()
	defer func() { close(done); wg.Wait() }()

	for i := 0; i < 50; i++ {
		var buf bytes.Buffer // deliberately not safe for concurrent use
		g := &guardedWriter{w: &buf}
		log.SetOutput(g)
		for j := 0; j < 20; j++ {
			_, _ = g.Write([]byte("own line\n"))
		}
		g.close()
		_ = buf.String() // no write may arrive here
		if n, err := g.Write([]byte("after close")); n != len("after close") || err != nil || bytes.Contains(buf.Bytes(), []byte("after close")) {
			t.Fatalf("write after close: n=%d err=%v", n, err)
		}
	}
	// The command itself wraps the writer it is given.
	var out, errb bytes.Buffer
	if code := run([]string{"serve", "--no-such-flag"}, &out, &errb); code != 2 {
		t.Fatalf("exit code %d", code)
	}
	if errb.Len() == 0 {
		t.Fatal("no message on stderr")
	}
}
