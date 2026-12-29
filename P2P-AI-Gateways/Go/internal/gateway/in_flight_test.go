package gateway

// in_flight_test.go — tests for in_flight.go, the count of work that the stop waits for: a wait ends with the last piece
// or with its time limit and says how much is left; after refuse nothing begins any more and what has begun goes on.

import (
	"sync"
	"testing"
	"time"
)

func TestInFlightWait(t *testing.T) {
	var f inFlight
	if n := f.wait(time.Minute); n != 0 {
		t.Fatalf("nothing has begun, %d left", n)
	}
	for range 2 {
		if !f.enter() {
			t.Fatal("refused before refuse")
		}
	}
	if n := f.wait(20 * time.Millisecond); n != 2 {
		t.Fatalf("%d left, want 2", n)
	}
	f.refuse()
	if f.enter() {
		t.Fatal("work began after refuse")
	}
	left := make(chan int, 2)
	for range cap(left) { // two waits at once get the same answer
		go func() { left <- f.wait(time.Minute) }()
	}
	f.leave()
	select {
	case n := <-left:
		t.Fatalf("a wait ended with one piece left (%d)", n)
	case <-time.After(20 * time.Millisecond):
	}
	f.leave()
	for range cap(left) {
		if n := <-left; n != 0 {
			t.Fatalf("%d left after the last one", n)
		}
	}
}

// Pieces of work begin and end while others wait (run with -race): every wait returns, and in the end nothing is left.
func TestInFlightFromManySides(t *testing.T) {
	var f inFlight
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				if f.enter() {
					f.wait(0)
					f.leave()
				}
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			for range 50 {
				f.wait(time.Millisecond)
			}
		})
	}
	wg.Wait()
	if n := f.wait(0); n != 0 {
		t.Fatalf("%d left", n)
	}
}
