package gateway

// reject_drain_test.go -- error answers read a small unread request body first (server.go drainRejected; PC finding
// 2026-12-12: on Windows some rejected POSTs ended in a TCP reset instead of the 401/429, because net/http closed the
// connection with the body unread). With "Expect: 100-continue" (the case that always closed) the connection now
// stays open: a second request on the same socket gets its answer. A body declared larger than the cap is not read
// (bounded work, CWE-400/CWE-770).

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRejectedPostKeepsTheConnection(t *testing.T) {
	e := setup(t, nil)
	u, _ := url.Parse(e.srv.URL)
	c, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	body := `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	// 1. A refused request (bad key) whose body the client sends only after "100 Continue".
	fmt.Fprintf(c, "POST /api/chat HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer bad-key\r\nContent-Type: application/json\r\n"+
		"Content-Length: %d\r\nExpect: 100-continue\r\n\r\n", len(body))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == 100 {
		fmt.Fprint(c, body)
		resp, err = http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, _ = bufio.NewReader(resp.Body).ReadString(0)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if resp.Close || strings.EqualFold(resp.Header.Get("Connection"), "close") {
		t.Fatal("the gateway closed the connection after a rejected POST (a reset on Windows)")
	}
	// 2. The same socket still answers.
	fmt.Fprint(c, "GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("second request on the same connection: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("health = %d", resp.StatusCode)
	}
}

func TestDrainRejectedIsBounded(t *testing.T) {
	big := strings.NewReader(strings.Repeat("x", 4*rejectDrainBytes))
	r, _ := http.NewRequest("POST", "http://x/", big)
	r.ContentLength = -1 // unknown length: at most rejectDrainBytes are read
	drainRejected(nilWriter{}, r, 401)
	if left := big.Len(); left != 3*rejectDrainBytes {
		t.Fatalf("read %d bytes, want %d", 4*rejectDrainBytes-left, rejectDrainBytes)
	}
	declared := strings.NewReader(strings.Repeat("x", 2*rejectDrainBytes))
	r2, _ := http.NewRequest("POST", "http://x/", declared)
	drainRejected(nilWriter{}, r2, 401) // declared larger than the cap: not read at all
	if declared.Len() != 2*rejectDrainBytes {
		t.Fatal("a body declared larger than the cap was read")
	}
	small := strings.NewReader("abc")
	r3, _ := http.NewRequest("POST", "http://x/", small)
	drainRejected(nilWriter{}, r3, 413) // a 413's body is never read
	if small.Len() != 3 {
		t.Fatal("a 413 body was read")
	}
}

type nilWriter struct{}

func (nilWriter) Header() http.Header         { return http.Header{} }
func (nilWriter) Write(p []byte) (int, error) { return len(p), nil }
func (nilWriter) WriteHeader(int)             {}
