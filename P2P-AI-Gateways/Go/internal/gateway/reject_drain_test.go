package gateway

// reject_drain_test.go -- error answers read an unread request body (up to the listener cap) first (server.go drainRejected; PC finding
// 2026-12-12: on Windows some rejected POSTs ended in a TCP reset instead of the 401/429, because net/http closed the
// connection with the body unread). With "Expect: 100-continue" (the case that always closed) the connection now
// stays open: a second request on the same socket gets its answer. A body declared larger than the cap is not read
// (bounded work, CWE-400/CWE-770).

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

// A refused body larger than the first 64 KiB bound (a long-context chat) keeps the connection too (PC run at
// 785f7454: 63/300 resets at 300 KB).
func TestRejectedLargePostKeepsTheConnection(t *testing.T) {
	e := setup(t, nil)
	u, _ := url.Parse(e.srv.URL)
	for _, size := range []int{66 << 10, 300 << 10, 2 << 20} {
		c, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		body := `{"model":"m","messages":[{"role":"user","content":"` + strings.Repeat("x", size) + `"}]}`
		go fmt.Fprintf(c, "POST /api/chat HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer bad-key\r\nContent-Type: application/json\r\n"+
			"Content-Length: %d\r\n\r\n%s", len(body), body)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = bufio.NewReader(resp.Body).ReadString(0)
		resp.Body.Close()
		if resp.StatusCode != 401 || resp.Close {
			t.Fatalf("%d bytes: status %d, close %v (want 401 and a kept connection)", size, resp.StatusCode, resp.Close)
		}
		fmt.Fprint(c, "GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
		if resp, err = http.ReadResponse(br, nil); err != nil || resp.StatusCode != 200 {
			t.Fatalf("%d bytes: second request on the same connection: %v", size, err)
		}
		resp.Body.Close()
		c.Close()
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

// With the listener's cap set, a body within it is read whole and one declared above it is not read and the answer
// closes the connection.
func TestDrainRejectedFollowsTheListenerCap(t *testing.T) {
	within := strings.NewReader(strings.Repeat("x", 300<<10))
	r, _ := http.NewRequest("POST", "http://x/", within)
	r = withDrainCap(r, 1<<20)
	drainRejected(nilWriter{}, r, 401)
	if within.Len() != 0 {
		t.Fatalf("%d bytes left of a body within the cap", within.Len())
	}
	over := strings.NewReader(strings.Repeat("x", 2<<20))
	r2, _ := http.NewRequest("POST", "http://x/", over)
	r2 = withDrainCap(r2, 1<<20)
	h := http.Header{}
	drainRejected(hdrWriter{h}, r2, 401)
	if over.Len() != 2<<20 || h.Get("Connection") != "close" {
		t.Fatalf("a body over the cap: read %d bytes, Connection %q", 2<<20-over.Len(), h.Get("Connection"))
	}
}

type hdrWriter struct{ h http.Header }

func (w hdrWriter) Header() http.Header         { return w.h }
func (w hdrWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w hdrWriter) WriteHeader(int)             {}

// A refused request whose body was read completely must not leave a read deadline behind. When the handler was held up
// for longer than the deadline (a busy computer), net/http took the timeout for a client that had left and cancelled
// the context of every later request on that connection: a good tool call got "the call was abandoned" (Windows CI,
// 2026-12-26). The delay after the answer stands for the busy computer.
func TestRefusedRequestKeepsLaterRequestsAlive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/later" {
			if r.Context().Err() != nil {
				w.WriteHeader(503)
			}
			return
		}
		r = withDrainCap(r, 1<<20)
		_, _ = io.ReadAll(r.Body)
		sendErr(w, r, newErr(409, "refused", "refused"))
		time.Sleep(rejectDrainBase + 300*time.Millisecond)
	}))
	defer srv.Close()
	for _, want := range []struct {
		path   string
		status int
	}{{"/refused", 409}, {"/later", 200}} {
		resp, err := srv.Client().Post(srv.URL+want.path, "application/json", strings.NewReader(`{"a":1}`))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want.status {
			t.Fatalf("%s: status %d, want %d", want.path, resp.StatusCode, want.status)
		}
	}
}

// deadlineWriter counts the read deadlines that a handler sets on its connection.
type deadlineWriter struct {
	hdrWriter
	set int
}

func (w *deadlineWriter) SetReadDeadline(time.Time) error { w.set++; return nil }

// An error answer after the body was read to its end must not set a read deadline: net/http is already reading on the
// connection for the next request, and on Windows runners that request was cancelled (CI 2026-12-26). A body that was
// not read, or only in part, still gets its bounded drain (CWE-400), also when the handler wrapped r.Body.
func TestDrainRejectedLeavesAReadBodyAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		read int64
		want int
	}{{"read to the end", 1 << 20, 0}, {"not read", 0, 1}, {"read in part", 10, 1}} {
		body := strings.NewReader(strings.Repeat("x", 1000))
		r, _ := http.NewRequest("POST", "http://x/", body)
		r = withDrainCap(r, 1<<20)
		w := &deadlineWriter{hdrWriter: hdrWriter{http.Header{}}}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // as the handlers do
		_, _ = io.CopyN(io.Discard, r.Body, c.read)
		drainRejected(w, r, 503)
		if w.set != c.want || body.Len() != 0 {
			t.Errorf("%s: %d deadline(s) set, want %d; %d byte(s) left", c.name, w.set, c.want, body.Len())
		}
	}
	// A request without a body stays without one.
	r, _ := http.NewRequest("GET", "http://x/", nil)
	if r2 := withDrainCap(r, 1); r2.Body != nil {
		t.Error("a body was added to a request without one")
	}
}
