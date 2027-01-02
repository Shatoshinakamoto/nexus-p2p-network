package hostapi

// fake_test.go -- a server with the right key that does what a test tells it.

import (
	"crypto/tls"
	"io"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// fakeServer answers one caller as the machine m: "ready", then the question is read, then do.
func fakeServer(t *testing.T, m, _ *machine, do func(*link)) string {
	t.Helper()
	cfg, err := reach.DeviceServerTLS(m.key, ALPN)
	must(t, err)
	ln, err := reach.ListenLoopback("127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
		c := tls.Server(raw, cfg)
		l := newLink(c)
		if l.send(message{T: "ready", Can: []string{FilesRead}, Folders: []Entry{{Name: "work", Kind: "folder"}}}) != nil {
			return
		}
		if _, _, err := l.next(); err != nil {
			return
		}
		do(l)
		_ = c.CloseWrite()
		_, _ = io.Copy(io.Discard, c)
	}()
	return ln.Addr().String()
}
