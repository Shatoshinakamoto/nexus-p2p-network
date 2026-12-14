// serve.go -- the loopback listener and small helpers for the labartex bridge (ADR-063 section 8.3).
//
// Security: ListenAndServe binds 127.0.0.1 only, so the bridge is never reachable off the host, let
// alone off the container (NIST SC-7, CWE-668). randID uses crypto/rand so response ids carry no
// predictable sequence (defense in depth; not security-critical here).
package labartex

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"
)

// ListenAndServe binds the bridge to 127.0.0.1:port (port 0 picks a free port) and serves until ctx
// is cancelled. It returns the chosen address (useful with port 0) through addrCh before blocking,
// then the serve error (nil on a clean shutdown).
//
// SECURITY: the bind address is hard-coded to loopback; a caller cannot widen it (CWE-668).
func (b *Bridge) ListenAndServe(ctx context.Context, port int, addrCh chan<- string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           b.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      180 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	if addrCh != nil {
		addrCh <- ln.Addr().String()
	}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sc)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func randID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b[:])
}
