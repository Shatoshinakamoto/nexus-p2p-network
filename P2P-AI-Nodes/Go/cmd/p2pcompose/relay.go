//go:build linux

package main

// relay.go -- the helper that carries a space's web preview (docs/features/peer-spaces.md, "Web preview").
//
// The broker starts its own image once per space with `relay-idle`, sharing only the space's network. For each
// connection it then runs `relay-dial HOST PORT` in that container and speaks through the command's input and output.
// So a service that listens on the space's own loopback can be looked at, while no port is opened on the provider's
// machine and the broker itself keeps having no network.
//
// Inputs / trust boundary: the two arguments come from the broker, which allows 127.0.0.1 or a service name of the
// space. The bytes are a stranger's in both directions and are only copied.
//
// SECURITY: HOST is 127.0.0.1 or a plain service name, never another address (CWE-918); a silent connection ends
// after ten minutes (CWE-400); no setting, key or socket is read in this mode.
//
// hosts-add is the third helper mode: under a runtime with a network stack of its own (gVisor), names of a private network
// must stand in /etc/hosts (internal/composebroker/space_names.go).
//
// Dependencies: Go standard library only.

import (
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var relayHostRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

const relayIdle = 10 * time.Minute

// relay runs one of the helper modes and returns the exit code: 0 done, 1 no connection, 2 bad arguments.
func relay(args []string) int {
	if args[0] == "relay-idle" {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		return 0
	}
	if len(args) != 3 {
		return 2
	}
	port, err := strconv.Atoi(args[2])
	if err != nil || port < 1 || port > 65535 || !relayHostRe.MatchString(args[1]) || (args[1] != "127.0.0.1" && net.ParseIP(args[1]) != nil) {
		return 2
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(args[1], args[2]), 5*time.Second)
	if err != nil {
		return 1
	}
	defer c.Close()
	// The first byte tells the broker that the connection stands.
	if _, err := os.Stdout.Write([]byte{'K'}); err != nil {
		return 1
	}
	done := make(chan struct{}, 2)
	go func() {
		pump(c, os.Stdin, c)
		_ = c.(*net.TCPConn).CloseWrite()
		done <- struct{}{}
	}()
	go func() {
		pump(os.Stdout, c, c)
		done <- struct{}{}
		done <- struct{}{} // the service ended the connection: do not wait for the other direction
	}()
	<-done
	<-done
	return 0
}

// hostsAdd appends NAME:ADDRESS entries to the hosts file at path: 0 done, 1 the file cannot be written, 2 bad arguments.
//
// SECURITY: a name has no blank or line break and an address is one IPv4 address, so an argument never becomes more than
// one entry (CWE-93); nothing is written when one of them is wrong.
func hostsAdd(path string, args []string) int {
	var b strings.Builder
	for _, a := range args {
		name, addr, _ := strings.Cut(a, ":")
		ip, err := netip.ParseAddr(addr)
		if err != nil || !ip.Is4() || !relayHostRe.MatchString(name) || strings.EqualFold(name, "localhost") {
			return 2
		}
		b.WriteString(ip.String() + "\t" + name + "\n")
	}
	if b.Len() == 0 {
		return 2
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return 1
	}
	_, werr := f.WriteString(b.String())
	if err := f.Close(); err != nil || werr != nil {
		return 1
	}
	return 0
}

// pump copies src to dst and moves c's deadline with every piece.
func pump(dst io.Writer, src io.Reader, c net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		_ = c.SetDeadline(time.Now().Add(relayIdle))
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
