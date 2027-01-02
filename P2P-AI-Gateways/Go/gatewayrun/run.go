// Package gatewayrun starts the P2P-AI gateway: configuration from the environment, logging, the listeners, and a
// clean shutdown on SIGINT/SIGTERM. It is the body of cmd/gateway, made importable so a private build (ADR-051 RS-1,
// the private master repository, cmd/master-gateway) can register its extensions in package ext and then run the same gateway,
// without copying it.
//
// Trust boundaries: reads GATEWAY_* environment variables (validated by the gateway's own config code; a bad value
// stops start-up with exit code 2) and opens the configured listeners. Security controls live in the gateway; this
// package adds none and removes none (fail closed on any configuration or start-up error, NIST CM-6). It does make sure
// that the gateway's own stop runs to its end, so that the last requests are answered and accounted for (NIST AU-9).
// Dependencies: standard library and the gateway module's internal packages.
package gatewayrun

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/gateway"
)

// Main runs the gateway until it is stopped and returns the process exit code: 0 after a clean stop, 1 for a
// start-up or server error, 2 for a configuration error. name is printed in the listen log line.
func Main(name string) int {
	// The confined tool process is this same program (tool_executor.go); it must do nothing else first.
	if code, child := gateway.ToolExecutorChild(); child {
		return code
	}
	cfg, err := gateway.ConfigFromOS()
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		return 2
	}
	gateway.SetupLogging(cfg)
	gw := gateway.New(cfg)
	if err := gw.InitErr(); err != nil {
		fmt.Fprintln(os.Stderr, "startup error:", err)
		return 1
	}
	log.Printf("%s listening on %s", name, cfg.Listen)
	if err := Serve(gw); err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		return 1
	}
	return 0
}

// Serve runs gw until SIGINT or SIGTERM arrives or the gateway stops by itself, and returns nil once that stop is
// complete. It returns the error when the gateway cannot serve. A second signal ends the program at once.
func Serve(gw *gateway.Gateway) error {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	return serve(gw, c, func() { signal.Stop(c) })
}

// runner is what serve needs of the gateway. Close is the whole stop: every caller waits until it is complete.
type runner interface {
	ListenAndServe() error
	Close()
}

// serve is Serve with the signals on stop. unhook gives the signals back to the system's own handling.
func serve(gw runner, stop <-chan os.Signal, unhook func()) error {
	failed := make(chan struct{})
	defer close(failed)
	go func() {
		select {
		case <-stop:
			unhook() // an operator who does not want to wait for the stop can press Ctrl+C again
			gw.Close()
		case <-failed:
		}
	}()
	if err := gw.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		// No Close here: it saves state, and when the port is taken, the state files may belong to the gateway that has it.
		return err
	}
	// The listener is gone as soon as the stop begins. The stop itself still answers the requests in flight, saves the
	// use that was counted for them and closes the signed files (CWE-404), so the program must not end before it has.
	gw.Close()
	return nil
}
