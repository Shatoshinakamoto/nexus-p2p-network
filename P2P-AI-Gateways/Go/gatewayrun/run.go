// Package gatewayrun starts the P2P-AI gateway: configuration from the environment, logging, the listeners, and a
// clean shutdown on SIGINT/SIGTERM. It is the body of cmd/gateway, made importable so a private build (ADR-051 RS-1,
// P2P-AI-Private cmd/master-gateway) can register its extensions in package ext and then run the same gateway,
// without copying it.
//
// Trust boundaries: reads GATEWAY_* environment variables (validated by the gateway's own config code; a bad value
// stops start-up with exit code 2) and opens the configured listeners. Security controls live in the gateway; this
// package adds none and removes none (fail closed on any configuration or start-up error, NIST CM-6).
// Dependencies: standard library and the gateway module's internal packages.
package gatewayrun

import (
	"fmt"
	"log"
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
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		<-c
		gw.Close()
	}()
	log.Printf("%s listening on %s", name, cfg.Listen)
	if err := gw.ListenAndServe(); err != nil && err.Error() != "http: Server closed" {
		fmt.Fprintln(os.Stderr, "server error:", err)
		return 1
	}
	return 0
}
