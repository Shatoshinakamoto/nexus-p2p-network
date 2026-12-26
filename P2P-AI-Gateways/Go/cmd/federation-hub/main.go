// Command federation-hub runs a P2P-AI federation hub (docs/features/federation-hub.md): the Go
// gateway with its member listener on, so independent member gateways can join and run the hub
// users' chat requests on their own networks.
//
// Configuration: the gateway's GATEWAY_* environment variables (P2P-AI-Gateways/SPEC.md) plus the
// GATEWAY_FEDERATION_HUB_* settings. This command turns the hub on when GATEWAY_FEDERATION_HUB is
// unset, and refuses to start when it is "off".
//
// Security (platform roadmap phase 7, open question O1): a separate command so a hub is a
// deliberate deployment with its own keys and image. It refuses settings a hub does not need in
// this version, to keep its attack surface small (NIST CM-7, least functionality):
//   - GATEWAY_FEDERATION_HUB=off: use the gateway command instead;
//   - (GATEWAY_FEDERATION=on is allowed since slice 7g: the hub is then also a member of a parent hub,
//     with separate key files and the hub_path loop check, internal/gateway/federation_nested.go);
//   - GATEWAY_EXEC other than "off": no code or tool execution on a hub (no runs across networks
//     in federation v1).
//
// Dependencies: the gateway packages only (Go standard library).
package main

import (
	"fmt"
	"log"
	"os"

	"github.com/p2p-network-gpu/p2p-ai-gateway/gatewayrun"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/gateway"
)

func main() {
	if _, set := os.LookupEnv("GATEWAY_FEDERATION_HUB"); !set {
		_ = os.Setenv("GATEWAY_FEDERATION_HUB", "on")
	}
	cfg, err := gateway.ConfigFromOS()
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		os.Exit(2)
	}
	if err := hubOnly(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		os.Exit(2)
	}
	gateway.SetupLogging(cfg)
	gw := gateway.New(cfg)
	if err := gw.InitErr(); err != nil {
		fmt.Fprintln(os.Stderr, "startup error:", err)
		os.Exit(1)
	}
	log.Printf("p2p federation hub: API on %s, members on %s", cfg.Listen, cfg.FederationHubListen)
	if err := gatewayrun.Serve(gw); err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		os.Exit(1)
	}
}

// hubOnly refuses settings this command does not run with (fail closed, CWE-636).
func hubOnly(cfg gateway.Config) error {
	if cfg.FederationHub != "on" {
		return fmt.Errorf("federation-hub needs GATEWAY_FEDERATION_HUB=on (use the gateway command for a gateway without a hub)")
	}
	if cfg.Exec != "off" {
		return fmt.Errorf("federation-hub runs with GATEWAY_EXEC=off (no code or tool execution on a hub in this version)")
	}
	return cfg.Validate()
}
