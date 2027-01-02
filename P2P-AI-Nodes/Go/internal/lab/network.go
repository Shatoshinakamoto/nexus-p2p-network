package lab

// network.go -- what the lab report says about the network (ADR-063, docs/features/offline-security-lab.md).
//
// Why: the lab runner starts the engine in a sandbox without a network, but p2plab can also be started by hand on an
// ordinary machine. A report must state what was seen, not what was intended (NIST AU-3, CWE-451).
//
// Inputs: the interfaces of the network namespace the engine runs in. Nothing is sent and no address is recorded.
// Dependencies: Go standard library only.

import "net"

// The values of Report.Network.
const (
	NetworkNone    = "none"    // only the loopback interface was up
	NetworkPresent = "present" // another interface was up, so the network was reachable or may have been
	NetworkUnknown = "unknown" // the interfaces could not be listed
)

// listInterfaces is net.Interfaces; tests replace it.
var listInterfaces = net.Interfaces

// observedNetwork looks at the machine's interfaces and returns one of the three words above.
//
// SECURITY: fails towards the weaker claim: only a complete list without any other running interface is "none".
func observedNetwork() string {
	ifs, err := listInterfaces()
	if err != nil {
		return NetworkUnknown
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
			return NetworkPresent
		}
	}
	return NetworkNone
}

// networkSentence is the line of report.md for a Report.Network value.
func networkSentence(n string) string {
	switch n {
	case NetworkNone:
		return "This lab ran with no network access: only the loopback interface was up."
	case NetworkPresent:
		return "This run was **not** isolated: the machine or container it ran in had a network interface."
	}
	return "Whether this run had network access could not be checked."
}
