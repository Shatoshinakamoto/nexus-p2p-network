// ownmachines.go -- `p2phands serve --fleet-log --fleet-id [--fleet-label]` (ENW-37, docs/commands/p2phands.md): remote
// hands that take tasks only from the machines on the owner's signed device list. Without it a scope signed by any key
// is admitted when the rest of the policy allows it, or the owner copies keys into --requesters and has to remember to
// take a lost machine out again. The device list already says which machines are the owner's.
//
// Inputs / trust boundaries: the device list file, verified op by op on every read (internal/fleet) and pinned to the
// fleet id that the owner names. Output: the public keys that may send tasks, for embodiedhands.Provider.Requesters.
//
// Security controls: no list, another fleet's list, or a list without this machine allows nobody (CWE-636, NIST AC-3);
// the file is read again for every task and every step, so a removal counts as soon as `p2pnode --fleet-op keep` has
// stored it, also for a task that runs (CWE-613); messages carry fixed words, no paths or keys (CWE-532).
//
// Dependencies: Go standard library and internal/fleet (this module).
package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

var errNotOnList = errors.New("this machine is not on the device list (was it removed?)")

// ownMachines returns the function for Provider.Requesters, or nil when neither flag is set.
//
// logFile and id are --fleet-log and --fleet-id, label is --fleet-label ("" = every machine on the list), self is this
// machine's public key. warn gets one line when the list stops being usable and one when it is usable again.
// Errors: usageErr for a flag that is missing or cannot be used; an error when the list cannot be used at the start.
//
// Security: one flag without the other is refused, so an owner who meant to limit the requesters never runs without the
// limit (NIST CM-6). This machine has to be on the list itself: a machine that was removed must not go on working for
// the others, and its own copy of the list is the first place that says so.
func ownMachines(logFile, id, label, self string, warn func(string)) (func() ([]string, error), error) {
	if logFile == "" && id == "" {
		if label != "" {
			return nil, usageErr{"--fleet-label needs --fleet-log and --fleet-id"}
		}
		return nil, nil
	}
	if logFile == "" || id == "" {
		return nil, usageErr{"--fleet-log and --fleet-id go together (64 hex, from p2pnode --fleet-op devices)"}
	}
	if !fleet.ValidLabel(label) {
		return nil, usageErr{"--fleet-label must be one of " + strings.Join(fleet.Labels, ", ")}
	}
	keeper, err := fleet.NewKeeper(logFile, id)
	if err != nil {
		return nil, usageErr{err.Error()}
	}
	list := &deviceList{keeper: keeper, self: self, label: label}
	look := func() ([]string, error) {
		keys, err := list.members()
		if err == nil && !slices.Contains(keys, self) {
			err = errNotOnList
		}
		if err != nil {
			return nil, err
		}
		return keys, nil
	}
	keys, err := look()
	if err != nil {
		return nil, err
	}
	// The provider never calls it from two goroutines at once, so `bad` needs no lock.
	bad := false
	warn(fmt.Sprintf("tasks only from machines on the device list: %d now, this one included", len(keys)))
	return func() ([]string, error) {
		keys, err := look()
		if (err != nil) != bad {
			bad = err != nil
			if bad {
				warn("no task is taken: " + err.Error())
			} else {
				warn("the device list can be used again")
			}
		}
		return keys, err
	}, nil
}
