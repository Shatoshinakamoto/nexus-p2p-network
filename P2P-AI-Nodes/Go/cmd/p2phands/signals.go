// signals.go -- `p2phands signal` and `p2phands listen` (ENW-26, docs/commands/p2phands.md): events between the machines
// on one person's signed device list, for scripts. "When the build finishes on the PC, tell me on the laptop" is
// `p2phands signal --event build.finished` at the end of the build and `p2phands listen` on the laptop. Neither needs a
// remote-hands registration, a body cert or a second enrolment: the device list that `p2pnode --fleet-op` keeps says which
// machines are the person's.
//
// Inputs / trust boundaries: the device list file is verified op by op on every read (internal/fleet) and must be the
// fleet named by --fleet-id. What the gateway answers is verified by embodiedhands.Signals. Outputs: one JSON line per
// signal on stdout, built only from a fixed grammar (event words, hex, allow-listed labels, times), so nothing that a
// gateway or another machine sends can carry control characters or commands into a terminal or a script (CWE-117, CWE-150).
//
// Security controls: listen starts no program and changes nothing; what happens on an event is the person's own script.
// No list, another fleet's list, or a list without this machine: nothing is sent and nothing is taken (CWE-636, NIST AC-3).
// The key files are read with the checks of the other subcommands (CWE-732) and never printed (CWE-532).
//
// Dependencies: Go standard library, embodiedhands and internal/fleet (this module).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// deviceList is this machine's own copy of the person's device list, read again for every use, so that a removal counts
// as soon as `p2pnode --fleet-op keep` has stored it.
type deviceList struct {
	keeper *fleet.Keeper
	self   string            // this machine's public key
	label  string            // "" or the label the other machines must have
	labels map[string]string // public key -> label, from the last read
}

// members returns this machine's public key, if it is on the list, and the keys of the other machines it signals with.
// Errors: a file that is missing its checks (owner, mode, link), does not verify, belongs to another
// fleet or lost entries since the last read.
func (d *deviceList) members() ([]string, error) {
	l, err := d.keeper.Follow(time.Now()) // SECURITY: an older copy that was put back is refused (CWE-294)
	if err != nil {
		return nil, fmt.Errorf("the device list was refused: %w", err)
	}
	var keys []string
	d.labels = map[string]string{}
	for _, m := range l.State().Members {
		if m.Device == d.self || d.label == "" || m.Label == d.label {
			keys = append(keys, m.Device)
			d.labels[m.Device] = m.Label
		}
	}
	return keys, nil
}

// signalsFrom adds the flags that signal and listen share to fs, parses args and returns the configured Signals.
func signalsFrom(fs *flag.FlagSet, args []string) (*embodiedhands.Signals, *deviceList, error) {
	nodeKey := fs.String("node-key", "", "this machine's identity key file, the key the device list names (identity_key_file of p2pnode)")
	logFile := fs.String("fleet-log", "", "this machine's own copy of the device list (p2pnode --fleet-op keep --fleet-log)")
	id := fs.String("fleet-id", "", "the fleet id (64 hex) the device list must have")
	label := fs.String("fleet-label", "", "only machines with this label: "+strings.Join(fleet.Labels, ", "))
	allowHTTP := fs.Bool("allow-http", false, "allow a plain-http gateway (INSECURE, DEV ONLY)")
	if err := fs.Parse(args); err != nil {
		return nil, nil, usageErr{err.Error()}
	}
	switch {
	case fs.NArg() != 0:
		return nil, nil, usageErr{fs.Name() + " takes flags only"}
	case *logFile == "" || *id == "":
		// SECURITY: the id is required, not optional as for p2pnode: a deleted or swapped file must never become
		// another list (CWE-345).
		return nil, nil, usageErr{fs.Name() + " needs --fleet-log FILE and --fleet-id ID (64 hex, from p2pnode --fleet-op devices)"}
	case !fleet.ValidLabel(*label):
		return nil, nil, usageErr{"--fleet-label must be one of " + strings.Join(fleet.Labels, ", ")}
	}
	seed, err := readSeed(*nodeKey)
	if err != nil {
		return nil, nil, err
	}
	gw, key, err := gatewayFromEnv(*allowHTTP)
	if err != nil {
		return nil, nil, err
	}
	keeper, err := fleet.NewKeeper(*logFile, *id)
	if err != nil {
		return nil, nil, usageErr{err.Error()}
	}
	list := &deviceList{keeper: keeper, self: pubHex(seed), label: *label}
	return &embodiedhands.Signals{Gateway: gw, Key: key, AllowHTTP: *allowHTTP, NodeKey: seed, Members: list.members}, list, nil
}

// signalCmd sends one event to the other machines on the list.
func signalCmd(args []string) error {
	fs := flag.NewFlagSet("signal", flag.ContinueOnError)
	event := fs.String("event", "", "event word: lowercase letters, digits, _ . -, starting with a letter, at most 48 characters")
	ref := fs.String("ref", "", "optional 64 hex characters, for example the SHA-256 of the file the event is about")
	s, _, err := signalsFrom(fs, args)
	if err != nil {
		return err
	}
	if !embodiedbody.ValidEvent(*event, *ref) {
		return usageErr{"signal needs --event WORD (for example build.finished); --ref must be 64 hex characters"}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	n, err := s.Send(ctx, *event, *ref)
	if err != nil && n > 0 {
		return fmt.Errorf("sent to %d machine(s), then: %w", n, err)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%s sent to %d machine(s); the gateway keeps it for %d minutes\n", *event, n, int(embodiedbody.QueueLife.Minutes()))
	return nil
}

// heard is one line of listen.
type heard struct {
	Event string `json:"event"`
	Ref   string `json:"ref,omitempty"`
	From  string `json:"from"`            // device id, as p2pnode --fleet-op devices prints it
	Label string `json:"label,omitempty"` // the sender's label on this machine's list
	Sent  string `json:"sent"`            // by the sender's clock
	AgeS  int64  `json:"age_s"`           // how long ago that was by this machine's clock, never below 0
	ID    string `json:"id"`              // one per signal: a script can tell when one comes again after a restart
}

// listenCmd prints the events of the other machines on the list as they come.
func listenCmd(args []string) error {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	every := fs.Int("every", 15, "seconds between two looks at the gateway (5-300)")
	once := fs.Bool("once", false, "look once, print what waits and exit")
	s, list, err := signalsFrom(fs, args)
	if err != nil {
		return err
	}
	// The gateway keeps a signal, and a listening machine's places, for ten minutes: with at most five between two looks
	// one failed look loses nothing.
	if *every < 5 || *every > 300 {
		return usageErr{"--every must be from 5 to 300 seconds"}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return listenLoop(ctx, s, list, time.Duration(*every)*time.Second, *once, os.Stdout, os.Stderr)
}

// listenLoop pulls until ctx ends (nil), or once. A look that fails is reported on stderr, once per outage, and the next
// one still runs. It ends with an error when this machine is not on the list: a removed machine never comes back under the
// same key (rule 3 of the fleet log), and when nobody reads its output any more.
func listenLoop(ctx context.Context, s *embodiedhands.Signals, list *deviceList, every time.Duration, once bool, out, errOut io.Writer) error {
	down := false
	for {
		got, err := s.Pull(ctx)
		for _, sg := range got {
			sent := time.UnixMilli(sg.TS)
			line, _ := json.Marshal(heard{Event: sg.Event, Ref: sg.Ref, From: fleet.DeviceID(sg.From), Label: list.labels[sg.From],
				Sent: sent.UTC().Format(time.RFC3339), AgeS: max(int64(time.Since(sent)/time.Second), 0), ID: sg.Nonce})
			if _, werr := fmt.Fprintf(out, "%s\n", line); werr != nil {
				return errors.New("cannot write the signals that came in")
			}
		}
		switch {
		case ctx.Err() != nil:
			return nil
		case once || errors.Is(err, embodiedhands.ErrNotListed):
			return err
		case err != nil && !down:
			fmt.Fprintf(errOut, "p2phands: %v; trying again every %d s\n", err, int(every/time.Second))
		case err == nil && down:
			fmt.Fprintln(errOut, "p2phands: listening again")
		}
		down = err != nil
		t := time.NewTimer(every)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}
