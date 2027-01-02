// Package fleetway opens the way between two machines of one fleet over the relays of a signed relay list, so that nobody has
// to start `p2preach serve` and `p2preach forward` by hand for the services of p2pnode (SHP-N6, N7, N8, N10, N11, N12, N14).
//
// How: every service has a fixed port number that means something inside the tunnel only. The machine that offers services
// registers once at every relay of the list, with its device key, and tells the relays which keys may dial it: the live members
// of its fleet log and nobody else. The other machine dials the device key and the service's number through a relay and proves
// its own key. Inside that stream the service runs its own TLS session with both device keys, as before.
//
//	service program A --- loopback port \                                   / Dial(device, service)
//	service program B --- loopback port -- one of the programs keeps the way == relay ==
//
// A relay keeps one registration for each key. So the programs of one machine share it: each one enters its loopback port into a
// small file next to the fleet log and holds a lock; one of them keeps the way for all, and when that one ends another takes over.
//
// Inputs / trust boundaries: the relay list is judged by reach.RelayBook, the fleet log by fleet.Keeper; relays are
// semi-trusted and see device keys, times and sizes; another program of this account could write the file of ports, and could then
// as well read the key. Outputs: outbound connections to listed relays; connections to loopback ports of the services.
//
// Security controls: who may connect does not grow: relays are asked to let only members dial, relays that cannot do that are
// refused, and the service still decides itself for each session (CWE-863, NIST AC-3); nothing new listens on the network (CWE-668);
// a port counts only while the program that offered it lives, so another program that gets the same number later is
// never reached (CWE-441); a removed member is taken off within seconds and its streams are cut (CWE-613, NIST AC-2(3));
// post-quantum key exchange always (CWE-757); relays by pinned key only (CWE-295).
//
// Dependencies: Go standard library; internal/reach, internal/fleet, internal/ownfile.
package fleetway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// The services and their numbers inside the tunnel.
const (
	View     = "view"
	CI       = "ci"
	Teleport = "teleport"
	Host     = "host"
	Box      = "box" // borrowed sandboxes (SHP-N8)
)

var ports = map[string]int{View: 4711, CI: 4712, Teleport: 4713, Host: 4714, Box: 4715}

const (
	lookEvery = 2 * time.Second // at the fleet log, and whether the program that keeps the way is still there
	lockWait  = 3 * time.Second
)

// Book opens the relay list in the file at path. publisher is the public key (base64) whose lists count.
func Book(path, publisher string, private bool, logf func(string, ...any)) (*reach.RelayBook, error) {
	pub, err := base64.StdEncoding.Strict().DecodeString(publisher)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("the publisher's key of the relay list is 44 characters of base64, as p2preach relays keygen prints it")
	}
	return reach.NewRelayBook(reach.RelayBookConfig{Path: path, Publisher: pub, AllowPrivate: private, Logf: logf})
}

// Dial connects to a service of the device with the key to (64 hex). key is this device's own key.
func Dial(ctx context.Context, book *reach.RelayBook, key ed25519.PrivateKey, to, service string) (net.Conn, error) {
	pub, err := hex.DecodeString(to)
	if err != nil || ports[service] == 0 {
		return nil, errors.New("no such device or service")
	}
	d := &reach.Dialer{RelaySource: book.Relays, DialerKey: key, RequirePostQuantum: true}
	c, err := d.DialDevice(ctx, pub, ports[service])
	switch {
	case err == nil:
		return c, nil
	case errors.Is(err, reach.ErrOffline):
		return nil, errors.New("the relays of the list do not know a way to that device: it is offline, it uses other relays, or this device is not a member in its copy of the fleet log")
	case errors.Is(err, reach.ErrRelayRefused):
		return nil, errors.New("the device is there, but the service is not offered there right now")
	case errors.Is(err, reach.ErrRelayListExpired):
		return nil, errors.New("the relay list has expired: get a new one from its publisher")
	}
	return nil, errors.New("no relay of the list could be used")
}

// Way is one service of this machine that is offered over the relays.
type Way struct {
	Service string
	Addr    string // loopback address the service listens on
	Key     ed25519.PrivateKey
	Fleet   *fleet.Keeper
	FleetID string // of the log at the start; another fleet's log is not taken later
	File    string // the file of ports, the same for all programs of this device
	Book    *reach.RelayBook
	Say     func(string)
	Logf    func(string, ...any)
	Now     func() time.Time
}

type portsFile struct {
	V        int               `json:"v"`
	Services map[string]string `json:"services"`
}

func (w *Way) lock(name string) string { return w.File + "." + name }

// Offer enters the service and returns a function that keeps the way until ctx ends. The error is one for the start.
func (w *Way) Offer() (run func(ctx context.Context), err error) {
	f, err := ownfile.New(w.File, 64<<10)
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(w.Addr)
	if err != nil || !ap.Addr().IsLoopback() || ports[w.Service] == 0 { // SECURITY: CWE-668, CWE-918
		return nil, errors.New("a service is offered from a loopback address only")
	}
	allow := &members{keeper: w.Fleet, id: w.FleetID, self: hex.EncodeToString(w.Key.Public().(ed25519.PublicKey)), log: fleet.New()}
	keys, err := allow.load(w.Now())
	if err != nil {
		return nil, err
	}
	list, err := reach.NewDialAllowList(keys)
	if err != nil {
		return nil, errors.New("the relays can be told at most 64 devices, and the fleet has more")
	}
	free, err := fleet.LockFile(w.lock(w.Service), lockWait)
	if err != nil {
		return nil, fmt.Errorf("another program of this device offers %q already", w.Service)
	}
	if err := f.Locked(func() error {
		v := portsFile{V: 1}
		if _, err := f.Read(&v); err != nil {
			return err
		}
		if v.Services == nil {
			v.Services = map[string]string{}
		}
		v.Services[w.Service] = ap.String()
		return f.Write(v)
	}); err != nil {
		free()
		return nil, err
	}
	return func(ctx context.Context) {
		defer free()
		w.keep(ctx, f, allow, list)
	}, nil
}

// keep keeps the way for all services of this device, or waits until the program that does so ends.
func (w *Way) keep(ctx context.Context, f ownfile.File, allow *members, list *reach.DialAllowList) {
	told := false
	for {
		free, err := fleet.LockFile(w.lock("keeper"), 0)
		if err == nil {
			w.tunnels(ctx, f, allow, list)
			free()
		} else if !told {
			told = true
			w.Say("another p2pnode of this device keeps the way over the relays open, for this service too; its relay list counts")
		}
		t := time.NewTimer(lookEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// tunnels runs until ctx ends.
func (w *Way) tunnels(ctx context.Context, f ownfile.File, allow *members, list *reach.DialAllowList) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	refresh := func(last []ed25519.PublicKey) []ed25519.PublicKey {
		keys, err := allow.load(w.Now())
		if err != nil || slices.EqualFunc(keys, last, func(a, b ed25519.PublicKey) bool { return a.Equal(b) }) {
			return last // an unreadable log lets nobody in: every service reads it itself for every session
		}
		if err := list.Set(keys); err != nil {
			w.Say("the relays can be told at most 64 devices, and the fleet has more: the list stays as it was")
			return last
		}
		w.Logf("fleet way kind=members count=%d", len(keys))
		return keys
	}
	last := refresh(nil)
	go func() {
		t := time.NewTicker(lookEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				last = refresh(last)
			}
		}
	}()
	err := reach.RunTunnels(ctx, reach.TunnelConfig{Key: w.Key, Targets: func(port int) (string, bool) { return w.target(f, port) },
		DialAllow: list, RequirePostQuantum: true, Logf: w.Logf}, w.Book, nil)
	if err != nil {
		w.Say("the way over the relays is closed: " + err.Error())
	}
}

// target finds the loopback address of the service with this number.
//
// Security: CWE-441 / CWE-367; the entry counts only while the program that wrote it holds its lock. What a program that ended
// left behind may be the port of something else by now.
func (w *Way) target(f ownfile.File, port int) (string, bool) {
	for name, p := range ports {
		if p != port {
			continue
		}
		free, err := fleet.TryLockExisting(w.lock(name))
		if err == nil {
			free()
			return "", false
		}
		if errors.Is(err, os.ErrNotExist) {
			return "", false
		}
		var v portsFile
		if ok, err := f.Load(&v); err != nil || !ok {
			return "", false
		}
		ap, err := netip.ParseAddrPort(v.Services[name])
		return ap.String(), err == nil && ap.Addr().IsLoopback() && ap.Port() != 0
	}
	return "", false
}

// members reads who may dial.
//
// Security: CWE-294; operations are only added while the program runs, so an older file cannot bring a removed device back.
type members struct {
	keeper   *fleet.Keeper
	id, self string
	log      *fleet.Log
}

func (m *members) load(now time.Time) ([]ed25519.PublicKey, error) {
	l, err := m.keeper.Load(now)
	if err != nil {
		return nil, err
	}
	if m.id == "" {
		m.id = l.ID()
	}
	if l.ID() == "" || l.ID() != m.id {
		return nil, errors.New("the fleet log is empty or belongs to another fleet")
	}
	if err := m.log.Absorb(l.Ops(), now); err != nil {
		return nil, err
	}
	var out []ed25519.PublicKey
	for _, h := range m.log.State().PublicKeys() {
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, errors.New("the fleet log has a key that is none")
		}
		if h != m.self {
			out = append(out, b)
		}
	}
	return out, nil
}
