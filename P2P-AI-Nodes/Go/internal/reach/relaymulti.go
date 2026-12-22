package reach

// relaymulti.go: `p2preach serve --relays-file`: one agent listening on every relay of a signed relay list (SHP-N4,
// relaylist.go). Each relay has its own RunTunnel loop with its own backoff, so one that is down, wrongly pinned or
// refuses the registration never holds up the others. Relays do not know of each other: only the agent and the dialer
// use more than one, and nothing is ever forwarded from relay to relay.
//
// Inputs / trust boundaries: the relay list (checked by RelayBook) and the relays, semi-trusted as in tunnel.go.
//
// Security controls: at most MaxListedRelays loops and one MaxConns budget over all of them (CWE-770); a relay that
// leaves the list, or an expired list, ends that relay's control channel and its live streams (CWE-613, CWE-298);
// the one DialAllowList is given to every relay and each change goes to all of them (NIST AC-2(3)); paths that are not
// a pinned listed relay (punch, rendezvous, TURN, port mapping, a separate relay) are refused together with a list
// (CWE-636). Log lines name the relay (public, from the signed list), never an address (CWE-532).
//
// Dependencies: Go standard library only.

import (
	"context"
	"errors"
	"sync"
	"time"
)

// RunTunnels keeps a tunnel to every relay of book until ctx ends. cfg is a TunnelConfig without a relay; the relays,
// their pins and changes to them come from book, which is read again every 30 s and whenever reload receives.
// It returns early only for a configuration problem.
func RunTunnels(ctx context.Context, cfg TunnelConfig, book *RelayBook, reload <-chan struct{}) error {
	if book == nil || cfg.RelayAddr != "" || cfg.RelayPin != "" || cfg.RootCAs != nil || cfg.Punch || cfg.PunchTCP ||
		cfg.PortMap.IsValid() || cfg.TURN != nil || cfg.TURNPeers || len(cfg.Rendezvous) > 0 {
		return errors.New("reach: a relay list is used alone: no other relay, CA, punch, rendezvous, TURN or port mapping")
	}
	eps, err := book.Relays()
	if err != nil {
		return err
	}
	// Everything but the relay is the same for all, so checking the first finds a bad configuration now.
	if cfg, err = tunnelDefaults(withRelay(cfg, eps[0])); err != nil {
		return err
	}
	cfg.sem = make(chan struct{}, cfg.MaxConns) // SECURITY: one budget over all relays (CWE-770)
	var wg sync.WaitGroup
	defer wg.Wait()
	live := map[RelayEndpoint]context.CancelFunc{}
	apply := func(eps []RelayEndpoint) {
		want := map[RelayEndpoint]bool{}
		for _, ep := range eps {
			want[ep] = true
		}
		for ep, stop := range live {
			if !want[ep] {
				stop()
				delete(live, ep)
				cfg.Logf("reach relays kind=stop relay=%s", ep.Name)
			}
		}
		for _, ep := range eps {
			if live[ep] != nil {
				continue
			}
			tctx, stop := context.WithCancel(ctx)
			live[ep] = stop
			c := withRelay(cfg, ep)
			c.streams = tctx
			name, logf := ep.Name, cfg.Logf
			c.Logf = func(f string, a ...any) { logf(f+" relay=%s", append(append([]any{}, a...), name)...) }
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = RunTunnel(tctx, c) // the configuration was checked above; it returns when tctx ends
			}()
		}
	}
	defer apply(nil)
	apply(eps)
	expired := false
	t := time.NewTicker(relayListPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-reload:
			_ = book.Refresh() // logged by the book; the last good list stays
		case <-t.C:
		}
		eps, err := book.Relays()
		if err != nil && !expired {
			cfg.Logf("reach relays kind=use outcome=stopped err=%q", err.Error())
		}
		expired = err != nil
		apply(eps) // none after an error (fail closed)
	}
}

// withRelay is cfg for one relay.
func withRelay(cfg TunnelConfig, ep RelayEndpoint) TunnelConfig {
	cfg.RelayAddr, cfg.RelayName, cfg.RelayPin, cfg.relayPublicOnly = ep.Addr, ep.Name, ep.Pin, ep.PublicOnly
	return cfg
}
