package composebroker

// space_names.go -- names and previews for spaces whose runtime brings its own network stack (gVisor, Kata).
//
// Docker answers names of a private network on 127.0.0.11, an address inside the container's network namespace. A
// runtime with its own network stack never sees that listener, and two containers that share a namespace do not share
// their loopback either. So for these runtimes the broker
//   - writes the names of a space's neighbours into /etc/hosts: for a new container when it is created, for the
//     containers that already run through a short-lived helper (`p2pcompose hosts-add`, the broker's own image);
//   - puts its own program into the main container and dials previews from there, not from a second container.
//
// Inputs / trust boundary: names come from a checked document or request, addresses from the engine.
// SECURITY: only neighbours on the same private network are named, so nothing becomes reachable that was not (NIST
// SC-7). The helper has no capability, sees nothing of the container but its network files, and runs under the same
// runtime. The program in the main container is under the owner's control there: what it sends back was always treated
// as a stranger's bytes (space_ops.go preview), and it holds no key or setting (CWE-200).
//
// Dependencies: Go standard library only.

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// relayInside is where the broker's program lies in the main container of a space with a runtime of its own.
	relayInside = "/.p2p-relay"
	// maxRelayBinary bounds what is read of the broker's own program (it is about 10 MiB).
	maxRelayBinary = 64 << 20
)

// hostNameRe is a name that may stand in a hosts file. SECURITY: no blank and no line break, so a name cannot add an
// entry of its own (CWE-93).
var hostNameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_.-]{0,61}[a-zA-Z0-9])?$`)

// neighbour is one container of a private network.
type neighbour struct {
	id    string
	hosts []string // "name:address", the engine's ExtraHosts form
}

// hostEntries joins usable names with an address. "localhost" always stays the container itself.
func hostEntries(names []string, addr string) []string {
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() {
		return nil
	}
	var out []string
	for _, n := range names {
		if hostNameRe.MatchString(n) && !strings.EqualFold(n, "localhost") {
			out = append(out, n+":"+a.String())
		}
	}
	sort.Strings(out)
	return out
}

// neighbours lists the running containers of the networks with their names there.
func (m *Spaces) neighbours(ctx context.Context, nets []string) ([]neighbour, error) {
	var out []neighbour
	for _, n := range nets {
		info, err := m.R.Eng.InspectNetwork(ctx, n)
		if err != nil {
			return nil, err
		}
		for id := range info.Containers {
			c, err := m.R.Eng.InspectContainer(ctx, id, false)
			if err != nil {
				return nil, err
			}
			at := c.NetworkSettings.Networks[n]
			if h := hostEntries(at.Aliases, at.IPAddress); len(h) > 0 {
				out = append(out, neighbour{id, h})
			}
		}
	}
	return out, nil
}

// knownHosts is what a container that is about to be created on nets should know from the start, so that its program
// finds a service it depends on at once.
func (m *Spaces) knownHosts(ctx context.Context, nets []string) ([]string, error) {
	ns, err := m.neighbours(ctx, nets)
	hosts := []string{}
	for _, n := range ns {
		hosts = append(hosts, n.hosts...)
	}
	return hosts, err
}

// introduce tells the containers that already run on nets the names of the new one.
func (m *Spaces) introduce(ctx context.Context, sp *Space, id string, nets []string, runtime string) error {
	for _, net := range nets {
		ns, err := m.neighbours(ctx, []string{net})
		if err != nil {
			return err
		}
		var mine []string
		for _, n := range ns {
			if n.id == id {
				mine = n.hosts
			}
		}
		for _, n := range ns {
			if n.id != id && len(mine) > 0 {
				if err := m.addHosts(ctx, sp, n.id, mine, runtime); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// addHosts appends entries to the hosts file of container id. Containers that share a network namespace share that
// file too, so a helper can write it whatever programs the container's image has.
func (m *Spaces) addHosts(ctx context.Context, sp *Space, id string, hosts []string, runtime string) error {
	m.mu.Lock()
	img := m.relayImg
	m.mu.Unlock()
	if img == "" {
		return errors.New("the broker's own image is not known")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// SECURITY: user 0 without any capability owns the hosts file and nothing else here; the root is not read-only
	// because the engine would then mount the hosts file read-only as well (NIST AC-6).
	host := map[string]any{"NetworkMode": "container:" + id, "ReadonlyRootfs": false, "Runtime": runtime,
		"CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"}, "Privileged": false,
		"Memory": 128 << 20, "MemorySwap": 128 << 20, "NanoCpus": 500_000_000, "PidsLimit": 64, "IpcMode": "private",
		"CgroupnsMode": "private", "RestartPolicy": map[string]any{"Name": "no"},
		"LogConfig": map[string]any{"Type": "none"}}
	helper, err := m.R.Eng.CreateContainer(ctx, spacePrefix+sp.ID[:12]+".hosts", "", map[string]any{"Image": img, "User": "0:0",
		"Entrypoint": []string{"/p2pcompose"}, "Cmd": append([]string{"hosts-add"}, hosts...), "HostConfig": host,
		"Labels": map[string]string{SpaceKey: sp.ID, SpaceKey + ".service": "", spaceMetaKey: ""}})
	if err != nil {
		return err
	}
	defer func() { _ = m.R.Eng.RemoveContainer(context.WithoutCancel(ctx), helper) }()
	if err := m.R.Eng.StartContainer(ctx, helper); err != nil {
		return err
	}
	if code, err := m.R.Eng.WaitContainer(ctx, helper); err != nil || code != 0 {
		return errors.New("the names of a space could not be written")
	}
	return nil
}

// putRelay copies the broker's own program into a container that has not started, for previews from inside.
func (m *Spaces) putRelay(ctx context.Context, id string) error {
	path := m.Cfg.RelayBinary
	if path == "" {
		var err error
		if path, err = os.Executable(); err != nil {
			return err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRelayBinary+1))
	if err != nil || len(data) > maxRelayBinary {
		return errors.New("the broker's own program could not be read")
	}
	return m.R.Eng.PutProgram(ctx, id, relayInside, data)
}
