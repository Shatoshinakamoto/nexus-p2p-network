package composebroker

// space.go -- spaces: container workspaces that a person or a model keeps for a while on a provider's machine
// (docs/features/peer-spaces.md; roadmap PSB-1..PSB-9). A compose test (run.go) starts, checks and disappears; a
// space stays until its owner closes it or its time is up, and its owner runs commands and moves files in it.
//
// Three kinds, one lifecycle (open, use, pause, resume, snapshot, renew, close):
//   - container: one image of an allow-listed registry, or a snapshot of an earlier space.
//   - compose:   a compose document made safe by the allow-list, like a compose test.
//   - vm:        the provider's own virtual-machine image: a container with a compiler and QEMU, in which a command can
//     run under a Linux kernel of the owner's choice (space_ops.go, vmCommand).
//
// Inputs / trust boundaries:
//   - The body of a gateway-signed space_open or space_op command (space_server.go verifies it). Who owns a space is
//     the gateway's business; the broker knows only its random id.
//   - What runs in a space is hostile by assumption.
//   - Labels on the engine's objects hold the broker's own record, so a restarted broker finds its spaces again. An
//     image can carry labels too: an object counts as a space's only when its engine name is ours as well.
//
// SECURITY controls:
//   - Off unless the provider sets a number of spaces (NIST CM-7).
//   - Every container gets the hardening of a compose test (run.go containerBody: no capabilities, no new privileges,
//     no host namespace, no host path, no device, no published port; CIS Docker 5.x), and runs as an ordinary user in
//     the kinds container and vm (CIS Docker 4.1).
//   - No network by default. A private network joins only spaces that the gateway names together, has no way out and no
//     address of the host on it (run.go makeNetworks; NIST SC-7).
//   - Budgets for all spaces together, checked before anything starts: number, memory, CPUs, disk (NIST SC-6,
//     CWE-770); a watchdog measures the disk each space really uses (CWE-400).
//   - Every space ends: an end time that renewing moves only up to the provider's longest life, and a space nobody
//     uses is frozen (CWE-404). Spaces are frozen while no broker watches them.
//   - Nothing of a space's commands, files or output is logged (CWE-532).
//
// Dependencies: Go standard library only.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// SpaceKey marks every object of a space; its value is the space's id (32 hex).
	SpaceKey = "io.p2p-ai.space"
	// spaceMetaKey holds the broker's record of the space, on every container.
	spaceMetaKey = SpaceKey + ".meta"
	// snapshotKey marks a snapshot image; its value is the snapshot's id.
	snapshotKey = "io.p2p-ai.space-snapshot"
	spacePrefix = "p2psp-"
	// spaceUID is the user of the kinds container and vm, and the owner of /workspace.
	spaceUID  = 1000
	spaceUser = "1000:1000"
	spaceRoot = "/workspace"
	// spaceOps bounds the commands of one space that run at the same time.
	spaceOps = 8
	// spaceOpenTimeout bounds opening a space, image pulls included.
	spaceOpenTimeout = 10 * time.Minute
)

// SpaceConfig is what the provider allows (cmd/p2pcompose reads it from P2P_COMPOSE_SPACES*).
type SpaceConfig struct {
	Max          int     // spaces at the same time; 0 = off
	Memory       int64   // bytes for all spaces together
	CPUs         float64 // for all spaces together
	Disk         int64   // bytes for all spaces together
	MaxTTL       time.Duration
	MaxIdle      time.Duration
	MaxSnapshots int
	SnapshotTTL  time.Duration
	// Isolation is the weakest isolation the provider accepts: container, gvisor or vm.
	Isolation string
	// VMImage names the provider's own image for the kind vm (a local image; empty = the kind is not offered).
	VMImage string
	// RelayImage is the image that carries previews: the broker's own. Empty = found from the broker's own container.
	RelayImage string
	// RelayBinary is the program that is copied into spaces with a runtime of their own (space_names.go). Empty = the
	// running broker's.
	RelayBinary string
	// Packages names the provider's package proxy container (space_packages.go). Empty = workspaces have no way out.
	Packages string
	// Data are read-only volumes the provider approved, by the name a request uses (offline advisory databases).
	Data map[string]string
}

// DefaultSpaceConfig is the configuration for max spaces with the default budgets.
func DefaultSpaceConfig(max int) SpaceConfig {
	return SpaceConfig{Max: max, Memory: 4 << 30, CPUs: 4, Disk: 10 << 30, MaxTTL: 24 * time.Hour, MaxIdle: time.Hour,
		MaxSnapshots: 4, SnapshotTTL: 7 * 24 * time.Hour, Isolation: "container", Data: map[string]string{}}
}

// isolationRuntimes are the engine runtimes that give an isolation, best known name first.
var isolationRuntimes = map[string][]string{
	"gvisor": {"runsc"},
	"vm":     {"kata-runtime", "kata", "kata-qemu", "kata-clh", "kata-fc", "io.containerd.kata.v2"},
}

// isolationRank orders isolations from weak to strong.
var isolationRank = map[string]int{"container": 1, "gvisor": 2, "vm": 3}

var (
	spaceIDRe    = regexp.MustCompile(`^sp_([0-9a-f]{32})$`)
	snapshotIDRe = regexp.MustCompile(`^snap_([0-9a-f]{32})$`)
	dataNameRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	spaceNameRe  = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$`)
)

// spaceMeta is the broker's record of a space, kept as a label of its containers.
type spaceMeta struct {
	Kind      string  `json:"kind"`
	Isolation string  `json:"isolation"`
	Main      string  `json:"main"`
	Image     string  `json:"image,omitempty"`
	Memory    int64   `json:"memory"`
	CPUs      float64 `json:"cpus"`
	Disk      int64   `json:"disk"`
	Created   int64   `json:"created"`
	Expires   int64   `json:"expires"`
	IdleS     int     `json:"idle_s"`
	Net       string  `json:"net,omitempty"` // engine name of the network other spaces may join
	Parent    string  `json:"parent,omitempty"`
	Packages  bool    `json:"packages,omitempty"` // the package proxy is on its network
}

// Space is one open space.
type Space struct {
	ID       string // 32 hex
	Meta     spaceMeta
	State    string // starting | running | paused
	Expires  time.Time
	LastUse  time.Time
	Services map[string]string // service -> container id

	disk     int64 // last measured
	diskAt   time.Time
	diskTook time.Duration
	cancel   context.CancelFunc
	ops      chan struct{}
	busy     int
	relay    string // container id of the preview relay
	relayMu  sync.Mutex
	hc       map[string]*http.Client // preview connections by "service:port"
	stateMu  sync.Mutex              // held while the containers are frozen or let go
}

// Spaces runs all spaces of one broker.
type Spaces struct {
	R   *Runner
	Cfg SpaceConfig
	Now func() time.Time

	mu       sync.Mutex
	open     map[string]*Space
	runtimes map[string]string // isolation -> runtime name
	vmImage  *ImageInfo
	relayImg string
	pkgOK    bool            // the package proxy was found at the last look
	hidden   map[string]bool // isolations whose runtime keeps written files where a saved copy does not see them
	ready    bool
	closed   bool
	opening  chan struct{} // one open at a time: pulls and starts are the expensive part
}

// NewSpaces returns a manager; it does nothing before Start.
func NewSpaces(r *Runner, cfg SpaceConfig) *Spaces {
	return &Spaces{R: r, Cfg: cfg, open: map[string]*Space{}, opening: make(chan struct{}, 1), Now: time.Now}
}

// Start learns what the engine offers, takes back the spaces of an earlier broker, removes what is left of closed
// ones, and then watches until ctx ends. When ctx ends every space is frozen.
func (m *Spaces) Start(ctx context.Context) {
	if m == nil || m.Cfg.Max < 1 {
		return
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		m.step(ctx)
		select {
		case <-ctx.Done():
			m.freezeAll()
			return
		case <-tick.C:
		}
	}
}

// step does one round of the watch, or the first set-up when the engine was not reachable before.
func (m *Spaces) step(ctx context.Context) {
	m.mu.Lock()
	ready := m.ready
	m.mu.Unlock()
	if !ready {
		c, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if !m.R.EngineOK() || m.setUp(c) != nil {
			return
		}
	}
	m.watch(ctx)
}

// keepsLayer reports whether gVisor was registered so that files land in the container's own layer. Its default is an
// overlay that `docker commit` does not see: a saved copy would silently lose every file.
func keepsLayer(args []string) bool {
	keeps := false
	for i, a := range args {
		a = strings.TrimLeft(a, "-")
		if a == "overlay2" && i+1 < len(args) {
			a += "=" + args[i+1]
		}
		if v, ok := strings.CutPrefix(a, "overlay2="); ok {
			keeps = v == "none"
		}
	}
	return keeps
}

// setUp reads the engine's runtimes and the provider's images and adopts spaces.
func (m *Spaces) setUp(ctx context.Context) error {
	have, err := m.R.Eng.Runtimes(ctx)
	if err != nil {
		return err
	}
	rt, hidden := map[string]string{"container": ""}, map[string]bool{}
	for iso, names := range isolationRuntimes {
		for _, n := range names {
			if args, ok := have[n]; ok {
				rt[iso] = n
				hidden[iso] = iso == "gvisor" && !keepsLayer(args)
				break
			}
		}
	}
	var vm *ImageInfo
	if m.Cfg.VMImage != "" {
		if vm, err = m.R.Eng.InspectImage(ctx, m.Cfg.VMImage); err != nil {
			m.R.Logf("spaces: the virtual machine image is not on this engine; the kind vm is not offered")
			vm = nil
		}
	}
	relay := ""
	if m.Cfg.RelayImage != "" {
		if img, err := m.R.Eng.InspectImage(ctx, m.Cfg.RelayImage); err == nil {
			relay = img.ID
		}
	} else if host, err := os.Hostname(); err == nil {
		// The broker's own container is named by its host name unless the provider changed it.
		if id, err := m.R.Eng.ContainerImage(ctx, host); err == nil {
			relay = id
		}
	}
	if relay == "" {
		m.R.Logf("spaces: the broker's own image was not found (set P2P_COMPOSE_SPACES_RELAY_IMAGE); web previews are off")
	}
	m.mu.Lock()
	m.runtimes, m.vmImage, m.relayImg, m.hidden = rt, vm, relay, hidden
	m.mu.Unlock()
	if hidden["gvisor"] {
		m.R.Logf("spaces: gVisor is registered without --overlay2=none; spaces under it cannot be saved as a copy")
	}
	if err := m.adopt(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	m.ready = true
	m.mu.Unlock()
	return nil
}

// ours reports whether a listed container is an object of the space its label names.
// SECURITY: labels also come from images, which strangers write; the engine name is given by the broker alone.
func ours(c LabelledContainer) (string, bool) {
	id := c.Labels[SpaceKey]
	if len(id) != 32 || !idRe.MatchString(id) {
		return "", false
	}
	for _, n := range c.Names {
		if strings.HasPrefix(strings.TrimPrefix(n, "/"), spacePrefix+id[:12]) {
			return id, true
		}
	}
	return "", false
}

// adopt takes back the spaces that an earlier broker left and removes every other object of a space.
func (m *Spaces) adopt(ctx context.Context) error {
	list, err := m.R.Eng.ListContainersFull(ctx, SpaceKey)
	if err != nil {
		return err
	}
	group := map[string][]LabelledContainer{}
	for _, c := range list {
		if id, ok := ours(c); ok {
			group[id] = append(group[id], c)
		}
	}
	for id, cs := range group {
		sp := m.recover(ctx, id, cs)
		if sp == nil {
			continue
		}
		m.mu.Lock()
		if m.open[id] == nil {
			m.open[id] = sp
		}
		m.mu.Unlock()
	}
	nets, err := m.R.Eng.ListNetworksFull(ctx, SpaceKey)
	if err != nil {
		return err
	}
	for id := range group {
		if m.get(id) == nil {
			m.removeObjects(ctx, id)
		}
	}
	for _, n := range nets {
		if id := n.Labels[SpaceKey]; m.get(id) == nil && len(id) == 32 {
			m.removeObjects(ctx, id)
		}
	}
	return nil
}

// recover rebuilds a space from its containers, or returns nil when it is over or cannot go on.
func (m *Spaces) recover(ctx context.Context, id string, cs []LabelledContainer) *Space {
	var meta spaceMeta
	sp := &Space{ID: id, State: "running", Services: map[string]string{}, ops: make(chan struct{}, spaceOps), hc: map[string]*http.Client{}}
	for _, c := range cs {
		svc := c.Labels[SpaceKey+".service"]
		if svc == "" { // a preview relay: made again when needed
			_ = m.R.Eng.RemoveContainer(ctx, c.ID)
			continue
		}
		if json.Unmarshal([]byte(c.Labels[spaceMetaKey]), &meta) != nil {
			return nil
		}
		sp.Services[svc] = c.ID
		if c.State == "paused" {
			sp.State = "paused"
		}
	}
	main := sp.Services[meta.Main]
	now := m.Now()
	sp.Meta, sp.Expires, sp.LastUse = meta, time.Unix(meta.Expires, 0), now
	// SECURITY: the record is ours, yet its limits are held against today's settings (fail closed).
	if main == "" || !now.Before(sp.Expires) || meta.Memory <= 0 || isolationRank[meta.Isolation] < isolationRank[m.Cfg.Isolation] {
		return nil
	}
	info, err := m.R.Eng.InspectContainer(ctx, main, false)
	if err != nil {
		return nil
	}
	switch info.State.Status {
	case "running", "paused":
	default:
		// The machine restarted. A single container keeps its files and starts again; a compose stack kept its data in
		// memory, so it is over. So is a space that shares another one's network (the start order is not known).
		if meta.Kind == "compose" || meta.Net != "" || meta.Parent != "" || m.R.Eng.StartContainer(ctx, main) != nil {
			return nil
		}
	}
	return sp
}

// get returns the open space id (32 hex) or nil.
func (m *Spaces) get(id string) *Space {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.open[id]
}

// removeObjects removes everything with the space's label and name.
func (m *Spaces) removeObjects(ctx context.Context, id string) bool {
	label := SpaceKey + "=" + id
	ok := true
	cs, err := m.R.Eng.ListContainersFull(ctx, label)
	ok = err == nil
	for _, c := range cs {
		if got, isOurs := ours(c); isOurs && got == id {
			ok = m.R.Eng.RemoveContainer(ctx, c.ID) == nil && ok
		}
	}
	nets, err := m.R.Eng.ListNetworksFull(ctx, label)
	ok = err == nil && ok
	for _, n := range nets {
		if strings.HasPrefix(n.Name, spacePrefix) {
			ok = m.removeNetwork(ctx, n.ID) == nil && ok
		}
	}
	vols, err := m.R.Eng.ListVolumes(ctx, label)
	ok = err == nil && ok
	for _, v := range vols {
		if strings.HasPrefix(v, spacePrefix) {
			ok = m.R.Eng.RemoveVolume(ctx, v) == nil && ok
		}
	}
	return ok
}

// used sums what the open spaces hold, a space that is still starting included. Caller holds m.mu.
func (m *Spaces) used() (n int, mem, disk int64, cpus float64) {
	for _, s := range m.open {
		n++
		mem += s.Meta.Memory
		disk += s.Meta.Disk
		cpus += s.Meta.CPUs
	}
	return
}

// Info is the "spaces" record of the broker's info, or nil when spaces are off or the engine was not read yet.
func (m *Spaces) Info() map[string]any {
	if m == nil || m.Cfg.Max < 1 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready || m.closed {
		return nil
	}
	kinds := []string{"container", "compose"}
	if m.vmImage != nil {
		kinds = append(kinds, "vm")
	}
	isos := []string{}
	for _, iso := range []string{"container", "gvisor", "vm"} {
		if _, ok := m.runtimes[iso]; ok && isolationRank[iso] >= isolationRank[m.Cfg.Isolation] {
			isos = append(isos, iso)
		}
	}
	if len(isos) == 0 {
		return nil // SECURITY: the provider asked for an isolation this engine does not have: nothing is offered
	}
	data := make([]string, 0, len(m.Cfg.Data))
	for n := range m.Cfg.Data {
		data = append(data, n)
	}
	sort.Strings(data)
	n, mem, disk, cpus := m.used()
	snapshots := 0 // offered when at least one of the isolations can keep them
	for _, iso := range isos {
		if !m.hidden[iso] {
			snapshots = m.Cfg.MaxSnapshots
		}
	}
	return map[string]any{"kinds": kinds, "isolations": isos, "max": m.Cfg.Max, "free": max(m.Cfg.Max-n, 0),
		"memory_mb": (m.Cfg.Memory - mem) >> 20, "disk_mb": (m.Cfg.Disk - disk) >> 20, "cpus": m.Cfg.CPUs - cpus,
		"max_ttl_s": int(m.Cfg.MaxTTL / time.Second), "max_idle_s": int(m.Cfg.MaxIdle / time.Second),
		"snapshots": snapshots, "preview": m.relayImg != "", "data": data, "network": "none", "packages": m.pkgOK}
}

// OpenRequest is a checked space_open command.
type OpenRequest struct {
	ID, Kind, Image, Snapshot, Main, Isolation, Name, Join string
	Doc                                                    Map
	Memory, Disk                                           int64
	CPUs                                                   float64
	TTL, Idle                                              time.Duration
	Env                                                    []string
	Data                                                   []string
	Private                                                bool // make a private network that another space may join
	Packages                                               bool // let it fetch packages through the provider's proxy
}

func badSpace(msg string) *Error { return &Error{Code: "invalid_argument", Message: msg} }

// wholeIn reads body[k] as a whole number in [lo, hi]; missing gives def.
func wholeIn(body map[string]any, k string, def, lo, hi int64) (int64, *Error) {
	v, has := body[k]
	if !has || v == nil {
		return def, nil
	}
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) || int64(f) < lo || int64(f) > hi {
		return 0, badSpace(k + " must be a whole number from " + itoa(int(lo)) + " to " + itoa(int(hi)))
	}
	return int64(f), nil
}

var openFields = map[string]bool{"space_id": true, "kind": true, "image": true, "snapshot": true, "compose": true,
	"main": true, "isolation": true, "name": true, "join": true, "private": true, "packages": true, "memory_mb": true, "disk_mb": true,
	"cpus": true, "ttl_s": true, "idle_s": true, "env": true, "data": true, "origin": true}

// ParseOpen checks the body of a space_open command against cfg.
//
// SECURITY: allow-list of fields and typed, bounded values (CWE-20). A number above the provider's limit is refused,
// not lowered, so the owner always knows what a space has.
func ParseOpen(body map[string]any, cfg SpaceConfig) (OpenRequest, *Error) {
	var r OpenRequest
	for k := range body {
		if !openFields[k] {
			return r, badSpace("unknown field in space_open")
		}
	}
	str := func(k string) string { s, _ := body[k].(string); return s }
	m := spaceIDRe.FindStringSubmatch(str("space_id"))
	if m == nil {
		return r, badSpace("space_open needs space_id sp_<32 hex>")
	}
	r.ID, r.Kind, r.Main = m[1], str("kind"), str("main")
	r.Image, r.Snapshot = str("image"), str("snapshot")
	r.Doc, _ = body["compose"].(map[string]any)
	switch r.Kind {
	case "container":
		if (r.Image == "") == (r.Snapshot == "") || r.Doc != nil {
			return r, badSpace("a container space needs either image or snapshot")
		}
	case "vm":
		if r.Image != "" || r.Doc != nil {
			return r, badSpace("a vm space uses the provider's own image; it takes only an optional snapshot")
		}
	case "compose":
		if r.Doc == nil || !serviceRe.MatchString(r.Main) || r.Image != "" || r.Snapshot != "" {
			return r, badSpace("a compose space needs compose and main (the service commands run in)")
		}
	default:
		return r, badSpace("kind must be container, compose or vm")
	}
	if r.Snapshot != "" && !snapshotIDRe.MatchString(r.Snapshot) {
		return r, badSpace("snapshot must be snap_<32 hex>")
	}
	if r.Isolation = str("isolation"); r.Isolation == "" {
		r.Isolation = cfg.Isolation
	}
	if isolationRank[r.Isolation] == 0 {
		return r, badSpace("isolation must be container, gvisor or vm")
	}
	if isolationRank[r.Isolation] < isolationRank[cfg.Isolation] {
		return r, refuse("isolation", "this provider requires a stronger isolation")
	}
	if r.Name = str("name"); r.Name != "" && !spaceNameRe.MatchString(r.Name) {
		return r, badSpace("name must be 1 to 31 lower-case letters, digits or '-'")
	}
	r.Private, _ = body["private"].(bool)
	if j := str("join"); j != "" {
		jm := spaceIDRe.FindStringSubmatch(j)
		if jm == nil || r.Kind == "compose" {
			return r, badSpace("join must name a space (sp_<32 hex>); a compose space cannot join another one")
		}
		r.Join = jm[1]
	}
	if v, set := body["packages"]; set && v != nil {
		on, isBool := v.(bool)
		// SECURITY: only for one container of its own: a joined network would share the way out (CWE-668).
		if !isBool || on && (r.Kind != "container" || r.Join != "") {
			return r, badSpace("packages must be true or false, and goes with a container space that joins no other")
		}
		r.Packages = on
	}
	var e *Error
	var n int64
	if n, e = wholeIn(body, "memory_mb", 1024, 64, cfg.Memory>>20); e != nil {
		return r, e
	}
	r.Memory = n << 20
	if n, e = wholeIn(body, "disk_mb", min(2048, cfg.Disk>>20), 64, cfg.Disk>>20); e != nil {
		return r, e
	}
	r.Disk = n << 20
	if n, e = wholeIn(body, "ttl_s", int64(min(2*time.Hour, cfg.MaxTTL)/time.Second), 60, int64(cfg.MaxTTL/time.Second)); e != nil {
		return r, e
	}
	r.TTL = time.Duration(n) * time.Second
	if n, e = wholeIn(body, "idle_s", int64(min(15*time.Minute, cfg.MaxIdle)/time.Second), 60, int64(cfg.MaxIdle/time.Second)); e != nil {
		return r, e
	}
	r.Idle = time.Duration(n) * time.Second
	r.CPUs = min(1, cfg.CPUs)
	if v, has := body["cpus"]; has && v != nil {
		f, ok := v.(float64)
		if !ok || !(f >= 0.1 && f <= cfg.CPUs) {
			return r, badSpace("cpus must be a number from 0.1 to this provider's limit")
		}
		r.CPUs = f
	}
	if r.Env, e = envList(body["env"]); e != nil {
		return r, e
	}
	if v, has := body["data"]; has && v != nil {
		l, ok := v.([]any)
		if !ok || len(l) > 8 {
			return r, badSpace("data must be a list of at most 8 names")
		}
		for _, x := range l {
			s, _ := x.(string)
			if _, known := cfg.Data[s]; !known {
				return r, refuse("data", "this provider does not offer one of the data sets")
			}
			if !contains(r.Data, s) {
				r.Data = append(r.Data, s)
			}
		}
	}
	return r, nil
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// envList reads an object of environment variables into sorted NAME=value strings.
func envList(v any) ([]string, *Error) {
	if v == nil {
		return nil, nil
	}
	mm, ok := v.(map[string]any)
	if !ok || len(mm) > 64 {
		return nil, badSpace("env must be an object of at most 64 names")
	}
	var out []string
	for k, x := range mm {
		s, isStr := x.(string)
		if !envNameRe.MatchString(k) || !isStr || len(s) > 8192 || strings.ContainsRune(s, 0) {
			return nil, badSpace("env needs plain names and string values of at most 8192 characters")
		}
		out = append(out, k+"="+s)
	}
	sort.Strings(out)
	return out, nil
}

// idleScript keeps the main container alive without using the processor; "wait" lets a stop signal end it at once.
const idleScript = `trap 'exit 0' TERM INT; while :; do sleep 86400 & wait $!; done`

// plan turns a request into the runner's plan. For container and vm it is one service with fixed settings.
func (m *Spaces) plan(r *OpenRequest) (*Plan, *Error) {
	if r.Kind == "compose" {
		lim := m.R.Lim
		lim.MemoryBudget, lim.CPUBudget, lim.DiskBudget = r.Memory, r.CPUs, r.Disk
		p, e := BuildPlan(r.Doc, lim)
		if e != nil {
			return nil, e
		}
		for _, s := range p.Services {
			if s.Name == r.Main {
				return p, nil
			}
		}
		return nil, badSpace("main is not a service of the document")
	}
	r.Main = "main"
	s := &ServicePlan{Name: "main", User: spaceUser, WorkingDir: spaceRoot, Init: true, StopTimeout: 2,
		EntrySet: true, Entrypoint: []string{"/bin/sh", "-c", idleScript}, CmdSet: true, Cmd: []string{},
		Env:    append([]string{"HOME=" + spaceRoot}, r.Env...),
		Memory: r.Memory, NanoCPUs: int64(r.CPUs * 1e9), Pids: 1024, NetworkMode: "none"}
	p := &Plan{Services: []*ServicePlan{s}}
	switch {
	case r.Image != "":
		ref, ok := ParseImageRef(r.Image)
		if !ok {
			return nil, refuse("image_name", "the image name is not a plain registry/name:tag or name@sha256:... reference")
		}
		if !contains(m.R.Lim.Registries, ref.Registry) {
			return nil, refuse("registry", "the image comes from a registry that this provider does not allow")
		}
		s.Ref = ref
	default:
		s.Ref = ImageRef{Registry: "local", Path: "image", Tag: "latest"} // replaced by an image ID before the start
	}
	if r.Packages {
		s.Env = append(append([]string{"HOME=" + spaceRoot}, packagesEnv()...), r.Env...)
	}
	if r.Private || r.Join != "" || r.Packages {
		s.NetworkMode, s.Networks = "", []string{"private"}
		p.Networks = []string{"private"}
	}
	return p, nil
}

// localImage finds the image of a snapshot or the provider's vm image.
func (m *Spaces) localImage(ctx context.Context, r *OpenRequest) (*ImageInfo, *Error) {
	if r.Snapshot != "" {
		id := snapshotIDRe.FindStringSubmatch(r.Snapshot)[1]
		imgs, err := m.R.Eng.ListImages(ctx, snapshotKey+"="+id)
		if err != nil {
			return nil, &Error{Code: "internal", Message: "the engine did not list the snapshots"}
		}
		for _, img := range imgs {
			// SECURITY: a pulled image can carry the same label; a snapshot has no repository (CWE-345).
			if isSnapshot(img) && img.Labels[snapshotKey+".kind"] == r.Kind {
				return &ImageInfo{ID: img.ID, Size: img.Size}, nil
			}
		}
		return nil, &Error{Code: "not_found", Message: "there is no such snapshot on this provider"}
	}
	m.mu.Lock()
	vm := m.vmImage
	m.mu.Unlock()
	if vm == nil {
		return nil, &Error{Code: "unavailable", Message: "this provider offers no virtual machines", Reason: "vm"}
	}
	return vm, nil
}

// isSnapshot reports whether an image was made here: it has no tag and no repository digest.
func isSnapshot(img LabelledImage) bool {
	for _, t := range append(append([]string{}, img.Tags...), img.Digests...) {
		if t != "" && !strings.HasPrefix(t, "<none>") {
			return false
		}
	}
	return true
}

// Open opens a space and returns its status. It blocks until the space runs.
func (m *Spaces) Open(ctx context.Context, r OpenRequest) (map[string]any, *Error) {
	plan, e := m.plan(&r)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, spaceOpenTimeout)
	defer cancel()
	now := m.Now()
	sp := &Space{ID: r.ID, State: "starting", Services: map[string]string{}, LastUse: now, Expires: now.Add(r.TTL),
		cancel: cancel, ops: make(chan struct{}, spaceOps), hc: map[string]*http.Client{},
		Meta: spaceMeta{Kind: r.Kind, Isolation: r.Isolation, Main: r.Main, Image: r.Image, Memory: r.Memory, CPUs: r.CPUs,
			Disk: r.Disk, Packages: r.Packages, Created: now.Unix(), Expires: now.Add(r.TTL).Unix(), IdleS: int(r.Idle / time.Second), Parent: r.Join}}
	// SECURITY: the place is taken under one lock with the check, so two requests cannot both get the last one
	// (CWE-367).
	m.mu.Lock()
	e = nil
	n, mem, disk, cpus := m.used()
	runtime, haveIso := m.runtimes[r.Isolation]
	parent := m.open[r.Join]
	switch {
	case !m.ready || m.closed:
		e = &Error{Code: "unavailable", Message: "spaces are not ready on this provider"}
	case m.open[r.ID] != nil:
		e = badSpace("the space exists already")
	case !haveIso:
		e = &Error{Code: "unavailable", Message: "this provider does not have that isolation", Reason: "isolation"}
	case r.Packages && m.Cfg.Packages == "":
		e = &Error{Code: "unavailable", Message: "this provider offers no package installs", Reason: "packages"}
	case r.Join != "" && (parent == nil || parent.Meta.Net == "" || parent.Meta.Packages || parent.State == "starting"):
		e = &Error{Code: "not_found", Message: "the space to join is not open or has no private network"}
	case n >= m.Cfg.Max || mem+r.Memory > m.Cfg.Memory || disk+r.Disk > m.Cfg.Disk || cpus+r.CPUs > m.Cfg.CPUs+1e-9:
		e = &Error{Code: "resource_exhausted", Message: "this provider has no room for the space right now"}
	default:
		if r.Join != "" {
			// A joined space never outlives the one whose network it uses.
			if parent.Expires.Before(sp.Expires) {
				sp.Expires, sp.Meta.Expires = parent.Expires, parent.Expires.Unix()
			}
		}
		m.open[r.ID] = sp
	}
	m.mu.Unlock()
	if e != nil {
		return nil, e
	}
	if e := m.start(ctx, sp, &r, plan, runtime, parent); e != nil {
		// SECURITY: clean-up runs in its own context, whatever ended the start (CWE-404, CWE-459).
		m.drop(sp)
		if ctx.Err() != nil && e.Code == "internal" {
			e = &Error{Code: "timeout", Message: "the space did not start in time or was closed"}
		}
		return nil, e
	}
	m.mu.Lock()
	sp.State, sp.LastUse, sp.cancel = "running", m.Now(), nil
	gone := m.open[r.ID] != sp
	m.mu.Unlock()
	if gone { // closed while it started
		m.drop(sp)
		return nil, &Error{Code: "not_found", Message: "the space was closed while it started"}
	}
	return m.Status(sp), nil
}

// start makes the space's objects. The caller removes them when it fails.
func (m *Spaces) start(ctx context.Context, sp *Space, r *OpenRequest, plan *Plan, runtime string, parent *Space) *Error {
	select {
	case m.opening <- struct{}{}:
		defer func() { <-m.opening }()
	case <-ctx.Done():
		return &Error{Code: "timeout", Message: "other spaces are still starting; try again"}
	}
	lim := m.R.Lim
	lim.KeepImages = true // a space may be opened again from the same image, and a snapshot needs its base
	rn := &Runner{Eng: m.R.Eng, Lim: lim, Logf: m.R.Logf}
	t := &test{r: rn, req: Request{ID: sp.ID}, plan: plan, label: SpaceKey + "=" + sp.ID, prefix: spacePrefix,
		labels: map[string]string{SpaceKey: sp.ID}, nets: map[string]string{}, vols: map[string]string{},
		ids: map[string]string{}, images: map[string]*ImageInfo{}, tty: map[string]bool{}, diskOver: make(chan struct{})}
	if r.Image == "" && r.Kind != "compose" {
		img, e := m.localImage(ctx, r)
		if e != nil {
			return e
		}
		s := plan.Services[0]
		t.images[s.Ref.String()+"|"+s.Platform] = img
	} else if e := t.pullAll(ctx); e != nil {
		return e
	}
	if parent == nil {
		if e := t.makeNetworks(ctx); e != nil {
			return e
		}
		if len(plan.Networks) > 0 {
			for _, s := range plan.Services {
				if s.Name == r.Main && len(s.Networks) > 0 {
					sp.Meta.Net = t.objName(s.Networks[0])
				}
			}
		}
	}
	if r.Packages {
		// SECURITY: makeNetworks has just checked that this network has no way out of its own (NIST SC-7).
		proxy, ok := m.packagesProxy(ctx)
		if !ok {
			return &Error{Code: "unavailable", Message: "this provider's package proxy is not running", Reason: "packages"}
		}
		if err := m.R.Eng.ConnectNetwork(ctx, t.nets["private"], proxy, []string{packagesAlias}); err != nil {
			return &Error{Code: "start_failed", Message: "the engine could not connect the package proxy", Reason: "network"}
		}
	}
	if e := t.makeVolumes(ctx); e != nil {
		return e
	}
	meta, err := json.Marshal(sp.Meta)
	if err != nil {
		return &Error{Code: "internal", Message: "the space's record could not be written"}
	}
	t.labels[spaceMetaKey] = string(meta)
	t.adjust = func(s *ServicePlan, host map[string]any) {
		if runtime != "" {
			host["Runtime"] = runtime
		}
		if s.Name != r.Main {
			return
		}
		mounts, _ := host["Mounts"].([]map[string]any)
		for _, d := range r.Data {
			// SECURITY: only volumes the provider listed, read-only, and never filled from the image.
			mounts = append(mounts, map[string]any{"Type": "volume", "Source": m.Cfg.Data[d], "Target": "/data/" + d,
				"ReadOnly": true, "VolumeOptions": map[string]any{"NoCopy": true}})
		}
		host["Mounts"] = mounts
	}
	if runtime != "" && len(plan.Networks) > 0 {
		// The runtime does not see the engine's name service (space_names.go).
		t.adjustNet = func(host map[string]any, nets []string) error {
			known, err := m.knownHosts(ctx, nets)
			host["ExtraHosts"] = known
			return err
		}
		if !r.Packages { // SECURITY: nothing is ever written into the proxy's container
			t.started = func(id string, nets []string) error { return m.introduce(ctx, sp, id, nets, runtime) }
		}
	}
	if runtime != "" {
		t.created = func(s *ServicePlan, id string) {
			if s.Name == r.Main {
				// A main service with a read-only root takes no file: the space works, its previews do not.
				if err := m.putRelay(ctx, id); err != nil {
					m.R.Logf("spaces: %s has no web preview: its main container took no program", spacePrefix+sp.ID[:12])
				}
			}
		}
	}
	if r.Kind == "compose" {
		if outcome, reason := t.startAll(ctx); outcome != "" {
			return &Error{Code: "start_failed", Message: "a service of the stack did not start", Reason: spaceWord(reason)}
		}
	} else if e := m.startOne(ctx, t, r, sp, parent); e != nil {
		return e
	}
	t.mu.Lock()
	for k, v := range t.ids {
		sp.Services[k] = v
	}
	t.mu.Unlock()
	return nil
}

// spaceWord keeps only the kind of a start failure: the runner's sentences name services of the document.
func spaceWord(reason string) string {
	if strings.Contains(reason, "dependency") {
		return "depends_on"
	}
	return "start"
}

// startOne creates and starts the single container of the kinds container and vm.
func (m *Spaces) startOne(ctx context.Context, t *test, r *OpenRequest, sp, parent *Space) *Error {
	s := t.plan.Services[0]
	var nets []string // engine names
	body := t.containerBody(s, t.images[s.Ref.String()+"|"+s.Platform])
	if s.NetworkMode == "" {
		aliases := []string{"space-" + sp.ID[:8]}
		if r.Name != "" {
			aliases = append(aliases, r.Name)
		}
		net := sp.Meta.Net
		if parent != nil {
			net = parent.Meta.Net
		}
		body["HostConfig"].(map[string]any)["NetworkMode"] = net
		body["NetworkingConfig"] = map[string]any{"EndpointsConfig": map[string]any{net: map[string]any{"Aliases": aliases}}}
		nets = []string{net}
	}
	if e := t.beforeCreate(body, nets); e != nil {
		return e
	}
	id, err := m.R.Eng.CreateContainer(ctx, t.objName(s.Name), "", body)
	if err != nil {
		return &Error{Code: "start_failed", Message: "the engine could not create the space", Reason: "create"}
	}
	t.ids[s.Name] = id
	if r.Snapshot == "" {
		// /workspace belongs to the space's user. A snapshot already has it, with the owner's files.
		if err := m.R.Eng.MakeDirs(ctx, id, spaceUID, spaceRoot); err != nil {
			return &Error{Code: "start_failed", Message: "the engine could not prepare /workspace", Reason: "create"}
		}
	}
	if t.created != nil {
		t.created(s, id)
	}
	if err := m.R.Eng.StartContainer(ctx, id); err != nil {
		return &Error{Code: "start_failed", Message: "the space did not start: its image needs /bin/sh", Reason: "no_shell"}
	}
	return t.afterStart(id, nets)
}

// drop removes a space and everything of it, joined spaces included.
func (m *Spaces) drop(sp *Space) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	m.mu.Lock()
	delete(m.open, sp.ID)
	stop := sp.cancel
	var joined []*Space
	for _, s := range m.open {
		if s.Meta.Parent == sp.ID {
			joined = append(joined, s)
		}
	}
	m.mu.Unlock()
	if stop != nil {
		stop()
	}
	ok := true
	for _, s := range joined {
		ok = m.drop(s) && ok
	}
	return m.removeObjects(ctx, sp.ID) && ok
}

// Status is what the owner sees of a space.
func (m *Spaces) Status(sp *Space) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(sp.Services))
	for n := range sp.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	out := map[string]any{"space_id": "sp_" + sp.ID, "kind": sp.Meta.Kind, "state": sp.State, "isolation": sp.Meta.Isolation,
		"main": sp.Meta.Main, "services": names, "memory_mb": sp.Meta.Memory >> 20, "cpus": sp.Meta.CPUs,
		"disk_mb": sp.Meta.Disk >> 20, "disk_used_bytes": sp.disk, "expires_at": sp.Expires.Unix(),
		"idle_s": sp.Meta.IdleS, "created_at": sp.Meta.Created, "network": "none"}
	if sp.Meta.Net != "" || sp.Meta.Parent != "" {
		out["network"] = "private"
	}
	if sp.Meta.Packages {
		out["network"] = "packages"
	}
	return out
}

// freeze pauses or resumes every container of a space.
func (m *Spaces) freeze(ctx context.Context, sp *Space, on bool) *Error {
	sp.stateMu.Lock()
	defer sp.stateMu.Unlock()
	want := "running"
	if on {
		want = "paused"
	}
	m.mu.Lock()
	state := sp.State
	ids := make([]string, 0, len(sp.Services))
	for _, id := range sp.Services {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	if state == want || state == "starting" {
		return nil
	}
	bad := false
	for _, id := range ids {
		info, err := m.R.Eng.InspectContainer(ctx, id, false)
		if err != nil {
			bad = true
			continue
		}
		switch {
		case on && info.State.Status == "running":
			err = m.R.Eng.PauseContainer(ctx, id)
		case !on && info.State.Status == "paused":
			err = m.R.Eng.UnpauseContainer(ctx, id)
		}
		bad = bad || err != nil
	}
	if bad {
		return &Error{Code: "internal", Message: "the engine could not change the state of the space"}
	}
	m.mu.Lock()
	sp.State = want
	if !on {
		sp.LastUse = m.Now()
	}
	m.mu.Unlock()
	return nil
}

// freezeAll pauses every space; the broker calls it when it stops, so nothing runs that nobody watches.
func (m *Spaces) freezeAll() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	m.mu.Lock()
	m.closed = true
	all := make([]*Space, 0, len(m.open))
	for _, s := range m.open {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		if s.State == "starting" {
			m.drop(s)
			continue
		}
		_ = m.freeze(ctx, s, true)
	}
}

// watch ends spaces whose time is up, freezes the ones nobody uses, and holds each to its disk budget.
//
// SECURITY: a container's own layer has no size limit on most engines; measuring it bounds what a space can write to
// its budget plus what it writes between two rounds (CWE-400, a documented risk).
func (m *Spaces) watch(ctx context.Context) {
	now := m.Now()
	_, pkg := m.packagesProxy(ctx)
	m.mu.Lock()
	m.pkgOK = pkg
	m.mu.Unlock()
	m.mu.Lock()
	all := make([]*Space, 0, len(m.open))
	for _, s := range m.open {
		if s.State != "starting" {
			all = append(all, s)
		}
	}
	m.mu.Unlock()
	for _, s := range all {
		m.mu.Lock()
		over := !now.Before(s.Expires)
		idle := s.State == "running" && s.busy == 0 && now.Sub(s.LastUse) > time.Duration(s.Meta.IdleS)*time.Second
		// Measuring a big layer costs the provider's disk; a slow measurement is repeated less often (at most 5 % of
		// the time).
		measure := s.State == "running" && now.Sub(s.diskAt) >= 20*s.diskTook
		m.mu.Unlock()
		switch {
		case over:
			m.R.Logf("spaces: sp_%s is over", s.ID)
			m.drop(s)
			continue
		case idle:
			_ = m.freeze(ctx, s, true)
			continue
		case !measure:
			continue
		}
		if !m.keepAlive(ctx, s) {
			m.R.Logf("spaces: sp_%s ended by itself and could not be started again", s.ID)
			m.drop(s)
			continue
		}
		start := time.Now()
		used, err := m.measure(ctx, s)
		if err != nil {
			continue
		}
		m.mu.Lock()
		s.disk, s.diskAt, s.diskTook = used, now, time.Since(start)
		m.mu.Unlock()
		if used > s.Meta.Disk {
			m.R.Logf("spaces: sp_%s wrote more than its disk budget and was closed", s.ID)
			m.drop(s)
		}
	}
	m.pruneSnapshots(ctx, now)
}

// keepAlive starts the container of a container or vm space again when it ended by itself: under gVisor a command that
// takes all memory or processes ends the whole sandbox, not only itself. The files are kept. It returns false when the
// space cannot go on; a compose space may end on its own (its logs stay readable until it is closed).
func (m *Spaces) keepAlive(ctx context.Context, s *Space) bool {
	if s.Meta.Kind == "compose" {
		return true
	}
	id := s.Services[s.Meta.Main]
	info, err := m.R.Eng.InspectContainer(ctx, id, false)
	if err != nil || info.State.Status != "exited" {
		return true // an engine that does not answer is no reason to delete somebody's files
	}
	m.R.Logf("spaces: sp_%s ended by itself; starting it again", s.ID)
	if m.R.Eng.StartContainer(ctx, id) != nil {
		return false
	}
	net, runtime := s.Meta.Net, m.runtimeOf(s.Meta.Isolation)
	if s.Meta.Parent != "" {
		if p := m.get(s.Meta.Parent); p != nil {
			net = p.Meta.Net
		}
	}
	if net == "" || runtime == "" {
		return true
	}
	// The engine wrote a new hosts file: exchange the names again.
	known, err := m.knownHosts(ctx, []string{net})
	if err == nil && len(known) > 0 {
		err = m.addHosts(ctx, s, id, known, runtime)
	}
	if err == nil {
		err = m.introduce(ctx, s, id, []string{net}, runtime)
	}
	if err != nil {
		m.R.Logf("spaces: sp_%s does not know its neighbours' names", s.ID)
	}
	return true
}

// measure returns the bytes that the containers of s wrote to their own layers.
func (m *Spaces) measure(ctx context.Context, s *Space) (int64, error) {
	m.mu.Lock()
	ids := make([]string, 0, len(s.Services))
	for _, id := range s.Services {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	var sum int64
	for _, id := range ids {
		info, err := m.R.Eng.InspectContainer(ctx, id, true)
		if err != nil {
			return 0, err
		}
		sum += info.SizeRw
	}
	return sum, nil
}

// snapshots lists the broker's snapshot images, oldest first.
func (m *Spaces) snapshots(ctx context.Context) ([]LabelledImage, error) {
	imgs, err := m.R.Eng.ListImages(ctx, snapshotKey)
	if err != nil {
		return nil, err
	}
	out := imgs[:0]
	for _, img := range imgs {
		if isSnapshot(img) && snapshotIDRe.MatchString("snap_"+img.Labels[snapshotKey]) {
			out = append(out, img)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	return out, nil
}

// pruneSnapshots removes snapshots older than the provider keeps them.
func (m *Spaces) pruneSnapshots(ctx context.Context, now time.Time) {
	imgs, err := m.snapshots(ctx)
	if err != nil {
		return
	}
	for _, img := range imgs {
		if now.Sub(time.Unix(img.Created, 0)) > m.Cfg.SnapshotTTL {
			_ = m.R.Eng.RemoveImage(ctx, img.ID)
		}
	}
}

// RemoveAll removes every space and snapshot on the engine (p2pcompose --remove-spaces).
func (m *Spaces) RemoveAll(ctx context.Context) error {
	list, err := m.R.Eng.ListContainersFull(ctx, SpaceKey)
	if err != nil {
		return err
	}
	ok := true
	for _, c := range list {
		if id, isOurs := ours(c); isOurs {
			ok = m.removeObjects(ctx, id) && ok
		}
	}
	nets, err := m.R.Eng.ListNetworksFull(ctx, SpaceKey)
	if err != nil {
		return err
	}
	for _, n := range nets {
		if strings.HasPrefix(n.Name, spacePrefix) {
			ok = m.removeNetwork(ctx, n.ID) == nil && ok
		}
	}
	imgs, err := m.snapshots(ctx)
	if err != nil {
		return err
	}
	for _, img := range imgs {
		ok = m.R.Eng.RemoveImage(ctx, img.ID) == nil && ok
	}
	if !ok {
		return errors.New("some objects of spaces could not be removed")
	}
	return nil
}
