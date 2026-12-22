package node

// bench_host_cards.go — NBS-45 node half: send the owner's own benchmark scores for models this node serves, so a
// gateway can route by a minimum score (docs/features/minimum-score-routing.md). Config `bench_host_cards` maps a
// served model tag to a bundle file made by `p2pbench host-card` or `p2pbench own` (sharepkg/hostbundle.go). Sent as
//
//	bench_hosts = [{"model","card","results":[...],"proof"}]
//
// Opt-in: without the setting nothing is read or sent. A file may be missing at start (nothing is scored yet) and is
// read again when it changes, so a new score reaches the gateway without a restart.
//
// Inputs / trust boundary: owner-chosen files (treated as untrusted content). Outputs: capabilities to the gateway.
//
// Security: a bundle is sent only after it verifies for this node's own id and the configured tag (CWE-347, CWE-345),
// only for tags the node reports anyway (CWE-200), at most 8 files and 1 MiB together (CWE-400). A file that turns bad
// is not sent, and only a fixed reason word is logged (CWE-532, CWE-117). An expired card is left out. The gateway
// checks everything again and decides alone what a score is worth. Dependencies: Go standard library, sharepkg.

import (
	"io"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	benchCardsMax     = 8
	benchCardsRecheck = time.Minute // how often the heartbeat loop looks for changed files
)

// benchCardFile is one configured file and what was last read from it.
type benchCardFile struct {
	tag, path string
	size      int64
	mod       time.Time
	bundle    *sharepkg.HostBundle // nil = none, or not valid
	expires   int64
	bytes     int
}

// BenchHostCards holds the configured files (nil = off).
type BenchHostCards struct {
	peerID string
	mu     sync.Mutex
	files  []*benchCardFile
	last   time.Time
}

// NewBenchHostCards checks the setting and reads the files once.
//
// Parameters: cards maps served model tags to bundle paths; peerID is this node's id. Returns nil, nil when none are
// configured, and an error for a bad tag, an empty path or too many entries (fail closed at start, NIST CM-6).
func NewBenchHostCards(cards map[string]string, peerID string) (*BenchHostCards, error) {
	if len(cards) == 0 {
		return nil, nil
	}
	if len(cards) > benchCardsMax {
		return nil, cfgErr("bench_host_cards lists more than %d files", benchCardsMax)
	}
	c := &BenchHostCards{peerID: peerID}
	for tag, path := range cards {
		if !parityModelRe.MatchString(tag) || path == "" { // SECURITY: allow-listed tag (CWE-117)
			return nil, cfgErr("bench_host_cards: bad model tag or empty path")
		}
		c.files = append(c.files, &benchCardFile{tag: tag, path: path})
	}
	sort.Slice(c.files, func(i, j int) bool { return c.files[i].tag < c.files[j].tag })
	c.refresh(time.Now())
	return c, nil
}

// refresh reads files that changed since the last look and reports whether anything to send changed. It looks at most
// once per benchCardsRecheck. nil-safe.
func (c *BenchHostCards) refresh(now time.Time) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.last.IsZero() && now.Sub(c.last) < benchCardsRecheck {
		return false
	}
	c.last = now
	changed := false
	for _, f := range c.files {
		st, err := os.Stat(f.path)
		if err != nil || !st.Mode().IsRegular() { // SECURITY: never block on a pipe or device (CWE-400)
			changed = changed || f.bundle != nil
			f.bundle, f.size, f.mod = nil, 0, time.Time{}
			continue
		}
		if st.Size() == f.size && st.ModTime().Equal(f.mod) {
			continue
		}
		had := f.bundle != nil
		f.size, f.mod = st.Size(), st.ModTime()
		if why := f.read(c.peerID); why != "" {
			f.bundle = nil
			log.Printf("bench_host_cards: a file for model %s is not used (%s)", f.tag, why)
		}
		changed = changed || had || f.bundle != nil
	}
	return changed
}

// read loads and verifies one file; it returns "" or a fixed reason word.
func (f *benchCardFile) read(peerID string) string {
	fh, err := os.Open(f.path) // SECURITY: owner-chosen path from the config file, read only
	if err != nil {
		return "unreadable"
	}
	defer fh.Close()
	raw, err := io.ReadAll(io.LimitReader(fh, 2*sharepkg.MaxHostBundleBytes+1))
	if err != nil {
		return "unreadable"
	}
	h, err := sharepkg.ParseHostBundle(raw)
	if err != nil {
		return err.Error()
	}
	if h.Model != f.tag {
		return "other_model"
	}
	card, _, err := h.Verify(peerID, sharepkg.Policy{})
	if err != nil {
		return err.Error()
	}
	f.bundle, f.expires, f.bytes = h, card.ExpiresAt, len(raw)
	return ""
}

// wire returns the bench_hosts list for the tags in served, or nil when there is nothing to send.
func (c *BenchHostCards) wire(served []string, now time.Time) []map[string]any {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var list []map[string]any
	total := 0
	for _, f := range c.files {
		// SECURITY: the gateway drops an oversized list whole, so stop below its cap (CWE-770).
		if f.bundle == nil || f.expires <= now.Unix() || !contains(served, f.tag) || total+f.bytes > sharepkg.MaxHostBundleBytes {
			continue
		}
		total += f.bytes
		list = append(list, map[string]any{"model": f.tag, "card": f.bundle.Card, "results": f.bundle.Results, "proof": f.bundle.Proof})
	}
	return list
}

// refreshBenchCards re-sends the capabilities when a bundle file changed (heartbeat loop, best effort: on a failed
// send the files are looked at again on the next check).
func (n *Node) refreshBenchCards() {
	if n.benchCards == nil || !n.benchCards.refresh(time.Now()) {
		return
	}
	if _, err := n.authed("/v1/node/capabilities", n.Capabilities()); err != nil {
		n.benchCards.forget()
	}
}

// forget makes the next refresh report every file as changed.
func (c *BenchHostCards) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range c.files {
		f.size, f.mod = -1, time.Time{}
	}
}
