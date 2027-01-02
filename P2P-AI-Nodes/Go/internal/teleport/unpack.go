package teleport

// unpack.go -- turning a pack into a new checkout on the receiving machine.
//
// Purpose: Accept reads the beginning of a pack and decides whether it may come in at all. Unpack takes the rest, builds
// the checkout in a private folder next to its final place, compares the result with the manifest and only then gives it
// its name. On any error the private folder is removed and nothing else was touched.
//
// Inputs / trust boundaries: the pack is untrusted even when it comes from a member of the fleet: a stolen or infected
// machine is still a member until somebody removes it. What such a machine can reach is one new folder with files in it.
// Outputs: the new folder, a log entry, a signed receipt.
//
// Security controls: CWE-345 / CWE-863 (both devices must be members now; checked again right before the folder becomes
// visible), CWE-294 (log.go), CWE-22 / CWE-59 (CheckPath, no links in the tree, writes through os.Root, O_EXCL), CWE-73
// (new folder only), CWE-829 (nothing of the pack is run: no hooks, no filters, no settings from the pack), CWE-354 (every
// part against its SHA-256, the finished checkout against the manifest), CWE-400 / CWE-409 / CWE-770 (sizes before
// anything is written out), CWE-459 (cleanup, also of what a killed run left).
//
// Dependencies: Go standard library; internal/fleet; git (git.go).

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// Receiver is what the receiving person decided: which device this is, whose packs it takes and where they go.
type Receiver struct {
	Key      ed25519.PrivateKey
	Fleet    *fleet.Keeper // this machine's own verified copy of the fleet log
	Log      *Log
	Into     string   // existing folder; every workspace becomes a new folder in it
	Name     string   // name of the new folder; "" takes the one in the pack
	Clones   []string // checkouts or clones on this machine that may already hold a part of the history
	MaxBytes int64
	Now      func() time.Time
}

// Members checks that both devices belong to the fleet in k now, and returns the fleet's id and the other device's label.
// With other == "" it only checks this device.
//
// Security: CWE-863; the log is read and verified again for every answer, so a removal counts from the moment this
// machine knows of it.
func Members(k *fleet.Keeper, now time.Time, self, other string) (fleetID, label string, err error) {
	l, err := k.Load(now)
	if err != nil {
		return "", "", refuse(RefusedFailed, "the fleet log cannot be used: %s", err.Error())
	}
	st := l.State()
	at := func(device string) int {
		return slices.IndexFunc(st.Members, func(m fleet.Member) bool { return m.Device == device })
	}
	switch i := at(other); {
	case st.FleetID == "" || at(self) < 0:
		return "", "", refuse(RefusedSelf, "this device is not a member of the fleet in the fleet log")
	case other == "":
		return st.FleetID, "", nil
	case l.IsRemoved(other):
		return "", "", refuse(RefusedRemoved, "the other device was removed from this fleet")
	case i < 0:
		return "", "", refuse(RefusedNotMember, "the other device is not a member of this fleet")
	default:
		return st.FleetID, st.Members[i].Label, nil
	}
}

func deviceHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

// Incoming is a pack that may come in.
type Incoming struct {
	Head
	Label string // the sender's label in the fleet log

	r     *Receiver
	clone string // the clone that has the commits the pack builds on
	whole bool   // nothing may follow the pack (a file)
}

// Accept reads the beginning of a pack from src. peer is the device key the connection proved, or "" for a file.
//
// Security: everything that can be known without the content is decided here, so a pack that is not welcome costs this
// machine a few kilobytes: signature, membership, receiver, fleet, dates, sizes, names, whether it was used before,
// whether the folder is free and whether the history it builds on is here.
func (r *Receiver) Accept(ctx context.Context, src io.Reader, peer string) (*Incoming, error) {
	now := r.Now()
	h, err := ReadHead(src, now, r.MaxBytes)
	if err != nil {
		return nil, err
	}
	m, in := &h.Manifest, &Incoming{Head: *h, r: r, whole: peer == ""}
	if peer != "" && peer != m.From { // SECURITY: a member cannot hand in a pack another member signed (CWE-345)
		return nil, refuse(RefusedForged, "the pack was made by another device than the one that sends it")
	}
	fleetID, label, err := Members(r.Fleet, now, deviceHex(r.Key), m.From)
	switch {
	case err != nil:
		return nil, err
	case m.To != deviceHex(r.Key):
		return nil, refuse(RefusedNotForMe, "the pack was made for another device")
	case m.FleetID != fleetID:
		return nil, refuse(RefusedOtherFleet, "the pack was made in another fleet")
	}
	in.Label = label
	rs, err := r.Log.Records()
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(rs, func(o Record) bool { return o.PackID == m.PackID && o.Way == WayIn }) {
		return nil, refuse(RefusedReplay, "this pack was used before; a pack is unpacked once. Make a new one")
	}
	if st, err := os.Stat(r.Into); err != nil || !st.IsDir() {
		return nil, refuse(RefusedFailed, "the folder for arriving workspaces does not exist")
	}
	if r.Name != "" {
		if err := checkName(r.Name); err != nil {
			return nil, err
		}
		if _, err := os.Lstat(filepath.Join(r.Into, r.Name)); err == nil {
			return nil, refuse(RefusedExists, "%s is there already", r.Name)
		}
	}
	if err := checkName(m.Repo); err != nil {
		return nil, err
	}
	if len(m.Base) > 0 {
		if in.clone, err = r.cloneWith(ctx, m.Base); err != nil {
			return nil, err
		}
	}
	return in, nil
}

// checkName checks the name of a new folder. Names of this package's own temporary folders are not for workspaces.
func checkName(n string) error {
	if strings.HasPrefix(strings.ToLower(n), tempPrefix) {
		return refuse(RefusedBadName, "a workspace cannot be called %s...", tempPrefix)
	}
	return checkComponent(n)
}

// withClone runs f with git for one of the person's clones.
func (r *Receiver) withClone(ctx context.Context, dir string, f func(g *git) error) error {
	private, done, err := privateFolder(os.TempDir())
	if err != nil {
		return err
	}
	defer done()
	if dir, err = filepath.Abs(dir); err != nil {
		return refuse(RefusedFailed, "a clone cannot be found")
	}
	g, err := newGit(ctx, dir, private)
	if err != nil {
		return err
	}
	return f(g)
}

// Have lists the newest commits of the person's clones, which a sender may build on. A clone that cannot be read is
// skipped: it only means that more has to travel.
func (r *Receiver) Have(ctx context.Context) []string {
	have := []string{}
	for _, c := range r.Clones {
		_ = r.withClone(ctx, c, func(g *git) error {
			out, err := g.out(ctx, "for-each-ref", "--format=%(objectname)", "--sort=-committerdate", "--count="+strconv.Itoa(maxHave), "refs/heads", "refs/remotes")
			for _, id := range strings.Fields(string(out)) {
				if isHex(id, 40) && !slices.Contains(have, id) && len(have) < maxHave {
					have = append(have, id)
				}
			}
			return err
		})
	}
	return have
}

// cloneWith finds a clone that has every one of ids as a commit.
func (r *Receiver) cloneWith(ctx context.Context, ids []string) (string, error) {
	for _, c := range r.Clones {
		if r.withClone(ctx, c, func(g *git) error {
			out, err := g.outIn(ctx, strings.NewReader(strings.Join(ids, "\n")+"\n"), "cat-file", "--batch-check=%(objecttype)")
			if err == nil && strings.TrimSpace(strings.ReplaceAll(string(out), "commit\n", "")) != "" {
				err = refuse(RefusedBaseMissing, "")
			}
			return err
		}) == nil {
			return c, nil
		}
	}
	return "", refuse(RefusedBaseMissing, "the pack builds on commits that no clone named here has: name one with --teleport-clone, or make a pack with the whole history")
}

// Arrived is a finished workspace.
type Arrived struct {
	Folder  string // absolute path
	Receipt Receipt
}

// Unpack reads the rest of the pack and makes the workspace.
//
// Errors: a refusal; the target folder is then as it was before. Security: see the file header.
func (in *Incoming) Unpack(ctx context.Context, src io.Reader) (_ *Arrived, err error) {
	defer func() { err = stoppedInstead(ctx, err) }()
	r, m := in.r, &in.Manifest
	into, err := filepath.Abs(r.Into)
	if err != nil {
		return nil, refuse(RefusedFailed, "the folder for arriving workspaces cannot be found")
	}
	work, done, err := privateFolder(into) // on the same disk as the final place, so that a rename makes it visible
	if err != nil {
		return nil, err
	}
	defer done()
	if err := in.takeParts(src, work); err != nil {
		return nil, err
	}
	repo, private := filepath.Join(work, "repo"), filepath.Join(work, "private")
	if os.Mkdir(repo, 0o755) != nil || os.Mkdir(private, 0o700) != nil { // #nosec G301 -- a checkout has the usual rights; it lies in a 0700 folder until it is done
		return nil, refuse(RefusedFailed, "cannot write to the folder for arriving workspaces")
	}
	g, err := newGit(ctx, repo, private)
	if err != nil {
		return nil, err
	}
	if err := in.history(ctx, g, filepath.Join(work, "bundle")); err != nil {
		return nil, err
	}
	if err := in.checkout(ctx, g, repo, filepath.Join(work, "files")); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, refuse(RefusedFailed, "stopped")
	}

	// SECURITY: a device may have been removed while its pack was on the way (CWE-367, CWE-863).
	now := r.Now()
	if _, _, err := Members(r.Fleet, now, m.To, m.From); err != nil {
		return nil, err
	}
	// SECURITY: the id is entered first, so two programs with the same pack cannot both go on (CWE-294, CWE-362).
	if err := r.Log.add(Record{PackID: m.PackID, Way: WayIn, State: StateUnpacking, Peer: m.From, Folder: into, Branch: m.Branch,
		Head: m.Head, Digest: in.Digest, Made: m.Created, Expires: m.Expires}, now); err != nil {
		return nil, err
	}
	names := []string{r.Name}
	if r.Name == "" {
		names = []string{m.Repo, m.Repo + "-" + m.PackID[:8]}
	}
	for _, n := range names {
		folder := filepath.Join(into, n)
		err = publish(repo, folder)
		if Word(err) == RefusedExists {
			continue
		}
		if err != nil {
			break
		}
		a := &Arrived{Folder: folder, Receipt: signReceipt(r.Key, m, in.Digest, n, now)}
		if err := r.Log.edit(m.PackID, WayIn, func(rec *Record) { rec.State, rec.Folder, rec.Receipt = StateUnpacked, folder, &a.Receipt }); err != nil {
			return a, nil // the workspace is there and the pack id is entered; only the copy of the receipt is missing
		}
		return a, nil
	}
	_ = r.Log.drop(m.PackID, WayIn) // nothing became visible, so the pack may be tried again
	return nil, err
}

// takeParts copies the bundle and the files into work, each checked against its size and SHA-256. The files get numbers for
// names: nothing in the pack chooses a path here.
func (in *Incoming) takeParts(src io.Reader, work string) error {
	part := func(name string, b Blob) error {
		f, err := os.OpenFile(filepath.Join(work, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return refuse(RefusedFailed, "cannot write to the folder for arriving workspaces")
		}
		defer f.Close()
		sum, disk := sha256.New(), &diskWriter{w: f}
		n, err := io.Copy(io.MultiWriter(disk, sum), io.LimitReader(src, b.Size))
		switch {
		case disk.failed || (err == nil && f.Close() != nil):
			return refuse(RefusedFailed, "cannot write to the folder for arriving workspaces: is the disk full?")
		case err != nil || n != b.Size:
			return refuse(RefusedCut, "the pack ends before its end")
		case hex.EncodeToString(sum.Sum(nil)) != b.SHA256:
			return refuse(RefusedForged, "a part of the pack is not what its description says: it was changed or damaged")
		}
		return nil
	}
	if err := part("bundle", in.Manifest.Bundle); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(work, "files"), 0o700); err != nil {
		return refuse(RefusedFailed, "cannot write to the folder for arriving workspaces")
	}
	for i, f := range in.Manifest.Files {
		if f.State != StateDeleted {
			if err := part(filepath.Join("files", strconv.Itoa(i)), Blob{Size: f.Size, SHA256: f.SHA256}); err != nil {
				return err
			}
		}
	}
	if in.whole {
		if n, err := src.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
			return refuse(RefusedCut, "the pack goes on after its end")
		}
	}
	return nil
}

// diskWriter tells a full disk from a broken source.
type diskWriter struct {
	w      io.Writer
	failed bool
}

func (d *diskWriter) Write(p []byte) (int, error) {
	n, err := d.w.Write(p)
	d.failed = d.failed || err != nil
	return n, err
}

// broken classifies resource-limit refusals separately from malformed packs.
func broken(err error) error {
	var g *gitError
	switch {
	case !errors.As(err, &g):
		return err
	case g.memory || strings.Contains(strings.ToLower(g.Detail), "object size too large for this platform"):
		return refuse(RefusedTooLarge, "the history in the pack holds more objects, or a larger one, than this machine takes in")
	}
	return refuse(RefusedBundle, "the history in the pack is damaged or not complete: %s", g.Detail)
}

// history makes the new repository and brings in the commits: first what the pack builds on, from the person's own clone,
// then the bundle.
//
// Security: the bundle never reaches a command that knows refs. Its text is read here (bundleHeader: one ref, and the
// commits the signed manifest names), and only the objects go to "index-pack --strict", which checks every object and
// writes no ref, no setting and no file of the workspace (CWE-354, CWE-829).
func (in *Incoming) history(ctx context.Context, g *git, bundle string) error {
	m := &in.Manifest
	// The kind of ids is named: a pack holds SHA-1 ids (look refuses others), and what git takes by itself may change.
	if err := g.run(ctx, nil, io.Discard, "init", "--quiet", "--object-format=sha1", "--template="+filepath.Join(g.private, "template"), "--initial-branch="+m.Branch); err != nil {
		return err
	}
	if len(m.Base) > 0 {
		if err := in.r.withClone(ctx, in.clone, func(c *git) error {
			pr, pw := io.Pipe()
			sent := make(chan error, 1)
			go func() {
				err := c.run(ctx, strings.NewReader(strings.Join(m.Base, "\n")+"\n"), pw, "pack-objects", "--revs", "--stdout", "--quiet", "--delta-base-offset")
				_ = pw.CloseWithError(err)
				sent <- err
			}()
			err := g.run(ctx, pr, io.Discard, "index-pack", "--stdin")
			_ = pr.CloseWithError(io.ErrClosedPipe)
			if serr := <-sent; err == nil {
				err = serr
			}
			return err
		}); err != nil {
			return refuse(RefusedBaseMissing, "the history the pack builds on cannot be read from the clone: %s", err.Error())
		}
	}
	if m.Commits > 0 {
		f, err := os.Open(bundle)
		if err != nil {
			return refuse(RefusedFailed, "cannot read the bundle")
		}
		defer f.Close()
		br := bufio.NewReader(f)
		head, base, err := bundleHeader(br)
		if err != nil {
			return err
		}
		if head != m.Head || !slices.Equal(base, m.Base) {
			return refuse(RefusedBundle, "the bundle holds another history than the description of the pack")
		}
		// git gets the file itself, right behind the header, not a pipe: only then does it say no to bytes after the objects.
		at, err := f.Seek(0, io.SeekCurrent)
		if err == nil {
			_, err = f.Seek(at-int64(br.Buffered()), io.SeekStart)
		}
		if err != nil {
			return refuse(RefusedFailed, "cannot read the bundle")
		}
		// SECURITY: the memory of this one command is bounded: at most maxGitAlloc at once, in at most four threads (CWE-409).
		tight := *g
		tight.bounded = true
		if err := tight.run(ctx, f, io.Discard, "index-pack", "--stdin", "--fix-thin", "--strict", "--threads=4", "--max-input-size="+strconv.FormatInt(m.Bundle.Size, 10)); err != nil {
			return broken(err)
		}
	}
	// SECURITY: every object the branch needs is here and whole, and the number of commits is the one that was signed.
	if kind, err := g.line(ctx, "cat-file", "-t", m.Head); err != nil || kind != "commit" {
		return refuse(RefusedBundle, "the bundle does not hold the commit the pack is about")
	}
	if err := g.run(ctx, nil, io.Discard, "rev-list", "--objects", "--quiet", m.Head); err != nil {
		return broken(err)
	}
	if n, err := g.number(ctx, append([]string{"rev-list", "--count"}, without([]string{m.Head}, m.Base)...)...); err != nil {
		return broken(err)
	} else if n != m.Commits {
		return refuse(RefusedBundle, "the bundle has another number of commits than the description of the pack")
	}
	return g.run(ctx, nil, io.Discard, "update-ref", "-m", "teleport: "+m.PackID[:8], "refs/heads/"+m.Branch, m.Head)
}

// checkout writes the committed files, then the uncommitted changes, and compares the whole with the manifest.
//
// Security: the committed names and types are checked before git writes one of them (readTree); the changes are written
// here, through os.Root, never by git and never as a patch.
func (in *Incoming) checkout(ctx context.Context, g *git, repo, files string) error {
	m := &in.Manifest
	tree, err := readTree(ctx, g, m.Head)
	if err != nil {
		return err
	}
	t, err := describeTree(ctx, g, tree)
	if err != nil {
		return err
	}
	if t != m.Tree {
		return refuse(RefusedMismatch, "the committed files are not the ones the pack describes")
	}
	if err := g.run(ctx, nil, io.Discard, "read-tree", "-m", "-u", "HEAD"); err != nil {
		return err
	}
	if err := in.apply(repo, files, tree); err != nil {
		return err
	}
	also, added := make([]string, len(m.Files)), []string{}
	for i, f := range m.Files {
		also[i] = f.Path
		if f.Added {
			added = append(added, f.Path)
		}
	}
	l, err := look(ctx, g, lookOptions{also: also})
	if err != nil {
		return err
	}
	if l.Head != m.Head || l.Branch != m.Branch || !sameFiles(l.Files, m.Files) {
		return refuse(RefusedMismatch, "the unpacked workspace is not what the pack describes")
	}
	if len(added) > 0 { // files that "git add" was used on are shown as such again, also when an ignore rule hides them
		if err := g.run(ctx, strings.NewReader(strings.Join(added, "\x00")+"\x00"), io.Discard, "add", "--intent-to-add", "--force", "--pathspec-from-file=-", "--pathspec-file-nul"); err != nil {
			return err
		}
	}
	if m.Remote != "" {
		return g.run(ctx, nil, io.Discard, "remote", "add", "origin", m.Remote) // writes a setting; nothing is contacted
	}
	return nil
}

// sameFiles compares two lists of changes. A system without a mark for programs cannot show that mark.
func sameFiles(got, want []File) bool {
	return slices.EqualFunc(got, want, func(a, b File) bool {
		if !haveExec {
			a.Exec, b.Exec = false, false
		}
		a.Added, b.Added = false, false
		return a == b
	})
}

// apply writes the uncommitted changes over the committed files: first what goes away, then what is new or different.
func (in *Incoming) apply(repo, files string, tree []treeFile) error {
	committed := make(map[string]bool, len(tree))
	for _, f := range tree {
		committed[f.path] = true
	}
	names := nameSet{}
	for _, f := range in.Manifest.Files {
		if committed[f.Path] != (f.State != StateNew) {
			return refuse(RefusedMismatch, "the pack calls %s %s, which does not fit its history", f.Path, f.State)
		}
		if f.State == StateDeleted {
			delete(committed, f.Path)
		} else {
			committed[f.Path] = true
		}
	}
	for p := range committed {
		if err := names.add(p); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(repo)
	if err != nil {
		return refuse(RefusedFailed, "cannot open the new workspace")
	}
	defer root.Close()
	failed := func(p string) error { return refuse(RefusedFailed, "cannot write %s", p) }
	for _, f := range in.Manifest.Files {
		if f.State == StateNew {
			continue
		}
		if err := root.Remove(filepath.FromSlash(f.Path)); err != nil {
			return failed(f.Path)
		}
		if f.State == StateDeleted { // folders that are empty now go too, as git does it
			for d := path.Dir(f.Path); d != "." && root.Remove(filepath.FromSlash(d)) == nil; d = path.Dir(d) {
			}
		}
	}
	for i, f := range in.Manifest.Files {
		if f.State == StateDeleted {
			continue
		}
		src, err := os.Open(filepath.Join(files, strconv.Itoa(i)))
		if err != nil {
			return failed(f.Path)
		}
		err = writeNew(root, f, src)
		_ = src.Close()
		if err != nil {
			return failed(f.Path)
		}
	}
	return nil
}

// writeNew writes one file that must not be there yet.
func writeNew(root *os.Root, f File, src io.Reader) error {
	name, perm := filepath.FromSlash(f.Path), os.FileMode(0o644)
	if f.Exec {
		perm = 0o755
	}
	if d := filepath.Dir(name); d != "." {
		if err := root.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	dst, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	return err
}
