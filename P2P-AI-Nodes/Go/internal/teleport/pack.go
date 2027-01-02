package teleport

// pack.go -- making a pack on the machine the workspace is on.
//
// Purpose: Prepare reads the checkout (source.go), scans it for secrets (secrets.go), makes the bundle with the commits
// the other machine lacks and signs the manifest. Everything a pack holds is copied to a private temporary folder first,
// so the bytes that were scanned and shown are the bytes that travel, whatever happens to the checkout in the meantime.
//
// Inputs / trust boundaries: the checkout (untrusted, see source.go), the commits the other machine says it has.
// Outputs: a Pack; WriteTo writes it. The checkout and its git folder are only read.
//
// Security controls: CWE-200 / CWE-312 (secret scan over what is not on any remote yet), CWE-367 (one read), CWE-377
// (private folder, random name, removed at the end), CWE-345 (signed, bound to one receiver and one fleet, dated),
// CWE-770 (size limits), CWE-88 (ids are checked; a name a person typed follows --end-of-options).
//
// Dependencies: Go standard library; git (git.go).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	maxScanObjects = 500000
	maxScanBytes   = 4 << 30
	messagePath    = "(a commit message)"
	bundleMagic    = "# v2 git bundle\n"
)

// Options says what goes into a pack and who it is for.
type Options struct {
	Dir      string             // the checkout
	Key      ed25519.PrivateKey // this device's key
	To       string             // the receiver's device key, 64 hex
	FleetID  string
	Have     []string // commit ids the other machine says it has; the ones that are not here are ignored
	Base     []string // revisions a person names for the same purpose; each must be here
	LeaveOut []string // changed or new files, or folders ending in "/", that stay behind
	NamesOK  []string // files whose name looks like a secret but is harmless
	Outside  []string // files the caller is going to write (the pack, the log): they must not lie in the checkout
	MaxBytes int64    // limit for the bundle and the files together
	// CommitOnly packs the commit alone: uncommitted changes are not looked at and stay behind (internal/fleetci, where a
	// job is about a commit). Everything else is as for a workspace, also the secret scan of commits no remote has.
	CommitOnly bool
	Now        time.Time
}

// Pack is a workspace ready to travel. Close removes its temporary files.
type Pack struct {
	Manifest Manifest
	Digest   string // SHA-256 of the manifest: what the receipt will name
	Notes    Notes
	// RemoteKept is false when the checkout has an "origin" whose address is not carried (a login in it, a local path).
	RemoteKept bool

	head    []byte
	private string
	done    func()
}

// SecretsFound is the refusal of a pack because of the secret scan.
type SecretsFound struct{ Findings []Finding }

func (s *SecretsFound) Error() string {
	return "the secret scan found something that must not travel (" + RefusedSecret + ")"
}

// Unwrap makes Word answer RefusedSecret.
func (s *SecretsFound) Unwrap() error { return &Refusal{RefusedSecret, s.Error()} }

// Prepare reads, scans and packs the checkout. The caller must Close the result.
func Prepare(ctx context.Context, o Options) (*Pack, error) {
	private, done, err := privateFolder(os.TempDir())
	if err != nil {
		return nil, err
	}
	p := &Pack{private: private, done: done, RemoteKept: true}
	if err := p.fill(ctx, o); err != nil {
		p.Close()
		return nil, stoppedInstead(ctx, err)
	}
	return p, nil
}

// Close removes the temporary files.
func (p *Pack) Close() { p.done() }

func (p *Pack) fill(ctx context.Context, o Options) error {
	g, err := openRepo(ctx, o.Dir, p.private)
	if err != nil {
		return err
	}
	// 1. The uncommitted files: scanned, hashed and copied in one go.
	spool, err := os.OpenFile(filepath.Join(p.private, "files"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return refuse(RefusedFailed, "cannot write to the temporary folder")
	}
	defer spool.Close()
	var found []Finding
	total := int64(0)
	l, err := look(ctx, g, lookOptions{commitOnly: o.CommitOnly, leaveOut: o.LeaveOut, outside: o.Outside, person: true, each: func(f File, content []byte) error {
		if total += f.Size; total > o.MaxBytes {
			return refuse(RefusedTooLarge, "the uncommitted files are larger than %d MiB", o.MaxBytes>>20)
		}
		if secretName(f.Path) {
			found = append(found, Finding{Path: f.Path, Kind: kindName, Name: true})
		}
		found = append(found, scanContent(f.Path, content)...)
		if _, err := spool.Write(content); err != nil {
			return refuse(RefusedFailed, "the temporary folder is full")
		}
		return nil
	}})
	if err != nil {
		return err
	}
	if err := spool.Close(); err != nil {
		return refuse(RefusedFailed, "the temporary folder is full")
	}
	p.Notes = l.Notes

	// 2. The commits the other machine lacks, and what is in them.
	known, err := g.known(ctx, o)
	if err != nil {
		return err
	}
	inCommits, err := g.scanCommits(ctx, l.Head, known)
	if err != nil {
		return err
	}
	if found = append(found, inCommits...); len(found) > 0 {
		if found, err = dropHarmless(found, o.NamesOK); err != nil {
			return err
		}
		if len(found) > 0 {
			return &SecretsFound{Findings: found[:min(len(found), maxFindings)]}
		}
	} else if len(o.NamesOK) > 0 {
		return refuse(RefusedBadName, "%s was not reported by the scan, so there is nothing to allow", cleanLine(o.NamesOK[0]))
	}
	m := &p.Manifest
	*m = Manifest{Schema: Schema, FleetID: o.FleetID, To: o.To, Branch: l.Branch, Head: l.Head, Files: l.Files, LeftOut: l.LeftOut,
		Created: o.Now.UTC().Format(time.RFC3339), Expires: o.Now.Add(DefaultLifetime).UTC().Format(time.RFC3339), Repo: workspaceName(l.Dir)}
	if m.Tree, err = describeTree(ctx, g, l.tree); err != nil {
		return err
	}
	if err := p.bundle(ctx, g, known, o.MaxBytes-total); err != nil {
		return err
	}

	// 3. What the person should know stays behind.
	if _, err := g.line(ctx, "rev-parse", "--verify", "--quiet", "refs/stash"); err == nil {
		if p.Notes.Stashes, err = g.number(ctx, "rev-list", "--walk-reflogs", "--count", "refs/stash", "--"); err != nil {
			return err
		}
	}
	if p.Notes.OtherCommits, err = g.number(ctx, "rev-list", "--count", "--branches", "--not", "--remotes", l.Head); err != nil {
		return err
	}
	if u, err := g.line(ctx, "config", "--get", "remote.origin.url"); err == nil && u != "" {
		m.Remote = cleanRemote(u)
		p.RemoteKept = m.Remote != ""
	}

	// 4. Name the pack and sign it.
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return refuse(RefusedFailed, "the random source failed") // SECURITY: fail closed (CWE-338)
	}
	m.PackID, m.From = hex.EncodeToString(id), hex.EncodeToString(o.Key.Public().(ed25519.PublicKey))
	if err := m.check(o.Now, o.MaxBytes); err != nil { // the same check the receiver makes
		return err
	}
	p.head, p.Digest, err = sealHead(o.Key, m)
	return err
}

// workspaceName is the name of the checkout's folder when every system allows it.
func workspaceName(dir string) string {
	n := filepath.Base(dir)
	if checkComponent(n) != nil || strings.HasPrefix(strings.ToLower(n), tempPrefix) {
		return "workspace"
	}
	return n
}

// dropHarmless takes the findings a person called harmless off the list. Only a finding about a name can be harmless.
//
// Security: a detected key stays on the list whatever the person says; a name that was not reported is an error, so a
// typing mistake is noticed.
func dropHarmless(found []Finding, namesOK []string) ([]Finding, error) {
	for _, ok := range namesOK {
		if !slices.ContainsFunc(found, func(f Finding) bool { return f.Path == ok && f.Name }) {
			return nil, refuse(RefusedBadName, "%s was not reported for its name, so there is nothing to allow", cleanLine(ok))
		}
	}
	return slices.DeleteFunc(found, func(f Finding) bool { return f.Name && slices.Contains(namesOK, f.Path) }), nil
}

// known returns the commits the other machine has and this one knows.
func (g *git) known(ctx context.Context, o Options) ([]string, error) {
	var ids []string
	for _, rev := range o.Base {
		id, err := g.line(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", rev+"^{commit}")
		if err != nil || !isHex(id, 40) {
			return nil, refuse(RefusedBaseMissing, "%s is not a commit of this checkout", cleanLine(rev))
		}
		ids = append(ids, id)
	}
	var ask []string
	for _, id := range o.Have {
		if isHex(id, 40) && len(ask) < maxHave { // SECURITY: ids from the other machine (CWE-88)
			ask = append(ask, id)
		}
	}
	if len(ask) > 0 {
		out, err := g.outIn(ctx, strings.NewReader(strings.Join(ask, "\n")+"\n"), "cat-file", "--batch-check=%(objecttype)")
		if err != nil {
			return nil, err
		}
		for i, l := range strings.Split(string(out), "\n") {
			if l == "commit" && i < len(ask) {
				ids = append(ids, ask[i])
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// without is the end of a rev-list command: everything these commits hold is left out.
func without(args []string, ids []string) []string {
	args = append(args, "--not")
	return append(args, ids...)
}

// scanCommits looks at every file and message of the commits that no remote has and the other machine does not have.
func (g *git) scanCommits(ctx context.Context, head string, known []string) ([]Finding, error) {
	fresh := without([]string{head}, append([]string{"--remotes"}, known...))
	commits, err := g.out(ctx, append([]string{"rev-list"}, fresh...)...)
	if err != nil || len(commits) == 0 {
		return nil, err
	}
	var found []Finding
	seen := map[string]bool{}
	names, err := g.outIn(ctx, bytes.NewReader(commits), "diff-tree", "--stdin", "-r", "-c", "--root", "-z", "--name-only", "--no-commit-id", "--diff-filter=ACMRT")
	if err != nil {
		return nil, err
	}
	for _, p := range strings.Split(string(names), "\x00") {
		if p != "" && !seen[p] && secretName(p) {
			seen[p] = true
			found = append(found, Finding{Path: cleanLine(p), Kind: kindName, Commit: true, Name: true})
		}
	}
	messages, err := g.out(ctx, append([]string{"rev-list", "--format=%B"}, fresh...)...)
	if err != nil {
		return nil, err
	}
	for _, f := range scanContent(messagePath, messages) {
		found = append(found, Finding{Path: f.Path, Kind: f.Kind, Commit: true})
	}
	list, err := g.out(ctx, append([]string{"rev-list", "--objects", "--filter=object:type=blob", "--filter-provided-objects"}, fresh...)...)
	if err != nil {
		return nil, err
	}
	var ids, paths []string
	for _, l := range strings.Split(strings.TrimSuffix(string(list), "\n"), "\n") {
		id, p, _ := strings.Cut(l, " ")
		if !isHex(id, 40) || len(ids) >= maxScanObjects {
			return nil, refuse(RefusedTooLarge, "the commits that are on no remote are too many to check for secrets")
		}
		ids, paths = append(ids, id), append(paths, p)
	}
	total := int64(0)
	err = g.objects(ctx, ids, func(i int, _ string, size int64, r io.Reader) error {
		if total += size; size > maxFileBytes || total > maxScanBytes {
			return refuse(RefusedTooLarge, "%s in a commit is too large to check for secrets", cleanLine(paths[i]))
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return refuse(RefusedFailed, "cannot read %s from a commit", cleanLine(paths[i]))
		}
		for _, f := range scanContent(cleanLine(paths[i]), b) {
			f.Commit = true
			found = append(found, f)
		}
		return nil
	})
	return found, err
}

// bundle writes the git bundle, unless the other machine has every commit already.
func (p *Pack) bundle(ctx context.Context, g *git, known []string, room int64) error {
	m, file := &p.Manifest, filepath.Join(p.private, "bundle")
	var err error
	if m.Commits, err = g.number(ctx, append([]string{"rev-list", "--count"}, without([]string{m.Head}, known)...)...); err != nil {
		return err
	}
	empty := sha256.Sum256(nil)
	m.Bundle, m.Base = Blob{SHA256: hex.EncodeToString(empty[:])}, []string{m.Head}
	if m.Commits == 0 {
		return nil
	}
	if err := g.run(ctx, nil, io.Discard, append([]string{"bundle", "create", "--quiet", "--version=2", file}, without([]string{"HEAD"}, known)...)...); err != nil {
		return err
	}
	f, err := os.Open(file)
	if err != nil {
		return refuse(RefusedFailed, "cannot read the bundle")
	}
	defer f.Close()
	head, base, err := bundleHeader(bufio.NewReader(f))
	if err != nil {
		return err
	}
	if head != m.Head {
		return refuse(RefusedState, "the branch moved while it was packed: try again")
	}
	m.Base = base
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return refuse(RefusedFailed, "cannot read the bundle")
	}
	h := sha256.New()
	if m.Bundle.Size, err = io.Copy(h, f); err != nil {
		return refuse(RefusedFailed, "cannot read the bundle")
	}
	m.Bundle.SHA256 = hex.EncodeToString(h.Sum(nil))
	if m.Bundle.Size > room {
		return refuse(RefusedTooLarge, "the history to carry has %d MiB, more than this pack may hold; name commits the other machine has, or raise the limit", m.Bundle.Size>>20)
	}
	return nil
}

// bundleHeader reads the text before the objects of a git bundle: the commits it builds on and its one ref.
//
// Security: a bundle can carry any number of refs under any name; this one carries exactly HEAD, and nothing else is
// accepted (CWE-20). Lines and entries are counted before they are kept (CWE-770).
func bundleHeader(r *bufio.Reader) (head string, base []string, err error) {
	bad := func() (string, []string, error) {
		return "", nil, refuse(RefusedBundle, "the git bundle has another form than this program writes")
	}
	line := func() (string, bool) {
		var b []byte
		for len(b) < 64<<10 {
			c, err := r.ReadByte()
			if err != nil {
				return "", false
			}
			if c == '\n' {
				return string(b), true
			}
			b = append(b, c)
		}
		return "", false
	}
	if first, ok := line(); !ok || first+"\n" != bundleMagic {
		return bad()
	}
	base = []string{}
	for {
		l, ok := line()
		id, name, _ := strings.Cut(l, " ")
		switch {
		case !ok:
			return bad()
		case l == "":
			if head == "" {
				return bad()
			}
			return head, base, nil
		case strings.HasPrefix(id, "-") && isHex(id[1:], 40) && head == "" && len(base) < maxBase:
			base = append(base, id[1:])
		case isHex(id, 40) && name == "HEAD" && head == "":
			head = id
		default:
			return bad()
		}
	}
}

// Size is the length of the whole pack in bytes.
func (p *Pack) Size() int64 { return int64(len(p.head)) + p.Manifest.bodySize() }

// Head is the first part of the pack, up to and including the manifest.
func (p *Pack) Head() []byte { return p.head }

// WriteBody writes the bundle and the files.
func (p *Pack) WriteBody(w io.Writer) error {
	for _, part := range []struct {
		name string
		size int64
	}{{"bundle", p.Manifest.Bundle.Size}, {"files", p.Manifest.bodySize() - p.Manifest.Bundle.Size}} {
		if part.size == 0 {
			continue
		}
		f, err := os.Open(filepath.Join(p.private, part.name))
		if err != nil {
			return refuse(RefusedFailed, "the temporary files are gone")
		}
		n, err := io.Copy(w, io.LimitReader(f, part.size))
		_ = f.Close()
		if err != nil {
			return err // the caller knows what w is
		}
		if n != part.size {
			return refuse(RefusedFailed, "the temporary files changed")
		}
	}
	return nil
}

// Save writes the pack to a new file that only this account can read.
//
// Security: O_EXCL never writes over a file or through a link (CWE-59); a file that could not be finished is removed.
func (p *Pack) Save(name string) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return refuse(RefusedExists, "%s is there already: choose another name for the pack", name)
		}
		return refuse(RefusedFailed, "cannot create %s", name)
	}
	_, err = f.Write(p.head)
	if err == nil {
		err = p.WriteBody(f)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(name)
		return refuse(RefusedFailed, "cannot write %s: is the disk full?", name)
	}
	return nil
}
