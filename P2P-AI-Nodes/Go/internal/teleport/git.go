package teleport

// git.go -- running git with nothing left to chance.
//
// Purpose: every git command of this package goes through here. The program is found outside the folders it works on, gets
// a small fixed environment instead of the person's, never the person's settings, and never a hook, a filter, a password
// helper, a pager or the network. What a command prints is read up to a limit.
//
// Inputs / trust boundaries: the repository git works on is untrusted on both sides: on the receiving machine it was made
// from a pack, on the sending machine it may have come from an archive somebody else made. Its own settings file can name
// programs; the ones that git would run for the commands used here are switched off below, and a repository with filters
// is refused (source.go). Outputs: bytes for the callers, refusals with one short line of git's own message.
//
// Security controls: CWE-78 / CWE-88 (no shell, fixed sub-commands, ids checked before they become arguments), CWE-426 /
// CWE-427 (git from an absolute PATH folder that is not part of the workspace), CWE-15 / CWE-829 (own environment, system
// and personal settings off, hooks and filters off, every transport off), CWE-400 (time and output limits, the whole
// process group is ended), CWE-117 (git's message is cut to one clean line), NIST CM-7, SI-10.
//
// Dependencies: Go standard library; the git program (2.32 or newer).

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxGitOutput = 64 << 20 // largest answer of git that is kept in memory (lists of names)
	maxGitStderr = 4 << 10
	// maxGitAlloc is the most memory git may ask for at once while it reads the objects of an arriving pack. That is room for
	// a list of about four million objects, or for a file of twice the size a workspace may have.
	maxGitAlloc = 256 << 20
)

// gitWaitDelay is how long Wait still waits for a command's output after the command is gone (something it started may hold
// the pipe). A variable for the tests.
var gitWaitDelay = 10 * time.Second

// git runs git commands in one folder.
type git struct {
	exe     string // absolute path of the program
	dir     string // working folder of the commands
	private string // this run's own folder: an empty home, no hooks, no settings
	exclude string // the person's own list of ignored files, or ""
	bounded bool   // hold git to maxGitAlloc
}

// findGit returns the git program: the first absolute PATH folder that holds one and is not inside avoid.
//
// Security: CWE-427; a workspace that brings its own "git" is never asked.
func findGit(avoid ...string) (string, error) {
	name := "git"
	if runtime.GOOS == "windows" {
		name = "git.exe"
	}
next:
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			continue
		}
		for _, a := range avoid {
			if rel, err := filepath.Rel(a, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				continue next
			}
		}
		if st, ok := plainFile(dir, name); ok && (runtime.GOOS == "windows" || st.Mode()&0o111 != 0) {
			return filepath.Join(dir, name), nil
		}
	}
	return "", refuse(RefusedFailed, "git was not found: install Git (2.32 or newer)")
}

// plainFile looks for an ordinary file, or a link to one, with a name this package knows in a folder that a setting of the
// person names (PATH, XDG_CONFIG_HOME).
func plainFile(dir, name string) (fs.FileInfo, bool) {
	st, err := fs.Stat(os.DirFS(dir), name)
	return st, err == nil && st.Mode().IsRegular()
}

// command prepares one call of git. It is the only place in this package that starts it.
//
// Security: arguments are a list, never a shell line (CWE-78). The program is the one findGit chose outside of the
// workspace, not the one that the PATH gives at this moment (CWE-426, CWE-427).
func (g *git) command(ctx context.Context, args []string) *exec.Cmd {
	// #nosec G204 -- git with a list of arguments: the sub-command is a constant of this package; ids and names were checked
	// (isHex, checkBranch) or follow "--".
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Path, cmd.Err = g.exe, nil
	cmd.Dir = g.dir
	return cmd
}

var gitVersion = regexp.MustCompile(`^git version ([0-9]{1,4})\.([0-9]{1,4})`)

// newGit prepares git for dir. private is an empty folder of this run (0700).
//
// Errors: no git, or one older than 2.32, the first that can be told to ignore the person's settings file by name.
func newGit(ctx context.Context, dir, private string) (*git, error) {
	exe, err := findGit(dir)
	if err != nil {
		return nil, err
	}
	g := &git{exe: exe, dir: dir, private: private}
	for _, d := range []string{"home", "hooks", "template"} {
		if err := os.MkdirAll(filepath.Join(private, d), 0o700); err != nil {
			return nil, refuse(RefusedFailed, "cannot write to the temporary folder")
		}
	}
	if err := os.WriteFile(filepath.Join(private, "empty"), nil, 0o600); err != nil {
		return nil, refuse(RefusedFailed, "cannot write to the temporary folder")
	}
	out, err := g.out(ctx, "version")
	if err != nil {
		return nil, err
	}
	v := gitVersion.FindSubmatch(out)
	if v == nil {
		return nil, refuse(RefusedFailed, "the version of git cannot be read")
	}
	major, _ := strconv.Atoi(string(v[1]))
	minor, _ := strconv.Atoi(string(v[2]))
	if major < 2 || (major == 2 && minor < 32) {
		return nil, refuse(RefusedFailed, "git %d.%d is too old: 2.32 or newer is needed", major, minor)
	}
	return g, nil
}

// at is g for another folder.
func (g *git) at(dir string) *git {
	c := *g
	c.dir = dir
	return &c
}

// env returns the environment of every git command: nothing of the caller's, so nothing git reads settings from.
func (g *git) env() []string {
	home := filepath.Join(g.private, "home")
	env := []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "LC_ALL=C", "TZ=UTC",
		// SECURITY: neither the system's nor the person's settings: they may name filters, helpers and programs (CWE-15).
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(g.private, "empty"), "GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_ADVICE=0", "GIT_PAGER=cat", "GIT_LITERAL_PATHSPECS=1",
		// SECURITY: show the objects as they are: no replaced objects, no grafted history, nothing fetched on demand.
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_GRAFT_FILE=" + filepath.Join(g.private, "no-grafts"), "GIT_NO_LAZY_FETCH=1",
		// The one entry this package makes in a branch's log names neither the account nor the machine (CWE-200).
		"GIT_COMMITTER_NAME=p2pnode teleport", "GIT_COMMITTER_EMAIL=teleport@p2pnode.invalid",
		// SECURITY: the folder itself must be the checkout; a repository further up is never taken instead.
		"GIT_CEILING_DIRECTORIES=" + filepath.Dir(g.dir)}
	if g.bounded {
		// SECURITY: CWE-409 / CWE-789; a commit or a folder's list that is tiny in the pack can unfold to any size, and git
		// keeps such an object in memory as a whole. With this it stops before it asks for more. git's manual does not name
		// the variable: TestMemoryBombs fails when a version of git ignores it.
		env = append(env, "GIT_ALLOC_LIMIT="+strconv.Itoa(maxGitAlloc))
	}
	return append(env, systemEnv(filepath.Dir(g.exe))...)
}

// args puts the pinned settings before a command. Settings given this way win over the repository's own.
func (g *git) args(args []string) []string {
	exclude := g.exclude
	if exclude == "" {
		exclude = filepath.Join(g.private, "empty")
	}
	out := []string{"--no-pager", "--no-optional-locks"}
	for _, s := range []string{
		"core.autocrlf=false", "core.safecrlf=false", "core.longpaths=true", "core.quotePath=false",
		"core.protectHFS=true", "core.protectNTFS=true", "core.bigFileThreshold=16m",
		// SECURITY: settings that name a program, or reach out: off (CWE-829).
		"core.hooksPath=" + filepath.Join(g.private, "hooks"), "core.fsmonitor=false", "core.untrackedCache=false",
		"core.alternateRefsCommand=", "core.askPass=", "core.sshCommand=false", "credential.helper=", "protocol.allow=never",
		"log.showSignature=false", "submodule.recurse=false", "gc.auto=0", "maintenance.auto=false",
		"core.attributesFile=" + filepath.Join(g.private, "empty"), "core.excludesFile=" + exclude,
		// SECURITY: objects are checked when they arrive (CWE-354); index-pack --strict does the same for a bundle.
		"transfer.fsckObjects=true", "fetch.fsckObjects=true",
	} {
		out = append(out, "-c", s)
	}
	return append(out, args...)
}

// capWriter keeps the first max bytes and remembers that there were more. With stop set, it then takes nothing more, which
// ends the program that writes.
//
// Security: CWE-770; the buffer is a field and not embedded. An embedded one would bring its method ReadFrom along, which
// io.Copy prefers to Write, and nothing would count the bytes.
type capWriter struct {
	buf    bytes.Buffer
	max    int
	stop   bool
	over   bool
	onOver func()
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); len(p) > room {
		w.over = true
		if w.stop {
			if w.onOver != nil {
				w.onOver()
			}
			return 0, errors.New("too much output")
		}
		w.buf.Write(p[:room])
		return len(p), nil
	}
	return w.buf.Write(p)
}

// cleanLine is the first line of text that says something, without control characters and at most 200 bytes long.
func cleanLine(text string) string {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(strings.Map(func(r rune) rune {
			if hiddenRune(r) {
				return -1
			}
			return r
		}, l))
		if l != "" && !strings.HasPrefix(l, "hint:") {
			if len(l) > 200 {
				l = strings.ToValidUTF8(l[:200], "") + "..."
			}
			return l
		}
	}
	return "no message"
}

// run starts one git command with stdin and stdout and waits for it.
//
// Security: none of the person's settings are active, only the pinned ones (args, env). When ctx ends, git and everything
// it started are ended.
func (g *git) run(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) error {
	cmd, errText := g.prepare(ctx, stdin, args)
	cmd.Stdout = stdout
	if err := cmd.Start(); err != nil {
		return notStarted(ctx)
	}
	return g.ended(ctx, cmd, errText, args)
}

// prepare sets up one git command; the caller says where its output goes and starts it.
func (g *git) prepare(ctx context.Context, stdin io.Reader, args []string) (*exec.Cmd, *capWriter) {
	cmd := g.command(ctx, g.args(args))
	cmd.Env, cmd.Stdin = g.env(), stdin
	errText := &capWriter{max: maxGitStderr}
	cmd.Stderr = errText
	cmd.WaitDelay = gitWaitDelay
	ownGroup(cmd)
	return cmd, errText
}

// stoppedInstead gives the "stopped" refusal for any failure of a run that was stopped meanwhile: the step that noticed
// would otherwise name a wrong reason, such as "not a git checkout".
func stoppedInstead(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil {
		return refuse(RefusedFailed, "stopped, or it took too long")
	}
	return err
}

// notStarted says why git did not start: a run that was stopped meanwhile is not a missing git.
func notStarted(ctx context.Context) error {
	if ctx.Err() != nil {
		return refuse(RefusedFailed, "stopped, or it took too long")
	}
	return refuse(RefusedFailed, "git could not be started")
}

// ended waits for a started command and turns what happened into the package's errors.
func (g *git) ended(ctx context.Context, cmd *exec.Cmd, errText *capWriter, args []string) error {
	err := cmd.Wait()
	endGroup(cmd)
	if ctx.Err() != nil {
		return refuse(RefusedFailed, "stopped, or it took too long")
	}
	if err != nil {
		text := errText.buf.String()
		return &gitError{Refusal: Refusal{Word: RefusedFailed, Detail: fmt.Sprintf("git %s: %s", args[0], cleanLine(text))},
			code: cmd.ProcessState.ExitCode(), memory: g.bounded && slices.ContainsFunc(sizeTexts, func(s string) bool { return strings.Contains(text, s) })}
	}
	return nil
}

// sizeTexts are parts of what git says when it stops at an object because of its size: more than maxGitAlloc, more than this
// system can count (git 2.55 looks at that first), or more than the machine has.
var sizeTexts = []string{"attempting to allocate", "too large for this platform", "virtual memory space", "of memory"}

// gitError is a git command that ended with an error.
type gitError struct {
	Refusal
	code   int
	memory bool // one of sizeTexts, while git was held to maxGitAlloc
}

func (e *gitError) Unwrap() error { return &e.Refusal }

// exitCode is git's exit code in err, or -1 when err is something else.
func exitCode(err error) int {
	var g *gitError
	if errors.As(err, &g) {
		return g.code
	}
	return -1
}

// out returns what a command prints, at most maxGitOutput bytes.
func (g *git) out(ctx context.Context, args ...string) ([]byte, error) {
	return g.outIn(ctx, nil, args...)
}

// Security: CWE-400 / CWE-770; a command that prints more is ended there. A few nested folders can stand for more files than
// git could list in a day.
func (g *git) outIn(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	w := &capWriter{max: maxGitOutput, stop: true, onOver: cancel}
	err := g.run(runCtx, stdin, w, args...)
	if w.over && ctx.Err() == nil {
		return nil, refuse(RefusedTooLarge, "the repository has more entries than can be handled")
	}
	if err != nil {
		return nil, err
	}
	return w.buf.Bytes(), nil
}

// line returns the one line a command prints.
func (g *git) line(ctx context.Context, args ...string) (string, error) {
	b, err := g.out(ctx, args...)
	return strings.TrimRight(string(b), "\r\n"), err
}

// number returns the number a command prints.
func (g *git) number(ctx context.Context, args ...string) (int, error) {
	s, err := g.line(ctx, args...)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, refuse(RefusedFailed, "git %s: not a number", args[0])
	}
	return n, nil
}

// objects reads objects by their ids, in order, and calls each with the type, the size and the content. each need not read
// the content to its end.
//
// Security: one process for all of them; the answer is matched against the question, so an object that is missing or has
// another id ends the read with an error (CWE-354).
func (g *git) objects(ctx context.Context, ids []string, each func(i int, kind string, size int64, content io.Reader) error) error {
	if len(ids) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in := strings.NewReader(strings.Join(ids, "\n") + "\n")
	// git's own pipe is read here, and Wait comes only after the last byte: each may take long (it reads files), and git may
	// be gone by then with the rest still in the pipe. With a copy through Wait, WaitDelay would cut that rest off.
	args := []string{"cat-file", "--batch", "--buffer"}
	cmd, errText := g.prepare(ctx, in, args)
	pr, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return notStarted(ctx)
	}
	fail := func(err error) error {
		cancel()
		_ = g.ended(ctx, cmd, errText, args)
		return err
	}
	br := bufio.NewReaderSize(pr, 64<<10)
	for i, id := range ids {
		head, err := br.ReadString('\n')
		f := strings.Fields(head)
		if err != nil || len(f) != 3 || f[0] != id {
			_ = fail(nil)
			return refuse(RefusedBundle, "an object of the repository is missing or damaged")
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			return fail(refuse(RefusedBundle, "an object of the repository has no size"))
		}
		body := &io.LimitedReader{R: br, N: size}
		if err := each(i, f[1], size, body); err != nil {
			return fail(err)
		}
		if _, err := io.Copy(io.Discard, body); err != nil || body.N != 0 {
			return fail(refuse(RefusedBundle, "an object of the repository ends early"))
		}
		if c, err := br.ReadByte(); err != nil || c != '\n' {
			return fail(refuse(RefusedBundle, "an object of the repository ends early"))
		}
	}
	_, _ = io.Copy(io.Discard, br) // nothing is expected; a reader must be there until git has ended
	return g.ended(ctx, cmd, errText, args)
}

// personalSetting reads one value of the person's own git settings. The value is only ever used as a value (a word that is
// compared, or the name of a list of ignored files); no setting of theirs is active in any other command of this package.
func (g *git) personalSetting(ctx context.Context, key, kind string) string {
	args := []string{"config", "--get", key}
	if kind != "" {
		args = []string{"config", "--type=" + kind, "--get", key}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := g.command(ctx, args) // `git config --get` prints a value and runs nothing
	for _, e := range os.Environ() {
		// SECURITY: GIT_* variables of the caller's shell can redirect git (GIT_DIR, GIT_CONFIG_COUNT); they stay out.
		if !strings.HasPrefix(strings.ToUpper(e), "GIT_") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	w := &capWriter{max: maxPath}
	cmd.Stdout, cmd.WaitDelay = w, 5*time.Second
	if cmd.Run() != nil || w.over {
		return "" // not set
	}
	return strings.TrimRight(w.buf.String(), "\r\n")
}
