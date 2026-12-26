package teleport

// source_test.go -- checkouts that cannot be packed: links, submodules, LFS, states in the middle of something, shallow and
// partial clones, settings with filters. And the secret scan on files, on commits and on names.

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCheckoutsThatStay(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	outside := t.TempDir()
	put(t, outside, "secret.txt", "not part of the checkout\n")
	links := canLink(t)
	link := func(repo, name, target string) {
		if err := os.Symlink(target, filepath.Join(repo, name)); err != nil {
			t.Error(err)
		}
	}
	for name, tc := range map[string]struct {
		word  string
		setup func(repo string) string // returns the folder to pack
	}{
		"a new link":       {RefusedLink, func(r string) string { link(r, "l", outside); return r }},
		"a committed link": {RefusedLink, func(r string) string { link(r, "l", "README.md"); commit(t, r, "link"); return r }},
		"a file that became a link": {RefusedLink, func(r string) string {
			remove(t, r, "README.md")
			link(r, "README.md", filepath.Join(outside, "secret.txt"))
			return r
		}},
		"a folder that became a link": {RefusedLink, func(r string) string {
			put(t, r, "d/secret.txt", "1\n")
			commit(t, r, "d")
			if err := os.RemoveAll(filepath.Join(r, "d")); err != nil {
				t.Fatal(err)
			}
			link(r, "d", outside)
			return r
		}},
		"a submodule": {RefusedSubmodule, func(r string) string {
			tgit(t, r, "update-index", "--add", "--cacheinfo", "160000,"+tgit(t, r, "rev-parse", "HEAD")+",sub")
			tgit(t, r, "commit", "-q", "-m", "sub")
			return r
		}},
		"a submodule that is only staged": {RefusedSubmodule, func(r string) string {
			tgit(t, r, "update-index", "--add", "--cacheinfo", "160000,"+tgit(t, r, "rev-parse", "HEAD")+",sub")
			return r
		}},
		"a repository in the repository": {RefusedSubmodule, func(r string) string { small(t, filepath.Join(r, "vendor")); return r }},
		"an LFS pointer": {RefusedLFS, func(r string) string {
			put(t, r, "big.bin", "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 9\n")
			return r
		}},
		"a committed LFS pointer": {RefusedLFS, func(r string) string {
			put(t, r, "big.bin", "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 9\n")
			commit(t, r, "lfs")
			return r
		}},
		"LFS is set up": {RefusedState, func(r string) string {
			tgit(t, r, "config", "filter.lfs.clean", "git-lfs clean -- %f")
			return r
		}},
		"a filter in an included file": {RefusedState, func(r string) string {
			put(t, outside, "more.cfg", "[filter \"x\"]\n\tclean = cat\n")
			tgit(t, r, "config", "include.path", filepath.Join(outside, "more.cfg"))
			return r
		}},
		"a partial clone": {RefusedState, func(r string) string {
			tgit(t, r, "config", "remote.origin.promisor", "true")
			return r
		}},
		"a shallow clone": {RefusedState, func(r string) string {
			put(t, r, "2", "2\n")
			commit(t, r, "2")
			tgit(t, a.dir, "clone", "-q", "--depth=1", "file://"+filepath.ToSlash(r), r+"-shallow")
			return r + "-shallow"
		}},
		"no branch": {RefusedState, func(r string) string { tgit(t, r, "switch", "-q", "--detach"); return r }},
		"no commit": {RefusedState, func(r string) string { tgit(t, a.dir, "init", "-q", r+"-new"); return r + "-new" }},
		"a merge conflict": {RefusedState, func(r string) string {
			commit(t, r, "ours")
			tgit(t, r, "switch", "-q", "-c", "x", "HEAD~1")
			put(t, r, "README.md", "theirs\n")
			commit(t, r, "theirs")
			cmd := exec.Command("git", "merge", "-q", "main")
			cmd.Dir, cmd.Env = r, gitEnv()
			if cmd.Run() == nil {
				t.Fatal("this merge should have a conflict")
			}
			return r
		}},
		"a rebase under way": {RefusedState, func(r string) string {
			if err := os.Mkdir(filepath.Join(r, ".git", "rebase-merge"), 0o755); err != nil {
				t.Fatal(err)
			}
			return r
		}},
		"a folder inside":  {RefusedState, func(r string) string { put(t, r, "d/x", "1\n"); return filepath.Join(r, "d") }},
		"no repository":    {RefusedState, func(string) string { return outside }},
		"no folder":        {RefusedState, func(r string) string { return filepath.Join(r, "README.md") }},
		"nothing there":    {RefusedState, func(r string) string { return r + "-nothing" }},
		"a bare one":       {RefusedState, func(r string) string { tgit(t, a.dir, "clone", "-q", "--bare", r, r+".git"); return r + ".git" }},
		"SHA-256 ids":      {RefusedState, func(r string) string { return sha256Repo(t, r+"-256") }},
		"names in 2 cases": {RefusedCaseClash, func(r string) string { put(t, r, "x.txt", "1\n"); put(t, r, "X.txt", "2\n"); return r }},
		"a name Windows does not have": {RefusedBadName, func(r string) string {
			put(t, r, "aux.c", "1\n")
			return r
		}},
		"a committed name Windows does not have": {RefusedBadName, func(r string) string {
			put(t, r, "what?.txt", "1\n")
			commit(t, r, "?")
			return r
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS != "linux" && (tc.word == RefusedCaseClash || tc.word == RefusedBadName) {
				t.Skip("this disk cannot hold such names")
			}
			if tc.word == RefusedLink && !links {
				t.Skip("links are not allowed here")
			}
			dir := t.TempDir()
			p, err := Prepare(context.Background(), options(a, b, tc.setup(small(t, dir))))
			if err == nil {
				t.Fatalf("a pack was made: %+v", p.Manifest)
			}
			refusedAs(t, err, tc.word)
			if strings.Contains(err.Error(), "secret.txt") {
				t.Fatalf("the refusal shows what is behind a link: %v", err)
			}
		})
	}
	// A repository inside, and a link, can stay behind by name.
	repo := small(t, t.TempDir())
	small(t, filepath.Join(repo, "vendor"))
	o := options(a, b, repo)
	o.LeaveOut = []string{"vendor/project/"}
	if links {
		link(repo, "l", outside)
		o.LeaveOut = []string{"l", "vendor/project/"}
	}
	if p, _ := pack(t, a, o); !slices.Equal(p.Manifest.LeftOut, o.LeaveOut) || len(p.Manifest.Files) != 1 {
		t.Fatalf("manifest: %+v", p.Manifest)
	}
}

func sha256Repo(t *testing.T, dir string) string {
	put(t, dir, "x", "1\n")
	tgit(t, dir, "init", "-q", "--object-format=sha256")
	commit(t, dir, "first")
	return dir
}

// A pipe in the place of a file does not make the program wait for ever.
func TestPipeInPlaceOfFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("there are no pipes in folders on Windows; the mkfifo of Git for Windows makes a file of its own kind")
	}
	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("no mkfifo here")
	}
	ms := newFleet(t, 2)
	repo := small(t, ms[0].dir)
	fifo := filepath.Join(repo, "README.md")
	remove(t, repo, "README.md")
	if err := exec.Command(mkfifo, fifo).Run(); err != nil {
		t.Skip("pipes are not allowed here")
	}
	if st, err := os.Lstat(fifo); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		t.Skip("filesystem/OS does not create named pipes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = Prepare(ctx, options(ms[0], ms[1], repo))
	refusedAs(t, err, RefusedLink)
}

// A git that is missing or too old is named before anything is looked at.
func TestGitVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for git is a shell script")
	}
	isolate(t)
	try := func(dir, want string) {
		t.Helper()
		t.Setenv("PATH", dir)
		_, err := newGit(context.Background(), t.TempDir(), t.TempDir())
		if (err == nil) != (want == "") || (err != nil && (!strings.Contains(err.Error(), want) || Word(err) != RefusedFailed)) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	for _, tc := range []struct{ says, want string }{
		{"git version 1.99.0", "git 1.99 is too old: 2.32 or newer is needed"},
		{"git version 2.25.1", "git 2.25 is too old: 2.32 or newer is needed"},
		{"git version 2.31.9", "git 2.31 is too old: 2.32 or newer is needed"},
		{"git version 2.32.0", ""},
		{"git version 2.50.1 (Apple Git-155)", ""},
		{"git version 3.0.0.windows.1", ""},
		{"hello", "the version of git cannot be read"},
	} {
		dir := t.TempDir()
		put(t, dir, "git", "#!/bin/sh\necho '"+tc.says+"'\n")
		setExec(t, dir, "git", true)
		try(dir, tc.want)
	}
	try(t.TempDir(), "git was not found")
}

// A git that makes repositories with SHA-256 ids by itself (planned for git 3.0) takes in a pack with SHA-1 ids all the same.
func TestReceiverWithAnotherDefault(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for git is a shell script")
	}
	ms := newFleet(t, 2)
	repo := small(t, ms[0].dir)
	_, raw := pack(t, ms[0], options(ms[0], ms[1], repo))
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put(t, dir, "git", "#!/bin/sh\nGIT_DEFAULT_HASH=sha256 exec '"+real+"' \"$@\"\n")
	setExec(t, dir, "git", true)
	path := os.Getenv("PATH")
	t.Setenv("PATH", dir+":"+path)
	arr := mustUnpack(t, ms[1].receiver(), raw)
	t.Setenv("PATH", path)
	if x, y := snapshot(t, repo, false), snapshot(t, arr.Folder, false); x != y {
		t.Fatalf("differs:\n%s\n--- got\n%s", x, y)
	}
}

// The person's list of ignored files is looked for where git looks: XDG_CONFIG_HOME, then HOME, which Go passes over on
// Windows.
func TestDefaultExcludes(t *testing.T) {
	isolate(t)
	home, other := os.Getenv("HOME"), t.TempDir()
	put(t, home, ".config/git/ignore", "")
	put(t, other, "git/ignore", "")
	for _, tc := range []struct{ xdg, home, want string }{
		{other, home, filepath.Join(other, "git", "ignore")},
		{"", home, filepath.Join(home, ".config", "git", "ignore")},
		{home, home, ""},       // no list there
		{"", other, ""},        // nor here
		{"relative", home, ""}, // git would look in the workspace itself: a list it brings along is not the person's
	} {
		t.Setenv("XDG_CONFIG_HOME", tc.xdg)
		t.Setenv("HOME", tc.home)
		if got := defaultExcludes(); got != tc.want {
			t.Errorf("XDG_CONFIG_HOME=%q HOME=%q: %q, want %q", tc.xdg, tc.home, got, tc.want)
		}
	}
}

// A second working folder of the same repository (git worktree) can be packed as well.
func TestLinkedWorktree(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	tree := filepath.Join(a.dir, "second folder")
	tgit(t, repo, "worktree", "add", "-q", "-b", "wt", tree)
	put(t, tree, "in-worktree.txt", "1\n")
	p, raw := pack(t, a, options(a, b, tree))
	if p.Manifest.Branch != "wt" || len(p.Manifest.Files) != 1 {
		t.Fatalf("manifest: %+v", p.Manifest)
	}
	arr := mustUnpack(t, b.receiver(), raw)
	if x, y := snapshot(t, tree, false), snapshot(t, arr.Folder, false); strings.ReplaceAll(x, "\n.git ", "") == "" || !strings.Contains(y, "in-worktree.txt") {
		t.Fatalf("%s\n---\n%s", x, y)
	}
}

// The keys in these tests are made up and put together here, so that no scanner of this repository sees one in the source.
func fakeKeys() map[string]string {
	mix := func(n int) string { return strings.Repeat("a8Kd3Zq9Lm2Xv7Rt5Yw1", 8)[:n] }
	return map[string]string{
		"a private key":                            "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + strings.Repeat(mix(70)+"\n", 3),
		"a PuTTY private key":                      "PuTTY-User-Key" + "-File-3: ssh-ed25519\n",
		"an age private key":                       "AGE-SECRET" + "-KEY-1" + strings.Repeat("QPZRY9X8GF", 6),
		"a GitHub token":                           "token " + "ghp" + "_" + mix(36),
		"a GitLab token":                           "glpat" + "-" + mix(20),
		"a Slack token":                            "xoxb" + "-" + "123456789012-" + mix(24),
		"a Google key":                             "AI" + "za" + mix(35),
		"an AWS key":                               "AK" + "IA" + "Q3EGRTYU7PLKJHGF",
		"an AWS secret":                            "aws_secret" + "_access_key = " + mix(40),
		"an API key of an AI service":              "sk" + "-ant-" + mix(48),
		"a package registry token":                 "npm" + "_" + mix(36),
		"a payment service key":                    "sk" + "_live_" + mix(24),
		"a P2P-AI account token":                   "p2p" + "rt_" + mix(43),
		"a signed login token (JWT)":               "ey" + "J" + mix(20) + ".ey" + "J" + mix(30) + "." + mix(43),
		kindURLPassword:                            "postgres://admin" + ":" + "h7Gt" + "5kLp9@db.example.invalid/x",
		kindAssigned:                               `"api_key": "` + mix(32) + `"`,
		"a password or key with its value (YAML)":  "client_secret: " + mix(24),
		"a password or key with its value (shell)": "export DEPLOY_TOKEN=" + mix(40),
	}
}

func TestSecretContent(t *testing.T) {
	for kind, text := range fakeKeys() {
		f := scanContent("x.txt", []byte("line one\nline two\n"+text+"\nmore\n"))
		if len(f) == 0 || !slices.ContainsFunc(f, func(f Finding) bool { return strings.HasPrefix(kind, f.Kind) && f.Line == 3 }) {
			t.Errorf("%s was not found: %+v", kind, f)
		}
	}
	if f := scanContent("node.key.txt", []byte(strings.Repeat("0123456789abcdef", 4)+"\n")); len(f) != 1 || f[0].Kind != kindIdentity {
		t.Errorf("identity key: %+v", f)
	}
	// Things that look a little like it and are none.
	for _, text := range []string{
		"password: hunter2\n", "api_key = os.environ['API_KEY']\n", "token = getTokenFromSomewhereElseEntirely()\n", "secret: ${{ secrets.DEPLOY_KEY_FOR_PRODUCTION }}\n",
		"postgres://user:password@localhost/db", "https://user:changeme1@example.com/", "https://example.com:8443/a@b", "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo\n",
		"-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----\n", "AKIA" + "IOSFODNN7EXAMPLE\n", "sha256: " + strings.Repeat("0123456789abcdef", 4) + "\n", "sk-this-is-only-a-placeholder-for-your-own-key\n",
		"const tokenIdentifierLength = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n", "commit 0123456789abcdef0123456789abcdef01234567\n",
	} {
		if f := scanContent("x.txt", []byte(text)); len(f) != 0 {
			t.Errorf("%q is no secret: %+v", text, f)
		}
	}
	if f := scanContent("file.sha256", []byte(strings.Repeat("0123456789abcdef", 4)+"\n")); len(f) != 0 {
		t.Errorf("a checksum file: %+v", f)
	}
	// Many findings of one kind are cut short, and a very long line does not take long.
	if f := scanContent("x", []byte(strings.Repeat(fakeKeys()["a GitHub token"]+"\n", 500))); len(f) == 0 || len(f) > 20 {
		t.Errorf("%d findings", len(f))
	}
	start := time.Now()
	scanContent("x", []byte("password=\"secret://"+strings.Repeat("a:", 1<<20)))
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("a line of 2 MiB took %s", d)
	}
}

func TestSecretNames(t *testing.T) {
	for _, n := range []string{".env", ".env.local", "a/.env.production", "id_rsa", "id_ed25519.old", "id_rsa_work", "server.pem", "x.KEY", "keystore.jks", ".npmrc", ".netrc", "credentials.json", "secrets.yaml",
		"service-account.json", "client_secret_123.json", ".ssh/config", "deploy/.aws/x", "secrets/readme.md", "a/.git-credentials", "vault.kdbx", ".htpasswd", "prod.env"} {
		if !secretName(n) {
			t.Errorf("%s should count as a secret", n)
		}
	}
	for _, n := range []string{".env.example", ".env.sample", "environment.md", "id_rsa_notes_are_here/readme.md", "keys.go", "secretary.txt", "src/token.go", "monkey", "docs/secrets.md", "public.crt", "keyboard.json", "credential_helper.go"} {
		if secretName(n) {
			t.Errorf("%s is no secret", n)
		}
	}
}

func TestSecretsStopThePack(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	keys := fakeKeys()
	repo := small(t, a.dir)
	origin := filepath.Join(a.dir, "origin.git")
	tgit(t, a.dir, "init", "-q", "--bare", origin)
	tgit(t, repo, "remote", "add", "origin", origin)
	find := func(o Options) []Finding {
		t.Helper()
		_, err := Prepare(context.Background(), o)
		s, ok := err.(*SecretsFound)
		if !ok || Word(err) != RefusedSecret {
			t.Fatalf("got %v", err)
		}
		for _, f := range s.Findings {
			for _, k := range keys {
				if strings.Contains(err.Error()+f.Path+f.Kind, k) {
					t.Fatal("the finding shows the secret")
				}
			}
		}
		return s.Findings
	}

	// 1. In files that are not committed: by content and by name.
	put(t, repo, "config/app.yaml", "a: 1\n"+keys["a GitHub token"]+"\n")
	put(t, repo, ".env", "COLOR=blue\n")
	o := options(a, b, repo)
	if f := find(o); len(f) != 2 || f[0].Path != ".env" || !f[0].Name || f[1].Path != "config/app.yaml" || f[1].Line != 2 || f[1].Commit {
		t.Fatalf("findings: %+v", f)
	}
	// The person says the name is harmless; the key stays a finding whatever they say.
	o.NamesOK = []string{".env"}
	if f := find(o); len(f) != 1 || f[0].Path != "config/app.yaml" {
		t.Fatalf("findings: %+v", f)
	}
	o.NamesOK = []string{".env", "config/app.yaml"}
	_, err := Prepare(context.Background(), o)
	refusedAs(t, err, RefusedBadName)
	// Left out by name, the rest goes.
	o.NamesOK, o.LeaveOut = []string{".env"}, []string{"config/"}
	if p, _ := pack(t, a, o); len(p.Manifest.Files) != 2 {
		t.Fatalf("files: %+v", p.Manifest.Files)
	}
	o.NamesOK, o.LeaveOut = []string{"README.md"}, []string{".env", "config/app.yaml"}
	_, err = Prepare(context.Background(), o)
	refusedAs(t, err, RefusedBadName)
	remove(t, repo, ".env")
	remove(t, repo, "config/app.yaml")

	// 2. In a commit that no remote has: leaving the file out cannot help, also when a later commit deleted it.
	put(t, repo, "old.txt", keys["an API key of an AI service"]+"\n")
	put(t, repo, "server.pem", "nothing in it\n")
	commit(t, repo, "add")
	remove(t, repo, "old.txt")
	remove(t, repo, "server.pem")
	tgit(t, repo, "add", "-A")
	tgit(t, repo, "commit", "-q", "-m", "gone again, "+keys["a GitLab token"])
	f := find(options(a, b, repo))
	var got []string
	for _, x := range f {
		if !x.Commit {
			t.Fatalf("not marked as committed: %+v", x)
		}
		got = append(got, x.Path)
	}
	slices.Sort(got)
	if strings.Join(got, "|") != messagePath+"|old.txt|server.pem" {
		t.Fatalf("findings: %+v", f)
	}
	o = options(a, b, repo)
	o.NamesOK = []string{"server.pem"}
	if f := find(o); len(f) != 2 {
		t.Fatalf("findings: %+v", f)
	}
	// Once it is on the remote the harm is done elsewhere; what others have already is not looked at again.
	tgit(t, repo, "push", "-q", "origin", "main")
	if _, raw := pack(t, a, options(a, b, repo)); len(raw) == 0 {
		t.Fatal("no pack")
	}
}

func TestNames(t *testing.T) {
	for _, p := range []string{"a", "a/b/c.txt", ".gitignore", ".github/workflows/x.yml", "git", "a.git", "git~10", "conx", "com", "com10.txt", "auxiliary", "ü/漢字 🙂.md", "a b", "-x", "--help", "~x", "$HOME", "a;b", "x'y", "#x"} {
		if err := CheckPath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range badPaths {
		if Word(CheckPath(p)) != RefusedBadName {
			t.Errorf("%q is let through", p)
		}
	}
	for _, pair := range [][2]string{{"README", "readme"}, {"straße", "STRAẞE"}, {"K", "\u212a"}, {"a/B/c", "A/b/d"}, {"É", "é"}, {"x", "x/y"}, {"x/y", "x"}, {"X/y", "x"}} {
		s := nameSet{}
		if err := s.add(pair[0]); err != nil {
			t.Fatal(err)
		}
		if Word(s.add(pair[1])) != RefusedCaseClash {
			t.Errorf("%q and %q", pair[0], pair[1])
		}
	}
	s := nameSet{}
	for _, p := range []string{"a/b", "a/c", "a/d/e", "b", "a.b", "ab"} {
		if err := s.add(p); err != nil {
			t.Error(err)
		}
	}
	for _, u := range []string{"https://github.com/me/x.git", "https://host.example:8443/a/b", "ssh://git@host/x", "ssh://host:22/x/y.git", "git@github.com:me/x.git"} {
		if cleanRemote(u) != u {
			t.Errorf("%s is a plain address", u)
		}
	}
	for _, u := range []string{"", "https://me@host/x", "https://me:pw@host/x", "https://host", "http://host/x", "git://host/x", "file:///x", "/x", "../x", "ext::sh -c x", "-oProxyCommand=x:y", "ssh://-oProxyCommand=x/y",
		"git@-host:x", "host:x", "git@host:-x", "https://host/x?token=y", "https://host/x#y", "https://host/x y", "https://host/x\n", "C:/x", strings.Repeat("a", 600)} {
		if cleanRemote(u) != "" {
			t.Errorf("%q is carried", u)
		}
	}
	for _, n := range []string{"x", ".teleport-x", "..", "a/b", "CON"} {
		want := n
		if checkName(n) != nil {
			want = "workspace"
		}
		if got := workspaceName("/some/" + n); n != "a/b" && n != ".." && got != want {
			t.Errorf("%q becomes %q", n, got)
		}
	}
	if d := size(5) + size(5<<10) + size(5<<20) + size(5<<30); d != "5 bytes5.0 KiB5.0 MiB5.0 GiB" {
		t.Error(d)
	}
	if short("") != "unknown" || short("abc") != "abc" || device(strings.Repeat("a", 64), "work") != "aaaaaaaaaaaa (work)" {
		t.Error("short")
	}
}

// What git prints is cut at a limit, whichever way the bytes come in: io.Copy looks for shortcuts around Write.
func TestCapWriter(t *testing.T) {
	const text = "0123456789"
	for _, tc := range []struct {
		max  int
		stop bool
		kept string
		over bool
	}{{20, false, text, false}, {10, false, text, false}, {4, false, "0123", true}, {0, false, "", true}, {10, true, text, false}, {4, true, "", true}} {
		w := &capWriter{max: tc.max, stop: tc.stop}
		_, err := io.Copy(w, strings.NewReader(text)) // a source with WriteTo
		if got := w.buf.String(); got != tc.kept || w.over != tc.over || (err != nil) != (tc.over && tc.stop) {
			t.Errorf("%+v: kept %q, over %t, %v", tc, got, w.over, err)
		}
		w = &capWriter{max: tc.max, stop: tc.stop}
		_, err = io.Copy(w, io.MultiReader(strings.NewReader(text[:4]), strings.NewReader(text[4:]))) // one without
		kept := tc.kept
		if tc.over && tc.stop {
			kept = "0123"
		}
		if got := w.buf.String(); got != kept || w.over != tc.over || (err != nil) != (tc.over && tc.stop) {
			t.Errorf("%+v in two parts: kept %q, over %t, %v", tc, got, w.over, err)
		}
	}
	var w any = &capWriter{}
	if _, ok := w.(io.ReaderFrom); ok {
		t.Error("io.Copy can go around the limit")
	}
}

// BenchmarkScan measures the secret scan, file by file as in a pack: on this module's own sources, where words such as
// "token" and "secret" are common, and on a megabyte of bytes without any pattern.
func BenchmarkScan(b *testing.B) {
	names, _ := filepath.Glob("../*/*.go")
	sources := map[string][]byte{}
	for _, n := range names {
		c, err := os.ReadFile(n)
		if err != nil {
			b.Fatal(err)
		}
		sources[n] = c
	}
	for name, files := range map[string]map[string][]byte{"sources": sources, "random": {"x": noise(1 << 20)}} {
		b.Run(name, func(b *testing.B) {
			total := 0
			for _, c := range files {
				total += len(c)
			}
			b.SetBytes(int64(total))
			for b.Loop() {
				for n, c := range files {
					scanContent(n, c)
				}
			}
		})
	}
}
