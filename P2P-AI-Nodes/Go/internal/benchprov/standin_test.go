package benchprov

// standin_test.go — the operator's runner that the tests use: this test program started again with a first argument of
// standinArg. It does what a shell script did before, so the tests that take a shard, run it, send the result and keep
// nothing also run on Windows. Inputs are the arguments the test wrote and the environment the provider gives a runner;
// it writes only in its working folder or a test's own temporary folder. A failed check exits 9, so the test sees a
// failed runner (fail closed). Test code only: nothing here is part of a built program. CWE-59 (linked result file),
// CWE-526 (no inherited secrets), CWE-117 (control characters in runner output).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const standinArg = "bench-standin"

// TestMain runs a stand-in runner when asked to, and the tests otherwise.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == standinArg {
		runStandin(os.Args[2], os.Args[3:])
		// A plain exit: os.Exit in a -race build waits a second first, for every runner the tests start.
		syscall.Exit(0)
	}
	os.Exit(m.Run())
}

// standin is the argv of a runner that does what, with args.
func standin(t *testing.T, what string, args ...string) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return append([]string{exe, standinArg, what}, args...)
}

// need ends the stand-in with status 9 when a check fails.
func need(ok bool, what string) {
	if !ok {
		fmt.Fprintln(os.Stderr, "stand-in check failed:", what)
		syscall.Exit(9)
	}
}

func write(name, content string) {
	need(os.WriteFile(name, []byte(content), 0o600) == nil, "write "+filepath.Base(name))
}

// modelFiles lists dir's files as "./a ./sub/b " in byte order; with weights, only model weight files.
func modelFiles(dir string, weights bool) string {
	var names []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if weights && filepath.Ext(p) != ".gguf" && filepath.Ext(p) != ".safetensors" {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		names = append(names, "./"+filepath.ToSlash(rel)+" ")
		return err
	})
	need(err == nil, "list the model folder")
	slices.Sort(names)
	return strings.Join(names, "")
}

func fileSHA(name string) string {
	b, err := os.ReadFile(name)
	need(err == nil, "read "+filepath.Base(name))
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func runStandin(what string, args []string) {
	ws, model := os.Getenv("NEXUS_BENCH_WORKSPACE"), os.Getenv("NEXUS_BENCH_MODEL_DIR")
	switch what {
	case "steps": // args: a file of steps the test wrote; it may rewrite it between runs
		b, err := os.ReadFile(args[0])
		need(err == nil, "read the steps")
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			step(strings.Split(line, "\t"))
		}
	case "sleep": // a long-lived child of a runner
		time.Sleep(5 * time.Minute)
	case "leave": // a child that is left running, and whether that child runs at low priority
		write("result.json", fmt.Sprintf(`{"left":%d,"low":%t}`, startChild().Process.Pid, lowPriority()))
	case "nothing":
	case "result":
		write("result.json", "{}\n")
	case "touch":
		write(args[0], "")
	case "ran": // leaves a mark that it was started
		write("ran", "")
		write("result.json", "{}\n")
	case "fail": // a partial file, then the exit status args[0]
		write("partial.txt", "partial\n")
		code, err := strconv.Atoi(args[0])
		need(err == nil, "exit status")
		syscall.Exit(code)
	case "slow":
		time.Sleep(30 * time.Second)
		write("result.json", "{}\n")
	case "link": // result.json as a link to another file
		need(os.Symlink(args[0], "result.json") == nil, "make a link")
	case "environment": // the job is in the environment, the provider's key is not
		need(os.Getenv("P2P_BENCH_KEY") == "", "the provider's key variable is set")
		for _, kv := range os.Environ() {
			need(!strings.Contains(kv, "sk-provider-secret"), "the provider's key is in the environment")
		}
		need(os.Getenv("NEXUS_BENCH_SUITE") == "gsm8k", "suite")
		cwd, err := os.Getwd()
		need(err == nil, "working folder")
		a, errA := os.Stat(cwd)
		b, errB := os.Stat(ws)
		need(errA == nil && errB == nil && os.SameFile(a, b), "not started in the workspace")
		for _, n := range []string{"HOME", "TMPDIR", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"} {
			need(os.Getenv(n) == ws, n+" is not the workspace")
		}
		write("result.json", fmt.Sprintf(`{"suite":"%s","cid":"%s"}`, os.Getenv("NEXUS_BENCH_SUITE"), os.Getenv("NEXUS_BENCH_MODEL_CID")))
		write("model.gguf", string(make([]byte, 64<<10))) // a leftover the provider must remove
	case "shard": // args: item shard, item shards
		need(os.Getenv("NEXUS_BENCH_SHARD") == args[0] && os.Getenv("NEXUS_BENCH_SHARDS") == args[1], "shard")
		write("result.json", "{}\n")
	case "hf-all": // args: revision, SHA-256 of model.safetensors
		need(model == filepath.Join(ws, "model"), "model folder")
		need(os.Getenv("NEXUS_BENCH_HF_REPO") == "acme/tiny" && os.Getenv("NEXUS_BENCH_HF_REVISION") == args[0], "repository")
		need(fileSHA(filepath.Join(model, "model.safetensors")) == args[1], "weights")
		b, err := os.ReadFile(filepath.Join(model, "sub", "b.gguf"))
		need(err == nil && strings.TrimRight(string(b), "\n") == "GGUF-bytes", "second file")
		need(modelFiles(model, false) == "./config.json ./model.safetensors ./sub/b.gguf ./tokenizer.json ", "files")
		write("result.json", "{}\n")
	case "hf-weights": // args: the weight files expected, and no others
		need(modelFiles(model, true) == args[0], "weight files")
		_, err := os.Stat(filepath.Join(model, "config.json"))
		need(err == nil, "config.json")
		write("result.json", "{}\n")
	case "hf-then-fail": // the download is there, then the runner fails
		_, err := os.Stat(filepath.Join("model", "config.json"))
		need(err == nil, "config.json")
		syscall.Exit(3)
	case "hf-report": // says what it saw
		write("result.json", fmt.Sprintf(`{"files":"%s","sha256":"%s"}`, modelFiles(model, false),
			fileSHA(filepath.Join(model, "model.safetensors"))))
	case "noisy": // control characters, a broken byte and no last line break
		fmt.Fprint(os.Stdout, "question 1\n")
		fmt.Fprint(os.Stderr, "red \x1b[31mtext\r2026/12/26 bench: a made-up line\x07\n")
		fmt.Fprint(os.Stdout, "bad \xff byte, and no line break at the end")
		syscall.Exit(7)
	default:
		need(false, "unknown stand-in "+what)
	}
}

// startChild starts another stand-in that only sleeps, with no output pipes, so it doesn't keep the runner's open.
func startChild() *exec.Cmd {
	exe, err := os.Executable()
	need(err == nil, "own path")
	c := exec.Command(exe, standinArg, "sleep", "") // #nosec G204 -- this test program with fixed arguments
	need(c.Start() == nil, "start a child")
	return c
}

// step does one line of a steps file: an operation and its values, separated by tabs. $NAME in a value is read from the
// environment the provider gave the runner; "-" for an unset one.
func step(f []string) {
	v := make([]string, len(f)-1)
	for i, a := range f[1:] {
		v[i] = os.Expand(a, func(n string) string {
			if s := os.Getenv(n); s != "" {
				return s
			}
			return "none"
		})
	}
	switch f[0] {
	case "copy":
		b, err := os.ReadFile(v[0])
		need(err == nil || os.IsNotExist(err), "read "+filepath.Base(v[0]))
		need(err == nil, "nothing to copy")
		write(v[1], string(b))
	case "answer": // the prepared answer for this suite and shard in folder v[0]; one for this model wins
		name := os.Getenv("NEXUS_BENCH_SUITE") + "-" + os.Getenv("NEXUS_BENCH_SHARD")
		if _, err := os.Stat(filepath.Join(v[0], os.Getenv("NEXUS_BENCH_MODEL_CID")+"-"+name)); err == nil {
			name = os.Getenv("NEXUS_BENCH_MODEL_CID") + "-" + name
		}
		step([]string{"copy", filepath.Join(v[0], name), "result.json"})
	case "write":
		write(v[0], v[1]+"\n")
	case "append":
		h, err := os.OpenFile(v[0], os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		need(err == nil, "open "+filepath.Base(v[0]))
		_, err = fmt.Fprintln(h, v[1])
		need(err == nil && h.Close() == nil, "append to "+filepath.Base(v[0]))
	case "wait-for": // until the file exists
		for _, err := os.Stat(v[0]); err != nil; _, err = os.Stat(v[0]) {
			time.Sleep(20 * time.Millisecond)
		}
	case "child": // start a long child, note its process id in v[0] and wait for it, as a script with a model server does
		c := startChild()
		write(v[0], strconv.Itoa(c.Process.Pid))
		_ = c.Wait()
	case "sleep":
		n, err := strconv.Atoi(v[0])
		need(err == nil, "seconds")
		time.Sleep(time.Duration(n) * time.Second)
	case "exit":
		n, err := strconv.Atoi(v[0])
		need(err == nil, "exit status")
		syscall.Exit(n)
	default:
		need(false, "unknown step "+f[0])
	}
}

// steps joins lines for a steps file; a line is one operation and its values.
func steps(lines ...[]string) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(strings.Join(l, "\t") + "\n")
	}
	return b.String()
}
