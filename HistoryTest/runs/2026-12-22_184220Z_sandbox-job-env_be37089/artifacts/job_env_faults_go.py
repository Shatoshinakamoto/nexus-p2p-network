#!/usr/bin/env python3
# Deliberate changes for the job environment of the sandbox runner (jobenv.go, codex.go, codex_windows.go, confine*.go).
# Each change takes one protection away in a COPY of the module; a named test must then fail. "windows" changes are built
# as a Windows test program and run under Wine.
import os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
SRC = sys.argv[1]  # P2P-AI-Nodes
WINERUN = sys.argv[2]
S = 'Go/internal/sandbox/'
MUT = [
 ('helper mode gets the job names', S+'confine.go', 'packJobEnv(env)\n', 'env\n', 'linux', 'TestHelperModesNever'),
 ('prefix not taken off (linux)', S+'confine_linux.go', 'unpackJobEnv(os.Environ())', 'os.Environ()', 'linux', 'TestConfined'),
 ('helper gets everything', S+'jobenv.go', '\t\tcase "PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT":\n', '\t\tdefault:\n', 'linux', 'TestHelperEnvIs'),
 ('unknown lines pass', S+'jobenv.go', 'runnerName != fromJob', 'true || runnerName != fromJob', 'linux', 'TestUnpack'),
 ('library names pass', S+'jobenv.go', 'return strings.HasPrefix(n, "CODEX_")', 'return false && strings.HasPrefix(n, "CODEX_")', 'linux', 'TestSandboxSetting'),
 ('names with case', S+'jobenv.go', 'n := strings.ToUpper(name)', 'n := name', 'linux', 'TestSandboxSetting'),
 ('request keeps library names', S+'codex.go', ' && !sandboxSetting(k)', '', 'linux', 'TestSandboxSetting'),
 ('log line not quoted', S+'codex.go', '"sandbox: %s: %q%s"', '"sandbox: %s: %s%s"', 'linux', 'TestHelperDetail'),
 ('log file created', S+'codex.go', 'os.O_WRONLY|os.O_APPEND, 0)', 'os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)', 'linux', 'TestHelperDetail'),
 ('command stays in the log', S+'codex.go', 'words := []string{baseName(bin)}', 'words := []string{}', 'linux', 'TestHelperDetail'),
 ('arguments stay in the log', S+'codex.go', 'words = append(words, argv[1:]...)', '_ = argv', 'linux', 'TestHelperDetail'),
 ('full path instead of file name', S+'codex.go', 'words := []string{baseName(bin)}', 'words := []string{bin}', 'linux', 'TestHelperDetail'),
 ('glibc names pass', S+'jobenv.go', '!strings.HasPrefix(kv, "GLIBC_")', 'true', 'linux', 'TestNativeEnv'),
 ('win: helper env not limited', S+'codex_windows.go', 'maxOut, helperEnv(os.Environ(), home, profile), detail)', 'maxOut, os.Environ(), detail)', 'windows', 'TestStepGives'),
 ('win: helper in the job folder', S+'codex_windows.go', 'cmd.Env, cmd.Dir = env, filepath.Dir(helper)', 'cmd.Env = env', 'windows', 'TestStepGives'),
 ('win: helper words in the step', S+'codex_windows.go', '\tcmd.Stderr = detail\n', '\tcmd.Stderr = os.Stderr\n\t_ = detail\n', 'windows', 'TestStepGives|TestFailedHelper'),
 ('win: command not handed on', S+'codex_windows.go', 'logHelperDetail(logFile, helper, bin, args[8:], ', 'logHelperDetail(logFile, helper, "", nil, ', 'windows', 'TestFailedHelper'),
 ('win: prefix not taken off', S+'codex_windows.go', 'args[8:], unpackJobEnv(os.Environ())', 'args[8:], os.Environ()', 'windows', 'TestStepGives'),
 ('win: helper mode gets the job names', S+'confine.go', 'packJobEnv(env)\n', 'env\n', 'windows', 'TestStepGives|TestHelperModes'),
 ('win: system folder not checked', S+'sys_windows.go', 'systemRootRe.MatchString(root)', 'root != ""', 'windows', 'TestSystemRoot'),
]
def one(i):
    name, f, a, b, osname, run = MUT[i]
    d = tempfile.mkdtemp(prefix='mutgo')
    try:
        for sub in ('Go', 'spec', 'winbox-codex/testdata'):
            shutil.copytree(os.path.join(SRC, sub), os.path.join(d, sub), symlinks=True)
        p = os.path.join(d, f); s = open(p).read()
        if s.count(a) != 1: return name, 'NOT APPLIED %d' % s.count(a)
        open(p, 'w').write(s.replace(a, b))
        cwd = os.path.join(d, 'Go')
        if osname == 'linux':
            r = subprocess.run(['go', 'test', './internal/sandbox', '-count=1', '-run', run], cwd=cwd, capture_output=True, text=True, timeout=300)
        else:
            exe = os.path.join(d, 't.exe')
            c = subprocess.run(['go', 'test', '-c', '-o', exe, './internal/sandbox'], cwd=cwd, capture_output=True, text=True, env=dict(os.environ, GOOS='windows', CGO_ENABLED='0'), timeout=300)
            if c.returncode: return name, 'BUILD ' + c.stderr[-300:]
            r = subprocess.run([WINERUN, exe, '-test.run', run, '-test.timeout', '60s'], cwd=os.path.join(cwd, 'internal/sandbox'), capture_output=True, text=True, timeout=120)
        out = r.stdout + r.stderr
        fails = [l.strip() for l in out.splitlines() if l.strip().startswith('--- FAIL')]
        if 'build failed' in out or '[setup failed]' in out: return name, 'BUILD ' + out[-300:]
        return name, ('caught: ' + '; '.join(x.split()[2] for x in fails)) if fails else 'NOT CAUGHT (exit %d) %s' % (r.returncode, out[-200:])
    finally:
        shutil.rmtree(d, ignore_errors=True)
bad = 0
with ThreadPoolExecutor(2) as ex:
    for name, res in ex.map(one, range(len(MUT))):
        print('%-40s %s' % (name, res), flush=True); bad += not res.startswith('caught')
print('Go: %d deliberate changes, not caught: %d' % (len(MUT), bad)); sys.exit(bool(bad))
