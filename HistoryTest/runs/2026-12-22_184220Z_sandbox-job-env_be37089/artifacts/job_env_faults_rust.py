# Deliberate changes for p2p-winbox-codex: each takes one protection away in a COPY of the crate; a test must then fail.
# Usage: job_env_faults_rust.py <crate folder> linux|windows <folder with wine.sh>
import os, re, shutil, subprocess, sys, tempfile
SRC, which, HERE = sys.argv[1:4]
C, R = "src/contract.rs", "src/run_windows.rs"
LINUX = [
 ("case is not ignored", C, "    let n = name.to_ascii_uppercase();\n    n.starts_with(\"CODEX_\")", "    let n = name.to_string();\n    n.starts_with(\"CODEX_\")"),
 ("proxy names pass", C, ' || n.ends_with("_PROXY")', ''),
 ("first family passes", C, 'n.starts_with("CODEX_") || ', ''),
 ("second family passes", C, ' || n.starts_with("SBX_")', ''),
 ("nothing is left out", C, "    env.retain(|k, _| !is_library_setting(k));\n", ""),
 ("too much is left out", C, 'n.starts_with("CODEX_")', 'n.contains("CODEX")'),
 ("sign-in names stay", C, 'is_library_setting(n) || n.to_ascii_uppercase().starts_with("OPENAI_")', 'is_library_setting(n)'),
 ("sign-in names with case", C, 'n.to_ascii_uppercase().starts_with("OPENAI_")', 'n.starts_with("OPENAI_")'),
 ("count is wrong", C, "let env_left_out = sent - env.len();", "let env_left_out = 0 * sent;"),
]
WINDOWS = [
 ("nothing is left out", C, "    env.retain(|k, _| !is_library_setting(k));\n", ""),
 ("the last check is gone", R, "if WindowsSandboxProvisioningSettings::from_environment(profile, &env) != fixed_settings() {", "if false {"),
 ("local connections open", R, "allow_local_binding: false", "allow_local_binding: true"),
 ("expired password counts as usable", R, "f & (UF_ACCOUNTDISABLE | UF_PASSWORD_EXPIRED) == 0", "f & UF_ACCOUNTDISABLE == 0"),
 ("disabled account counts as usable", R, "f & (UF_ACCOUNTDISABLE | UF_PASSWORD_EXPIRED) == 0", "f & UF_PASSWORD_EXPIRED == 0"),
 ("missing account counts as usable", R, "flags.is_some_and(|f|", "flags.is_none_or(|f|"),
 ("always ready", R, "    codex_windows_sandbox::sandbox_setup_is_complete(home)\n        && codex", "    let _ = home;\n    true || codex"),
]
work = tempfile.mkdtemp(prefix="mutrs"); crate = os.path.join(work, "crate")
shutil.copytree(SRC, crate, ignore=shutil.ignore_patterns("target"))
for d, _, names in os.walk(crate):
    for n in names: os.utime(os.path.join(d, n))  # newer than any build in the shared target folder, so cargo builds this copy
env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0")
if which == "windows":
    env.update(CARGO_TARGET_DIR="/tmp/winchk/target", CC_x86_64_pc_windows_gnu="x86_64-w64-mingw32-gcc",
      CXX_x86_64_pc_windows_gnu="x86_64-w64-mingw32-g++", AR_x86_64_pc_windows_gnu="x86_64-w64-mingw32-ar",
      CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="x86_64-w64-mingw32-gcc")
else:
    env.update(CARGO_TARGET_DIR="/tmp/winmut/target")
def run():
    if which == "windows":
        p = subprocess.run(["cargo", "test", "--locked", "--target", "x86_64-pc-windows-gnu", "--no-run", "--bin", "p2p-winbox-codex"], cwd=crate, env=env, capture_output=True, text=True)
        if p.returncode: return "BUILD", p.stderr[-1500:]
        exe = re.search(r"\((/[^)]*\.exe)\)", p.stderr).group(1)
        q = subprocess.run([os.path.join(HERE, "wine.sh"), exe, "tests"], capture_output=True, text=True, env=dict(os.environ, T="60"))
        out = q.stdout + q.stderr
        if os.path.exists(exe): os.remove(exe)
    else:
        q = subprocess.run(["cargo", "test", "--locked", "--bin", "p2p-winbox-codex"], cwd=crate, env=env, capture_output=True, text=True)
        out = q.stdout + q.stderr
        if "error: could not compile" in out: return "BUILD", out[-1500:]
    return ("pass" if q.returncode == 0 else "fail"), " ".join(sorted(set(re.findall(r"test (\S+) \.\.\. FAILED", out))))
missed = 0; todo = WINDOWS if which == "windows" else LINUX
try:
    r, d = run(); print("unchanged:", r, d, flush=True)
    if r != "pass": sys.exit(1)
    for name, f, a, b in todo:
        p = os.path.join(crate, f); s = open(p).read()
        if s.count(a) != 1: print("NOT APPLIED", name, s.count(a)); missed += 1; continue
        open(p, "w").write(s.replace(a, b)); r, d = run(); open(p, "w").write(s)
        missed += r != "fail"; print(f"{'caught' if r == 'fail' else 'NOT CAUGHT ' + r}: {name}: {d}", flush=True)
finally:
    shutil.rmtree(work, ignore_errors=True)
print(f"Rust ({which}): {len(todo)} deliberate changes, not caught: {missed}"); sys.exit(bool(missed))
