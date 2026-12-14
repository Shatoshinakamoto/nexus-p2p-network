// Identity key file: load or create the node's Ed25519 seed, owner-only (NODE-SPEC section 2.1).
//
// Purpose: the seed in identity_key_file is the node's signing secret (its peer id). This module is the only code that
// reads or writes it, so the TypeScript node handles the file like the Go, Python, Rust and C++ nodes.
//
// Inputs / trust boundaries: a path from the operator's config and whatever is at that path on disk. Another local
// account, or an older version of the node, may have created or changed the file, so its type, size, content and
// permissions are all checked. Output: the 32-byte seed.
//
// Security controls:
// - POSIX: create with O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600 (nothing at the path is opened or followed, CWE-59,
//   CWE-732); load through one fd (fstat, fchmod, read; CWE-367); O_NONBLOCK so a FIFO can't block start.
// - Windows: Node.js has no Win32 security API, so the module runs the built-in Windows PowerShell 5.1 from System32
//   (full path, so PATH can't plant another one, CWE-427) with a fixed script passed as -EncodedCommand. The path
//   reaches PowerShell only through an environment variable and -LiteralPath, never through the command text
//   (CWE-78). New files are created by .NET FileStream(CreateNew, FileShare.None, FileSecurity) with the protected
//   owner-only DACL D:P(A;;FA;;;<user SID>)(A;;FA;;;SY) applied atomically at creation; the seed goes to PowerShell
//   on stdin, not in the command line or environment (CWE-214). Loads refuse symlinks and junctions (lstat) and a
//   file swapped between the checks and the read (the same file id from lstat and from the open fd).
// - ACL rule (both): every allow ACE names this account, SYSTEM or Administrators; deny ACEs are fine; a NULL DACL
//   or another ACE type is unsafe. An unsafe file this account (or Administrators) owns is tightened with a warning;
//   any other owner is refused (deny by default; CWE-732; NIST SP 800-53 AC-6). If the check can't run, the node
//   doesn't start (fail closed).
// - 64 hex characters, at most 256 bytes (CWE-20); seed from node:crypto randomBytes (CSPRNG, CWE-330); fsync
//   before use; buffers that held the seed or its text are zeroed (strings can't be, see the feature page).
//
// Dependencies: Node.js built-ins only (node:fs, node:crypto, node:child_process).
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, openSync, readSync, unlinkSync, writeSync } from "node:fs";
import path from "node:path";

/** Largest key file accepted (64 hex characters plus room for whitespace). */
export const MAX_BYTES = 256;

/** The identity key file is unsafe, malformed or unreadable. The message never holds the seed or the content. */
export class KeyFileError extends Error {}

function fail(msg: string): never { throw new KeyFileError(`identity key file ${msg}`); }

/**
 * The seed from the file's bytes: exactly 64 hex characters, then optional whitespace.
 * SECURITY: strict allow-list (CWE-20); Buffer.from(hex) alone would silently stop at the first bad character.
 */
export function parseSeed(data: Buffer): Buffer {
  let n = data.length;
  while (n > 0 && [0x20, 0x09, 0x0d, 0x0a, 0x0b, 0x0c].includes(data[n - 1])) n--;
  if (n !== 64) fail("must hold 64 hex characters");
  for (let i = 0; i < n; i++) {
    const c = data[i];
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46))) fail("must hold 64 hex characters");
  }
  return Buffer.from(data.subarray(0, 64).toString("latin1"), "hex");
}

/** Loads the seed from `file`, or creates a new owner-only key file there when nothing is at the path. */
export function loadOrCreateSeed(file: string): Buffer {
  return process.platform === "win32" ? winLoadOrCreate(file) : posixLoadOrCreate(file);
}

function warn(file: string, what: string) {
  // The path is the operator's own config value, not network input.
  console.error(`warning: identity key file ${file} was ${what}. If other users could read it, rotate the key (this changes the node's peer id).`);
}

/** Reads at most MAX_BYTES + 1 bytes from fd and parses them; the buffer is zeroed afterwards. */
function readSeed(fd: number): Buffer {
  const buf = Buffer.alloc(MAX_BYTES + 1);
  try {
    let n = 0;
    for (;;) {
      const k = readSync(fd, buf, n, buf.length - n, null);
      if (k === 0) break;
      n += k;
      if (n === buf.length) break;
    }
    if (n > MAX_BYTES) fail("is too large");
    return parseSeed(buf.subarray(0, n));
  } finally {
    buf.fill(0);
  }
}

// ---- POSIX -------------------------------------------------------------------------------------------------------
function posixLoadOrCreate(file: string): Buffer {
  let fd: number;
  try {
    // SECURITY: open first and check the opened file with fstat, so the checked file is the read file (CWE-367).
    fd = openSync(file, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch (e: any) {
    if (e?.code === "ENOENT") return posixCreate(file);
    fail("cannot be opened");
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) fail("is not a regular file");
    if (st.mode & 0o077) {
      // Older versions created the file with the process umask (often 0644). Tighten a file this user owns, so
      // upgrades keep working, and say so; refuse one owned by someone else (deny by default).
      if (st.uid !== process.geteuid!()) fail("is accessible by group or others and owned by another user (chmod 600 it)");
      try { fchmodSync(fd, 0o600); } catch { fail("permissions can't be restricted (chmod 600 it)"); }
      warn(file, "accessible by group or others; permissions set to 0600");
    }
    if (st.size > MAX_BYTES) fail("is too large");
    return readSeed(fd);
  } finally {
    closeSync(fd);
  }
}

/** SECURITY: O_EXCL never opens or overwrites anything at the path and O_NOFOLLOW refuses a symlink, even a dangling
 * one (CWE-59); mode 0600 at creation (the umask can only remove bits); fsync before use; removed if writing fails. */
function posixCreate(file: string): Buffer {
  let fd: number;
  try {
    fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  } catch { fail("cannot be created"); }
  const seed = randomBytes(32);
  const text = Buffer.from(seed.toString("hex") + "\n", "latin1");
  try {
    let off = 0;
    while (off < text.length) off += writeSync(fd, text, off, text.length - off);
    fsyncSync(fd); // durable before use: a crash right after the first start must not lose the identity
    closeSync(fd);
  } catch {
    try { closeSync(fd); } catch { /* already closed */ }
    try { unlinkSync(file); } catch { /* nothing to remove */ }
    seed.fill(0);
    fail("cannot be written");
  } finally {
    text.fill(0);
  }
  return seed;
}

// ---- Windows -----------------------------------------------------------------------------------------------------
/** Well-known SIDs the ACL rule accepts besides the node's own account. */
const SYSTEM_SID = "S-1-5-18";
const ADMINISTRATORS_SID = "S-1-5-32-544";

/** What the check script reports about a key file. */
export interface AclReport { user: string; owner: string; nullDacl: boolean; aces: { type: string; sid: string }[] }

/**
 * Parses the check script's output (one `KEY value` per line). Unknown lines are refused, so a changed or broken
 * PowerShell can't make an unsafe file look safe (fail closed).
 */
export function parseAclReport(out: string): AclReport {
  const r: AclReport = { user: "", owner: "", nullDacl: false, aces: [] };
  for (const line of out.split(/\r?\n/)) {
    if (!line) continue;
    const m = /^(USER|OWNER|ACE) (\S+)(?: (\S+))?$/.exec(line) ?? (line === "NULLDACL" ? ["", "NULLDACL"] : null);
    if (!m) fail("permissions can't be checked (unexpected PowerShell output)");
    if (m[1] === "USER") r.user = m[2];
    else if (m[1] === "OWNER") r.owner = m[2];
    else if (m[1] === "NULLDACL") r.nullDacl = true;
    else r.aces.push({ type: m[2], sid: m[3] ?? "-" });
  }
  if (!/^S-1-[0-9-]+$/.test(r.user)) fail("permissions can't be checked (no user SID)");
  return r;
}

/** The ACL rule of NODE-SPEC 2.1: every allow ACE names the user, SYSTEM or Administrators; deny ACEs are fine. */
export function aclIsOwnerOnly(r: AclReport): boolean {
  if (r.nullDacl) return false;
  return r.aces.every((a) => a.type === "AccessDenied" || (a.type === "AccessAllowed" && [r.user, SYSTEM_SID, ADMINISTRATORS_SID].includes(a.sid)));
}

/** Whether the owner may have the file tightened: this account, or Administrators (elevated processes). */
export function ownerIsUs(r: AclReport): boolean { return r.owner === r.user || r.owner === ADMINISTRATORS_SID; }

// Fixed scripts: they read the path from $env:P2P_NODE_KEY_PATH and the seed text from stdin, never from their text.
const PS_PRELUDE = "$ErrorActionPreference = 'Stop'; $p = $env:P2P_NODE_KEY_PATH; " +
  "$u = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; " +
  "$ac = [System.Security.AccessControl.AccessControlSections]::Access; " +
  "$fs = New-Object System.Security.AccessControl.FileSecurity; " +
  "$fs.SetSecurityDescriptorSddlForm(\"D:P(A;;FA;;;$u)(A;;FA;;;SY)\", $ac); ";
// SECURITY: the ACL is read with [System.IO.File]::GetAccessControl (a .NET call) instead of the
  // Get-Acl cmdlet. Get-Acl lives in the Microsoft.PowerShell.Security module and needs an auto-import;
  // when the node is started from a shell whose PSModulePath also lists PowerShell 7 modules, the
  // Windows PowerShell 5.1 host fails with CouldNotAutoloadMatchingModule and every keyfile check
  // would report "permissions can't be checked". The .NET call needs no module and is identical output.
const PS_CHECK = "$ErrorActionPreference = 'Stop'; $p = $env:P2P_NODE_KEY_PATH; " +
  "$u = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; " +
  // Owner as well as Access: the SDDL must carry the owner, or the OWNER line is empty and the
  // parser refuses it (it needs a S-1-5-... SID). No cmdlet, so no module autoload under 5.1.
  "$sddl = [System.IO.File]::GetAccessControl($p, [System.Security.AccessControl.AccessControlSections]::Access -bor [System.Security.AccessControl.AccessControlSections]::Owner).GetSecurityDescriptorSddlForm('All'); " +
  "$sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddl); " +
  "\"USER $u\"; \"OWNER $($sd.Owner.Value)\"; " +
  "if ($null -eq $sd.DiscretionaryAcl) { 'NULLDACL' } else { foreach ($a in $sd.DiscretionaryAcl) { " +
  "if ($a -is [System.Security.AccessControl.KnownAce]) { \"ACE $($a.AceType) $($a.SecurityIdentifier.Value)\" } else { \"ACE $($a.AceType)\" } } }";
const PS_TIGHTEN = PS_PRELUDE + "[System.IO.File]::SetAccessControl($p, $fs)";
const PS_CREATE = PS_PRELUDE +
  "$t = [Console]::In.ReadLine(); if ($t -notmatch '^[0-9a-f]{64}$') { exit 3 }; " +
  "$b = [System.Text.Encoding]::ASCII.GetBytes($t + \"`n\"); " +
  "$s = New-Object System.IO.FileStream($p, [System.IO.FileMode]::CreateNew, [System.Security.AccessControl.FileSystemRights]::Write, " +
  "[System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::WriteThrough, $fs); " +
  "try { $s.Write($b, 0, $b.Length); $s.Flush($true) } finally { $s.Dispose(); [Array]::Clear($b, 0, $b.Length) }";

/** Hook for tests on Windows: runs one of the fixed scripts and returns its stdout. */
export const windowsShell = {
  run(script: string, file: string, input?: string): string {
    const ps = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    // SECURITY: fixed script, encoded so no quoting can change it; the path only travels in the environment.
    return execFileSync(ps, ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], {
      env: { ...process.env, P2P_NODE_KEY_PATH: path.resolve(file) }, input: input ?? "", encoding: "utf8", windowsHide: true, timeout: 30_000,
      stdio: ["pipe", "pipe", "pipe"],
    });
  },
};

/** The ACL report of a Windows file (for the Windows tests; the node itself uses it only inside winLoadOrCreate). */
export function windowsAclReport(file: string): AclReport { return parseAclReport(windowsShell.run(PS_CHECK, file)); }

function winLoadOrCreate(file: string, mayCreate = true): Buffer {
  let lst;
  try { lst = lstatSync(file, { bigint: true }); } catch (e: any) {
    if (e?.code === "ENOENT" && mayCreate) return winCreate(file);
    fail("cannot be opened");
  }
  // SECURITY: refuse a symlink or junction instead of following it (CWE-59); only a plain file is read.
  if (lst.isSymbolicLink() || !lst.isFile()) fail("is not a regular file");
  let fd: number;
  try { fd = openSync(file, "r"); } catch { fail("cannot be opened"); }
  try {
    const st = fstatSync(fd, { bigint: true });
    // SECURITY: the open file must be the file that lstat saw (no swap between the two, CWE-367).
    if (!st.isFile() || st.ino !== lst.ino || st.dev !== lst.dev) fail("is not a regular file");
    if (st.size > BigInt(MAX_BYTES)) fail("is too large");
    let report: AclReport;
    try { report = parseAclReport(windowsShell.run(PS_CHECK, file)); } catch (e) {
      if (e instanceof KeyFileError) throw e;
      fail("permissions can't be checked (PowerShell failed)");
    }
    if (!aclIsOwnerOnly(report)) {
      // Older versions created the file with inherited ACLs (often readable by Users). Tighten a file this user (or
      // Administrators) owns; refuse any other owner (deny by default).
      if (!ownerIsUs(report)) fail("is readable by other accounts and owned by another user (fix its ACL)");
      try { windowsShell.run(PS_TIGHTEN, file); } catch { fail("permissions can't be restricted (set an owner-only ACL)"); }
      warn(file, "readable by other accounts; its ACL is now owner-only");
    }
    return readSeed(fd);
  } finally {
    closeSync(fd);
  }
}

function winCreate(file: string): Buffer {
  const seed = randomBytes(32);
  try {
    // CreateNew fails if anything (a file, a link, a junction) is at the path; the DACL is set at creation.
    windowsShell.run(PS_CREATE, file, seed.toString("hex") + "\n");
  } catch {
    seed.fill(0);
    fail("cannot be created");
  }
  // Read it back through the normal load path, so the new file passes the same checks before the key is used.
  const back = winLoadOrCreate(file, false);
  if (!back.equals(seed)) { seed.fill(0); back.fill(0); fail("cannot be written"); }
  back.fill(0);
  return seed;
}
