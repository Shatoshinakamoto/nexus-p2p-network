"""The fs-workspace toolkit as the Python node ships it (tools_v1; Python port of the Go node's ``toolkits.go``).

Purpose: describes the one built-in MCP toolkit the Python node can run for ``workspace_tool`` commands
(docs/features/node-workspace-tools.md): its files, their pinned SHA-256 digests, the pinned digest of its tool
manifest and, per tool, whether it writes, which arguments are workspace paths and whether it runs on project copies
only. ``toolhost.py`` uses this to start the toolkit and ``node.py`` to check a command before a call reaches it.

Inputs / trust boundaries: the toolkit files under ``p2pnode/toolkits/fs_workspace``. They come with the node's
source, but a file on disk can be changed after install, so every file is hashed before use and compared with the
digest pinned here; the checked bytes (not the files on disk) are what gets written to the private folder.

Security controls:
  - Integrity: per-file SHA-256 pins plus the manifest digest of the ``tools/list`` answer, which ``toolhost.py``
    compares after the handshake (NIST SI-7, SLSA, CWE-494, CWE-345). No toolkit can be added from configuration,
    downloaded or installed at run time (OWASP ASVS V1.14, NIST CM-7).
  - Extraction into a fresh ``mkdtemp`` folder (0700, random name) with files created ``O_EXCL`` and 0400, so nothing
    else can pre-create or change them between the check and the start (CWE-377, CWE-367, CWE-732).
  - The per-tool table lets the node check every path argument and refuse writes in read-only mode before a call
    reaches the toolkit (defense in depth, CWE-22).
  - ``manifest_digest`` re-encodes JSON exactly as Go's ``encoding/json`` does (sorted keys, HTML-safe escapes), so the
    same digest pins the toolkit for both nodes.

Dependencies: Python standard library only (``hashlib``, ``os``, ``shutil``, ``stat``, ``tempfile``).
"""
import hashlib
import os
import shutil
import stat
import sys
import tempfile

NAME = "fs-workspace"
VERSION = "1.4.0"
SERVER_NAME = "p2p-fs-workspace"
ENTRY = "server.mjs"
# The fs-workspace 1.4.0 tool manifest, pinned exactly as the Go node pins it (toolkits.go fsWorkspaceManifestSHA256).
MANIFEST_SHA256 = "e1c293fe5ab3a532af0e131788914604c79ff9927d1949d48e0cf25fa045a5a3"
# SHA-256 of every toolkit file (fs-workspace 1.4.0). tests/test_toolhost.py fails when a file changes, so a toolkit
# change always comes with reviewed digests here.
FILES = {
    "server.mjs": "2387662c0dffe4e2e6dc1ac64548e189fd2315c3dcac8fcf082b5979c149c001",
    "tools.mjs": "b6675e953d612f579c74c4949b3a653c56b0f761e7c6633a1dd27909acdc17c1",
    "paths.mjs": "02b6c086111fd24925ffb124bac4449093492e0f95529ad7301e7921e3af7db9",
    "extract.mjs": "5a65c64ae858e86a8f6d42eb9a307f60954ad773b114293c1a0354a9d75ea27b",
    "zip.mjs": "8a99d0e57abefa44a4a3216d96cf5cc6e1c8ba884acdf81412b3c51d233868b0",
    "glob.mjs": "5de0bebb943e46550be0b1977dcb0c93d5423dcfca5b946a977d962caf173ca4",
    "pdf.mjs": "fb4ec3eaa68f16476f1a9365d1c4ef86bb6b6c7a932df8d99d7e52159f377020",
    "snapshots.mjs": "baf1f0f1eb6e78b6a2a6f6da2c95de4cdcc7979b87a2811456180c4021094978",
    "diff.mjs": "650cba4f99280bd21cd75d52f4826787a2d88fe7e013b315b2112aa83d2b3b5d",
}
# The largest toolkit file read (all are far below it); a bigger file is refused unread (CWE-400).
MAX_FILE_BYTES = 1 << 20
SOURCE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "toolkits", "fs_workspace")

_ROOT = frozenset({"path"})


class Spec:
    """What the node knows about one tool before forwarding a call.

    Attributes:
        write (bool): the tool changes the workspace or this node's disk (refused when read-only).
        path_args (tuple[str]): argument names that hold workspace-relative paths.
        root_ok (frozenset[str]): path arguments that may be ``""`` (the workspace folder itself).
        copy_only (bool): the tool keeps data beside the workspace (snapshots), so it runs on ``prj-`` copies only,
            whose removal also removes that data (CWE-459).
    """

    __slots__ = ("write", "path_args", "root_ok", "copy_only")

    def __init__(self, write=False, path_args=(), root_ok=frozenset(), copy_only=False):
        self.write, self.path_args, self.root_ok, self.copy_only = write, tuple(path_args), root_ok, copy_only


# Mirrors fsWorkspaceKit() in the Go node's toolkits.go.
TOOLS = {
    "list_files": Spec(path_args=("path",), root_ok=_ROOT),
    "stat_file": Spec(path_args=("path",), root_ok=_ROOT),
    "read_file": Spec(path_args=("path",)),
    "search_text": Spec(path_args=("path",), root_ok=_ROOT),
    "find_files": Spec(path_args=("path",), root_ok=_ROOT),
    "file_info": Spec(path_args=("path",)),
    "extract_text": Spec(path_args=("path",)),
    "write_file": Spec(write=True, path_args=("path",)),
    "make_directory": Spec(write=True, path_args=("path",)),
    "move_path": Spec(write=True, path_args=("from", "to")),
    "delete_path": Spec(write=True, path_args=("path",)),
    # Snapshots are kept beside the copy (.snap-<id>); saving and dropping one write to this node's disk, so a
    # read-only node refuses them as well.
    "workspace_snapshot": Spec(write=True, copy_only=True),
    "workspace_restore": Spec(write=True, copy_only=True),
    "workspace_snapshots": Spec(copy_only=True),
    "workspace_snapshot_drop": Spec(write=True, copy_only=True),
    "workspace_diff": Spec(path_args=("path",), root_ok=_ROOT, copy_only=True),
}


def tool_names():
    """The toolkit's tool names, sorted."""
    return sorted(TOOLS)


class ToolkitError(Exception):
    """The toolkit files are missing, changed or could not be written (fixed message, no paths, CWE-209)."""


def read_files(source=SOURCE_DIR, pins=None):
    """Read every toolkit file and check it against its pinned SHA-256.

    Args:
        source (str): the folder holding the toolkit files.
        pins (dict[str, str] | None): file name -> SHA-256 hex; ``FILES`` by default (a test seam).
    Returns:
        dict[str, bytes]: file name -> checked content.
    Raises:
        ToolkitError: a file is missing, not a regular file, too large or does not match its pin.
    Security: opened with ``O_NOFOLLOW`` where available so a link planted in place of a file is refused (CWE-59);
    bounded reads (CWE-400); a mismatch keeps the tools off (NIST SI-7).
    """
    pins = FILES if pins is None else pins
    out = {}
    for name, want in pins.items():
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(os.path.join(source, name), flags)
        except OSError:
            raise ToolkitError("a toolkit file is missing") from None
        try:
            with os.fdopen(fd, "rb") as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise ToolkitError("a toolkit file is not a regular file")
                data = f.read(MAX_FILE_BYTES + 1)
        except OSError:
            raise ToolkitError("a toolkit file could not be read") from None
        if len(data) > MAX_FILE_BYTES or hashlib.sha256(data).hexdigest() != want:
            # SECURITY: a changed toolkit is never started (NIST SI-7, CWE-494).
            raise ToolkitError("a toolkit file does not match its pinned digest")
        out[name] = data
    return out


def extract(files, base):
    """Write the checked ``files`` into a new private folder under ``base`` and return its path.

    Security: ``tempfile.mkdtemp`` (0700, random name) and files created ``O_EXCL`` with mode 0400, so no other user or
    process can pre-create, replace or change them (CWE-377, CWE-732); a name with a folder part is refused (CWE-22).
    Raises ToolkitError; the half-written folder is removed.
    """
    try:
        d = tempfile.mkdtemp(prefix="p2p-toolkit-", dir=base)
    except OSError:
        raise ToolkitError("cannot create the toolkit folder") from None
    try:
        for name, data in files.items():
            if os.path.basename(name) != name or name in ("", ".", ".."):
                raise ToolkitError("invalid toolkit file name")
            fd = os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                         0o400)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
    except (OSError, ToolkitError) as e:
        remove_dir(d)
        if isinstance(e, ToolkitError):
            raise
        raise ToolkitError("cannot write the toolkit files") from None
    return d


def remove_dir(d):
    """Remove an extracted toolkit folder (its files are 0400, which Windows refuses to delete without a chmod)."""
    def _chmod_retry(func, path, _exc):
        try:
            os.chmod(path, 0o600)
            func(path)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(d, onexc=_chmod_retry)
    else:
        shutil.rmtree(d, onerror=_chmod_retry)


# ---- the manifest digest, encoded as Go's encoding/json encodes it ----
_GO_ESC = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t",
           "<": "\\u003c", ">": "\\u003e", "&": "\\u0026", " ": "\\u2028", " ": "\\u2029"}


def _go_str(s):
    out = ['"']
    for c in s:
        e = _GO_ESC.get(c)
        if e is not None:
            out.append(e)
        elif ord(c) < 0x20:
            out.append("\\u%04x" % ord(c))
        elif 0xD800 <= ord(c) <= 0xDFFF:
            out.append("�")  # Go replaces invalid UTF-8 (a lone surrogate here) with U+FFFD
        else:
            out.append(c)
    out.append('"')
    return "".join(out)


def _go_num(v):
    # Go decodes every JSON number into float64 and formats it like JavaScript does for the range a manifest uses
    # (integers and short decimals); anything else would have to be formatted by strconv, so it is refused.
    f = float(v)
    if f.is_integer() and abs(f) < 1e21:
        return str(int(f))
    r = repr(f)
    if "e" in r or "E" in r:
        raise ValueError("number out of the manifest's range")
    return r


def go_json(v):
    """``v`` encoded as Go's ``json.Marshal`` encodes the same value decoded into ``any``."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        return _go_str(v)
    if isinstance(v, (int, float)):
        return _go_num(v)
    if isinstance(v, list):
        return "[" + ",".join(go_json(x) for x in v) + "]"
    if isinstance(v, dict):
        # Go sorts map keys by their bytes (UTF-8); Python sorts by code point, which is the same order.
        return "{" + ",".join(_go_str(k) + ":" + go_json(v[k]) for k in sorted(v)) + "}"
    raise ValueError("not a JSON value")


def manifest_digest(tools):
    """``(sha256 hex, sorted names)`` of a ``tools/list`` answer's tool list, as the Go node's ``manifestOf``.

    Raises ValueError for a tool that is not an object or has no name.
    """
    if not isinstance(tools, list):
        raise ValueError("tools must be a list")
    names = []
    for t in tools:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t["name"]:
            raise ValueError("tool without a name")
        names.append(t["name"])
    return hashlib.sha256(go_json(tools).encode("utf-8")).hexdigest(), sorted(names)
