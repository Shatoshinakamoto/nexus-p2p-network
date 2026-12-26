#!/usr/bin/env python3
"""release_app.py: build, sign, verify and upload the installers of the P2P-AI desktop apps.

Purpose
    Makes installers for the two Tauri desktop apps without GitHub Actions minutes, on the release
    operator's own machine, with the same trust model as scripts/release.py:
      * desktop  the P2P-AI desktop app (Node and Gateway views), P2P-AI-Desktop/app in this repo,
                 released on github.com/Shatoshinakamoto/nexus-p2p-network under the tag desktop-<version>;
      * ide      the P2P-AI IDE, the separate P2P-AI-IDE repository (--repo), released there under
                 the tag <version>.
    Subcommands:
      1. build   --platform windows (on Windows: NSIS setup .exe and, for final versions, .msi) or
                 --platform linux (on any host with Docker: .deb and .rpm, built in
                 deploy/Dockerfile.build.tauri-linux from a `git archive` of the release commit).
                 Before building it re-checks the licence gate and THIRD-PARTY-NOTICES.txt
                 (scripts/third_party_notices.py --check). It writes renamed installers, LICENSE,
                 NOTICE, the notices file, a CycloneDX SBOM (syft) and BUILD-INFO-<platform>.json into
                 dist/apps/<app>/<version>/. With --sign-thumbprint the Windows installers and the app
                 exe are Authenticode-signed by Tauri's bundler (signtool, SHA-256, RFC 3161 timestamp).
      2. sign    writes and cosign-signs SHA256SUMS over that folder (release.py sign --dir).
      3. verify  checks the signature with a public key, then every file (release.py verify --dir).
      4. upload  verifies first, then creates a DRAFT GitHub release with the gh CLI and uploads the
                 files. Publishing the draft stays a manual step for the owner.
    Docs: docs/commands/release-app.md; procedure: docs/features/desktop-installers.md.

Inputs and trust boundaries
    * Arguments (release operator, trusted). --version and --app are allow-list checked; the
      thumbprint must be 40 hex characters and the timestamp URL https (CWE-20, CWE-88).
    * The app repository: must be clean and HEAD tagged with the release tag unless --allow-dirty
      (test builds only), so an installer is always rebuilt from a reviewed commit (NIST CM-2).
    * COSIGN_PASSWORD (secret, environment only), handled by release.py; never printed.
    * gh CLI: uses the operator's existing `gh auth login`; this script never reads the token.
    * Tool output (git, cargo, npm, tauri, docker, gh) is parsed or shown, never executed.

Security controls
    * SLSA build integrity / SSDF PS.2, PS.3: installers from a tagged clean tree, SBOM, build info,
      signed SHA256SUMS; Authenticode when a certificate is configured (NIST SI-7).
    * Licence gate before every build (NIST SP 800-161 SR-3; docs/files/licence-review.md).
    * subprocess argument lists only, never a shell (CWE-78); file names in the release are fixed
      patterns, no spaces (they must pass release.py's SHA256SUMS name check, CWE-22).
    * The Linux build runs as UID 10001 with --cap-drop ALL and no-new-privileges, on a copy of the
      committed tree in a fresh Docker volume, so nothing outside that copy is writable (CIS Docker 5.3,
      5.25). Source, target/ and the crate cache stay on the Docker host's Linux filesystem, so Docker
      Desktop on Windows does not run cargo across the WSL/Windows file boundary.
    * Draft-only upload: nothing becomes public without the owner's click (NIST CM-3, change control).

Dependencies
    Python 3.9+ standard library; git; node 22 + npm and Rust (Windows builds; MSVC toolchain);
    docker (Linux builds, syft and cosign containers); gh (upload). Imports scripts/release.py for
    the shared signing and pinned tool images.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release  # same folder: shared run/tool_run/sign helpers, pinned tool images
import bench_kit  # same folder: checks the benchmark kit that an installer can ship (NBS-42)
import native_bin  # same folder: checks the built-in sandbox programs an installer ships (ADR-057)
import third_party_notices

ROOT = release.ROOT
ReleaseError = release.ReleaseError

# The two apps. "repo" None means this repository; otherwise --repo must point at a checkout.
APPS = {
    "desktop": {"app_dir": "P2P-AI-Desktop/app", "slug": "p2p-ai-desktop", "gh_repo": "Shatoshinakamoto/nexus-p2p-network",
                "tag_prefix": "desktop-", "own_repo": True, "title": "P2P-AI desktop app"},
    "ide": {"app_dir": "app", "slug": "p2p-ai-ide", "gh_repo": "Shatoshinakamoto/nexus-p2p-ide",
            "tag_prefix": "", "own_repo": False, "title": "P2P-AI IDE"},
}
PLATFORMS = ("windows", "linux")
THUMBPRINT_RE = re.compile(r"^[0-9A-Fa-f]{40}$")
URL_RE = re.compile(r"^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?$")
BUILDER_TAG = "p2p-ai-tauri-linux-builder:local"
# Docker volume that keeps downloaded crates between Linux builds, on the Docker host's Linux filesystem.
CARGO_CACHE_VOLUME = "p2p-ai-tauri-cargo"
# Installer file extension -> (folder under target/release/bundle, release file name suffix).
BUNDLES = {
    "nsis": (".exe", "windows-x64-setup.exe"),
    "msi": (".msi", "windows-x64.msi"),
    "deb": (".deb", "linux-amd64.deb"),
    "rpm": (".rpm", "linux-x86_64.rpm"),
}


def out_dir(app: str, version: str) -> Path:
    """dist/apps/<app>/<version>/ in this repository (git-ignored)."""
    return ROOT / "dist" / "apps" / app / version


def app_repo(app: str, repo: str | None) -> Path:
    """Return the git checkout that holds the app, checking --repo for the IDE."""
    if APPS[app]["own_repo"]:
        return ROOT
    if not repo:
        raise ReleaseError("--repo is required for --app ide (path of a P2P-AI-IDE checkout)")
    path = Path(repo).expanduser().resolve()
    if not (path / ".git").exists() or not (path / APPS[app]["app_dir"] / "src-tauri" / "tauri.conf.json").is_file():
        raise ReleaseError(f"{path} is not a P2P-AI-IDE checkout (no .git or app/src-tauri/tauri.conf.json)")
    return path


def check_tree(repo: Path, tag: str, allow_dirty: bool) -> str:
    """Return HEAD's commit and enforce a clean tree at the release tag (NIST CM-2, SSDF PS.3)."""
    commit = release.run(["git", "rev-parse", "HEAD"], cwd=repo).strip()
    dirty = release.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=repo).strip()
    tags = release.run(["git", "tag", "--points-at", "HEAD"], cwd=repo).split()
    if not allow_dirty:
        if dirty:
            raise ReleaseError(f"{repo.name} has uncommitted changes (or use --allow-dirty for a test build)")
        if tag not in tags:
            raise ReleaseError(f"HEAD of {repo.name} is not tagged {tag} (git tag -s {tag}), or use --allow-dirty")
    elif dirty or tag not in tags:
        print(f"WARNING: test build: tree {'dirty' if dirty else 'clean'}, tag {tag} "
              f"{'present' if tag in tags else 'missing'}. Do not upload it.")
    return commit


def check_conf_version(app_path: Path, version: str) -> dict:
    """Refuse a build whose tauri.conf.json version differs from the release version."""
    conf = json.loads((app_path / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
    if conf.get("version") != version[1:]:
        raise ReleaseError(f"tauri.conf.json version is {conf.get('version')!r}, expected {version[1:]!r}; "
                           "bump it (and Cargo.toml, package.json) in a reviewed commit first")
    return conf


def tool(name: str) -> str:
    """Resolve a host program (npm, npx, cargo) to its full path; Windows needs the .cmd shim."""
    found = shutil.which(name)
    if not found:
        raise ReleaseError(f"{name} not found on PATH")
    return found


def notices_gate(app_path: Path) -> None:
    """Run the licence gate and the notices freshness check (needs node_modules: npm ci first)."""
    rc = third_party_notices.main(["--app-dir", str(app_path), "--check"])
    if rc != 0:
        raise ReleaseError("licence gate or THIRD-PARTY-NOTICES.txt check failed (see above)")


def native_config(target_os: str) -> dict:
    """Tauri config overlay that ships the built-in sandbox programs as the resource folder native-bin/.

    Merged over tauri.conf.json with --config (JSON merge patch), so the resources already listed stay. Only the
    four fixed names are added (native_bin.file_names + SHA256SUMS); the app copies them into the setup after
    checking every hash (builtin::install_bundled).
    """
    names = native_bin.file_names(target_os) + [native_bin.SUMS]
    return {"bundle": {"resources": {f"native-bin/{n}": f"native-bin/{n}" for n in names}}}


def stage_native_bin(src: Path, target_os: str, dest: Path) -> dict:
    """Verify `src` (native_bin.verify) and copy it to `dest`; return {file: sha256} for BUILD-INFO.

    Security: the folder must hold exactly the programs (native_bin.file_names) and SHA256SUMS, all matching, before anything is
    copied (NIST SI-7, CWE-494); `dest` is emptied first so no stale program ships.
    """
    try:
        native_bin.verify(src, target_os)
    except native_bin.NativeBinError as exc:
        raise ReleaseError(f"--native-bin: {exc}") from exc
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    hashes = {}
    for n in native_bin.file_names(target_os) + [native_bin.SUMS]:
        shutil.copyfile(src / n, dest / n)
        hashes[n] = native_bin.sha256(dest / n)
    return hashes


def kit_config() -> dict:
    """Tauri config overlay that ships the benchmark kit as the resource folder bench-kit/; Tauri keeps its sub folders.

    One entry for the whole folder: the overlay is an argument on Windows, where a command line has little room.
    """
    return {"bundle": {"resources": {"bench-kit": "bench-kit"}}}


def stage_bench_kit(src: Path, target_os: str, dest: Path, test: bool) -> dict:
    """Verify `src` (bench_kit.verify) and copy it to `dest`; return what BUILD-INFO records about it.

    `test` says that this is a test build (--allow-dirty); only then may the kit be one too.
    Security: the folder must hold exactly the listed files, all matching, before anything is copied (NIST SI-7, CWE-494);
    `dest` is emptied first so no stale program ships. The app checks every file again before it uses the kit.
    """
    try:
        kit = bench_kit.verify(src, target_os)
    except native_bin.NativeBinError as exc:
        raise ReleaseError(f"--bench-kit: {exc}") from exc
    if kit["test_build"] and not test:
        raise ReleaseError("--bench-kit: this kit was made from changed files or with --prebuilt (or use --allow-dirty)")
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest)
    return {**kit, "sha256sums": native_bin.sha256(dest / bench_kit.SUMS)}


def build_windows(app_path: Path, bundles: list[str], thumbprint: str | None, ts_url: str | None,
                  extra_config: dict | None = None) -> Path:
    """Build the Windows installers in place and return Tauri's bundle folder.

    Security: the certificate is chosen by thumbprint from the operator's certificate store; the
    private key never passes through this script. Signing uses SHA-256 and an RFC 3161 timestamp.
    """
    if os.name != "nt":
        raise ReleaseError("--platform windows must run on Windows (MSVC toolchain, WiX and NSIS)")
    cmd = [tool("npx"), "tauri", "build", "--bundles", ",".join(bundles)]
    if thumbprint:
        # SECURITY: Authenticode through Tauri's bundler; digest SHA-256 (NIST SP 800-131A).
        cmd += ["--config", json.dumps({"bundle": {"windows": {
            "certificateThumbprint": thumbprint, "digestAlgorithm": "sha256", "timestampUrl": ts_url}}})]
    if extra_config:
        cmd += ["--config", json.dumps(extra_config)]
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable-x86_64-pc-windows-msvc")
    release.run(cmd, cwd=app_path, env=env, capture=False, timeout=7200)
    return cargo_target(app_path) / "release" / "bundle"


def cargo_target(app_path: Path) -> Path:
    """Cargo's target folder for the app's Tauri crate (it may sit at a workspace root)."""
    meta = json.loads(release.run([tool("cargo"), "metadata", "--format-version", "1", "--no-deps", "--offline",
                                   "--manifest-path", str(app_path / "src-tauri" / "Cargo.toml")]))
    return Path(meta["target_directory"])


def build_linux(repo: Path, app: str, bundles: list[str], cache: Path | None, work: Path,
                extra_config: dict | None = None) -> Path:
    """Build .deb/.rpm in the pinned builder image from a copy of the committed tree.

    Args:
        repo: the app's git checkout (trusted, operator-chosen); `git archive HEAD` of it is built.
        app: a key of APPS (allow-listed by argparse).
        bundles: Tauri bundle names, a subset of BUNDLES ("deb", "rpm").
        cache: optional host folder for the crate cache. None (the default) uses the Docker volume
            CARGO_CACHE_VOLUME instead.
        work: a caller-owned temporary folder on the host. Its folder stage/ holds the resource folders to ship
            (stage_native_bin, stage_bench_kit), if any.
        extra_config: the config overlay that names these folders (native_config, kit_config).

    Returns: the folder in `work` that holds one sub-folder per bundle.
    Raises: ReleaseError when a step fails or no bundle came out.

    Performance: the source tree, Cargo's target/ folder and (by default) the crate cache live in Docker
    volumes, i.e. on the Linux filesystem of the Docker host. On Windows, Docker Desktop runs containers in
    a WSL 2 VM, and a folder bind-mounted from a Windows drive is served across the Windows/Linux boundary (9P),
    which makes cargo's many small reads and writes very slow and triggers WSL's "I/O intensive operation
    like cargo on your Windows drives" warning
    (https://learn.microsoft.com/en-us/windows/wsl/filesystems#file-storage-and-performance-across-file-systems).
    Only the source tarball and the folders to ship go in, and the finished packages come out.

    Security: the container sees the tarball, an empty output folder, its own fresh build volume and
    the crate cache. It runs as UID 10001 with all capabilities dropped and no-new-privileges (CIS Docker
    4.1, 5.3, 5.25). The per-build volume has a random name and is always removed, so no state from one
    build leaks into the next (NIST SC-4); the crate cache holds only public crate sources, which Cargo
    re-checks against Cargo.lock's checksums (--locked) on every build (CWE-494).
    """
    print("==> build the Linux builder image")
    release.run([release.ctr(), "build", "-f", str(ROOT / "deploy" / "Dockerfile.build.tauri-linux"), "-t", BUILDER_TAG,
                 str(ROOT)], capture=False, timeout=3600)
    io_dir = work / "io"
    (io_dir / "bundle").mkdir(parents=True)
    # core.autocrlf=false: on Windows, git archive would otherwise write CRLF line endings into the Linux build tree.
    release.run(["git", "-c", "core.autocrlf=false", "archive", "--format=tar", "-o", str(io_dir / "src.tar"), "HEAD"],
                cwd=repo)
    # SECURITY: random per-build volume name from a CSPRNG (no collision with, or reuse of, another build's tree).
    build_volume = f"p2p-ai-tauri-build-{secrets.token_hex(6)}"
    if cache is None:
        cache_mount = f"type=volume,source={CARGO_CACHE_VOLUME},target=/home/builder/.cargo"
    else:
        # SECURITY-WARNING: an explicit host folder works but is slow on Windows (see Performance above).
        cache.mkdir(parents=True, exist_ok=True)
        cache_mount = f"type=bind,source={cache},target=/home/builder/.cargo"
    app_dir = APPS[app]["app_dir"]
    extra_step, extra_arg = "", ""
    if extra_config:
        # The verified folders and the config overlay go in through /io; the script copies them next to
        # tauri.conf.json. No name in this script comes from outside (CWE-78).
        (work / "stage").rename(io_dir / "stage")
        (io_dir / "extra.conf.json").write_text(json.dumps(extra_config), encoding="utf-8")
        extra_step = f"cp -R /io/stage/. /src/{app_dir}/src-tauri/ && "
        extra_arg = " --config /io/extra.conf.json"
    # The archive copy has no workspace above app/src-tauri in either repo, so target/ sits next to Cargo.toml;
    # /src/target is checked too in case that ever changes. Only the requested bundle folders are copied out.
    # Every value in this script is fixed or allow-listed (app_dir from APPS, bundle names from BUNDLES), and
    # it runs as an argument of `sh -ec`, never through a host shell (CWE-78).
    copy_out = " ".join(f'"$t/release/bundle/{b}"' for b in bundles)
    script = (f"tar -xf /io/src.tar -C /src && {extra_step}cd /src/{app_dir} && npm ci"
              f" && npx tauri build --bundles {','.join(bundles)}{extra_arg}"
              f" && for t in /src/{app_dir}/src-tauri/target /src/target; do"
              f' if [ -d "$t/release/bundle" ]; then cp -R {copy_out} /io/bundle/; exit 0; fi; done;'
              f" echo 'no bundle folder after the Linux build' >&2; exit 1")
    try:
        release.run([release.ctr(), "run", "--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                     "--user", "10001:10001", "--pids-limit", "4096", "--memory", "8g",
                     # Fresh named volume: Docker copies the image's /src (owned by UID 10001) into it on first use.
                     "--mount", f"type=volume,source={build_volume},target=/src",
                     "--mount", cache_mount,
                     "--mount", f"type=bind,source={io_dir},target=/io",
                     BUILDER_TAG, "sh", "-ec", script], capture=False, timeout=7200)
    finally:
        # SECURITY: always remove the per-build volume (no stale build trees, NIST SC-4); best effort, the
        # build result does not depend on it.
        subprocess.run([release.ctr(), "volume", "rm", "-f", build_volume], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False, timeout=300)
    bundle_dir = io_dir / "bundle"
    if not all((bundle_dir / b).is_dir() for b in bundles):
        raise ReleaseError("no bundle folder after the Linux build")
    return bundle_dir


def collect(bundle_dir: Path, bundles: list[str], slug: str, version: str, out: Path) -> list[str]:
    """Copy each built installer into `out` under a fixed, space-free name; return the names."""
    names = []
    for b in bundles:
        ext, suffix = BUNDLES[b]
        found = sorted((bundle_dir / b).glob(f"*{ext}"))
        if len(found) != 1:
            raise ReleaseError(f"expected one {ext} in {bundle_dir / b}, found {len(found)}")
        name = f"{slug}-{version}-{suffix}"
        shutil.copyfile(found[0], out / name)
        names.append(name)
        print(f"    {name}")
    return names


def write_sbom(app_path: Path, slug: str, version: str, out: Path) -> str:
    """CycloneDX SBOM of the app's locked dependencies (Cargo.lock, package-lock.json) via pinned syft."""
    name = f"{slug}-{version}.cdx.json"
    tmp = Path(tempfile.mkdtemp(prefix="p2p-sbom-"))
    try:
        # Only the lockfiles and manifests: the SBOM lists exactly what the lockfiles pin, and syft never
        # reads node_modules or build output.
        for rel in ("package.json", "package-lock.json", "src-tauri/Cargo.toml", "src-tauri/Cargo.lock"):
            src = app_path / rel
            if src.is_file():
                (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, tmp / rel)
        release.tool_run("syft", ["scan", "dir:/src", "--source-name", slug, "--source-version", version,
                                  "-o", f"cyclonedx-json=/out/{name}"],
                         [(tmp, "/src", True), (out, "/out", False)])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return name


def toolchain(cmd: list[str], cwd: Path) -> str:
    """One version line from a tool (for BUILD-INFO); '' if it is not installed."""
    try:
        return release.run(cmd, cwd=cwd, timeout=60).strip().splitlines()[0]
    except (ReleaseError, IndexError):
        return ""


def cmd_build(a: argparse.Namespace) -> None:
    """Build one platform's installers for one app into dist/apps/<app>/<version>/."""
    app, version = a.app, release.check_version(a.version)
    spec = APPS[app]
    repo = app_repo(app, a.repo)
    tag = spec["tag_prefix"] + version
    commit = check_tree(repo, tag, a.allow_dirty)
    app_path = repo / spec["app_dir"]
    check_conf_version(app_path, version)
    if a.sign_thumbprint and (not THUMBPRINT_RE.fullmatch(a.sign_thumbprint) or not a.timestamp_url
                              or not URL_RE.fullmatch(a.timestamp_url)):
        raise ReleaseError("--sign-thumbprint needs 40 hex characters and --timestamp-url an https URL")
    if a.sign_thumbprint and a.platform != "windows":
        raise ReleaseError("--sign-thumbprint applies to --platform windows only")
    if a.platform == "windows":
        # MSI (WiX) only accepts numeric versions, so release candidates ship the NSIS installer only.
        bundles = ["nsis"] + ([] if "-rc." in version else ["msi"])
    else:
        bundles = ["deb", "rpm"]
    if (a.native_bin or a.bench_kit) and app != "desktop":
        raise ReleaseError("--native-bin and --bench-kit apply to --app desktop only")
    out = out_dir(app, version)
    out.mkdir(parents=True, exist_ok=True)
    native_hashes: dict = {}
    kit: dict = {}

    def stage(folder: Path) -> dict | None:
        """Puts the verified resource folders into `folder`, next to tauri.conf.json; returns their config overlay."""
        resources = {}
        if a.native_bin:
            native_hashes.update(stage_native_bin(Path(a.native_bin), a.platform, folder / "native-bin"))
            resources |= native_config(a.platform)["bundle"]["resources"]
        if a.bench_kit:
            kit.update(stage_bench_kit(Path(a.bench_kit), a.platform, folder / "bench-kit", a.allow_dirty))
            resources |= kit_config()["bundle"]["resources"]
        return {"bundle": {"resources": resources}} if resources else None

    print(f"==> npm ci in {spec['app_dir']} (lockfile integrity hashes)")
    release.run([tool("npm"), "ci"], cwd=app_path, capture=False, timeout=1800)
    # The licence gate reads crate metadata offline, so the locked crates must be in the local cache.
    release.run([tool("cargo"), "fetch", "--locked", "--manifest-path", str(app_path / "src-tauri" / "Cargo.toml")],
                capture=False, timeout=1800)
    print("==> licence gate + notices check")
    notices_gate(app_path)
    if a.platform == "windows":
        # Staged next to tauri.conf.json (git-ignored), so the resource paths stay relative.
        bundle_dir = build_windows(app_path, bundles, a.sign_thumbprint, a.timestamp_url, stage(app_path / "src-tauri"))
        names = collect(bundle_dir, bundles, spec["slug"], version, out)
        builder = ""
    else:
        work = Path(tempfile.mkdtemp(prefix="p2p-tauri-linux-"))
        try:
            cache = Path(a.cache_dir).expanduser().resolve() if a.cache_dir else None
            bundle_dir = build_linux(repo, app, bundles, cache, work, stage(work / "stage"))
            names = collect(bundle_dir, bundles, spec["slug"], version, out)
            builder = release.run([release.ctr(), "image", "inspect", "--format", "{{.Id}}", BUILDER_TAG]).strip()
        finally:
            shutil.rmtree(work, ignore_errors=True)
    for src, dst in ((repo / "LICENSE", "LICENSE"), (repo / "NOTICE", "NOTICE"),
                     (app_path / "src-tauri" / third_party_notices.OUTPUT_NAME, third_party_notices.OUTPUT_NAME)):
        if src.is_file():
            shutil.copyfile(src, out / dst)
    print("==> SBOM")
    sbom = write_sbom(app_path, spec["slug"], version, out)
    info = {
        "app": app, "version": version, "tag": tag, "commit": commit, "platform": a.platform,
        "installers": names, "sbom": sbom, "authenticode": bool(a.sign_thumbprint),
        "test_build": bool(a.allow_dirty),
        "native_bin": native_hashes,
        "bench_kit": kit,
        "host": {"os": platform.system(), "machine": platform.machine()},
        "toolchain": {"rustc": toolchain(["rustc", "-V"], app_path) if a.platform == "windows" else "rust:1.93-bookworm (builder image)",
                      "node": toolchain([tool("node"), "-v"], app_path) if a.platform == "windows" else "node:22-bookworm-slim (builder image)",
                      "linux_builder_image": builder},
    }
    (out / f"BUILD-INFO-{a.platform}.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"built {len(names)} installer(s) into {out.relative_to(ROOT)}; next: release_app.py sign")


def release_args(a: argparse.Namespace, sub: str, *extra: str) -> list[str]:
    """Arguments for release.py's sign/verify on this app's folder."""
    return [sub, "--version", release.check_version(a.version), "--dir", str(out_dir(a.app, a.version)), *extra]


def cmd_sign(a: argparse.Namespace) -> None:
    """Write and cosign-sign SHA256SUMS over dist/apps/<app>/<version>/ (delegates to release.py)."""
    if release.main(release_args(a, "sign", "--key-dir", a.key_dir)) != 0:
        raise ReleaseError("signing failed")


def cmd_verify(a: argparse.Namespace) -> None:
    """Verify SHA256SUMS's signature and every file (delegates to release.py)."""
    if release.main(release_args(a, "verify", "--public-key", a.public_key)) != 0:
        raise ReleaseError("verification failed")


def cmd_upload(a: argparse.Namespace) -> None:
    """Verify, then create a draft GitHub release for the app's tag and upload every file.

    Security: verification runs first, so only a signed, intact folder is uploaded; the release
    stays a draft until the owner publishes it (NIST CM-3). gh uses the operator's own login.
    """
    cmd_verify(a)
    spec, version = APPS[a.app], a.version
    tag, out = spec["tag_prefix"] + version, out_dir(a.app, version)
    files = sorted(str(p) for p in out.iterdir() if p.is_file())
    gh = tool("gh")
    notes = out / ".release-notes.md"
    notes.write_text(
        f"{spec['title']} {version}\n\n"
        "Unsigned by Authenticode unless BUILD-INFO says otherwise: Windows may show a SmartScreen warning.\n"
        "Check the download first: SHA256SUMS is signed with the project's cosign key "
        "(docs/files/release-signing-key.pub in the P2P-AI repository):\n\n"
        "    cosign verify-blob --key release-signing-key.pub --bundle SHA256SUMS.sigstore.json "
        "--insecure-ignore-tlog=true SHA256SUMS\n    sha256sum -c SHA256SUMS --ignore-missing\n",
        encoding="utf-8", newline="\n")
    try:
        exists = subprocess.run([gh, "release", "view", tag, "--repo", spec["gh_repo"]], capture_output=True, check=False,
                                timeout=120).returncode == 0
        if not exists:
            print(f"==> create draft release {tag} on {spec['gh_repo']}")
            release.run([gh, "release", "create", tag, "--repo", spec["gh_repo"], "--draft", "--verify-tag",
                         "--title", f"{spec['title']} {version}", "--notes-file", str(notes)], capture=False)
        print(f"==> upload {len(files)} file(s)")
        # No --clobber: an asset that is already there is never silently replaced.
        release.run([gh, "release", "upload", tag, "--repo", spec["gh_repo"], *files], capture=False, timeout=3600)
    finally:
        notes.unlink(missing_ok=True)
    print(f"uploaded to the draft release {tag}; publish it on GitHub after a last look")


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and run one subcommand. Exit 0 on success, 1 on failure, 2 on usage."""
    ap = argparse.ArgumentParser(description="Build, sign, verify and upload the desktop app and IDE installers.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--app", required=True, choices=sorted(APPS), help="desktop (P2P-AI desktop app) or ide")
        p.add_argument("--version", required=True, help="release version, e.g. v0.1.0 or v0.1.0-rc.1")

    b = sub.add_parser("build", help="build one platform's installers")
    common(b)
    b.add_argument("--platform", required=True, choices=PLATFORMS)
    b.add_argument("--repo", help="P2P-AI-IDE checkout (required for --app ide)")
    b.add_argument("--sign-thumbprint", help="Authenticode certificate SHA-1 thumbprint in the Windows store (optional)")
    b.add_argument("--timestamp-url", help="RFC 3161 timestamp server URL of the certificate's CA (https)")
    b.add_argument("--cache-dir", default=None,
                   help=f"host folder for the Linux crate cache (default: Docker volume {CARGO_CACHE_VOLUME}; "
                        "a Windows folder is slow under Docker Desktop/WSL)")
    b.add_argument("--native-bin", default=None,
                   help="desktop only: folder from `native_bin.py build` on the target OS; ships the built-in "
                        "sandbox programs (checked against its SHA256SUMS)")
    b.add_argument("--bench-kit", default=None,
                   help="desktop only: folder from `bench_kit.py build` on the target OS; ships the benchmark provider "
                        "(checked against its SHA256SUMS)")
    b.add_argument("--allow-dirty", action="store_true", help="TEST BUILDS ONLY: allow uncommitted changes and a missing tag")
    s = sub.add_parser("sign", help="write and cosign-sign SHA256SUMS")
    common(s)
    s.add_argument("--key-dir", default="~/.p2p-ai-release")
    for name, helptext in (("verify", "verify a signed app release folder"), ("upload", "verify, then upload to a draft GitHub release")):
        v = sub.add_parser(name, help=helptext)
        common(v)
        v.add_argument("--public-key", default=str(ROOT / "docs" / "files" / "release-signing-key.pub"),
                       help="cosign public key (default: docs/files/release-signing-key.pub)")
    a = ap.parse_args(argv)
    try:
        {"build": cmd_build, "sign": cmd_sign, "verify": cmd_verify, "upload": cmd_upload}[a.cmd](a)
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
