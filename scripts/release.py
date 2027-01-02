#!/usr/bin/env python3
"""release.py: build, describe, sign and verify a P2P-AI release (images, SBOMs, checksums).

Purpose
    Makes a release that someone else can check without trusting the machine that built it:
      1. build     builds the release images from a clean, tagged checkout, with OCI labels
                   (version, git revision, source, licence) and a creation time taken from the
                   commit (SOURCE_DATE_EPOCH), tagged <prefix>-<image>:<version>.
      2. package   writes dist/<version>/: each image as a `docker save` tarball, an SPDX and a
                   CycloneDX SBOM per image (syft), the source tree (`git archive`) and
                   images.txt (image ids).
      3. publish   (optional) pushes the images to a registry, signs each pushed digest with
                   cosign and attaches its SPDX SBOM as a signed attestation.
      3b. scan     scans every saved image with trivy: a JSON report of all findings per image goes
                   into dist/<version>/scan/ (so users see them), and fixable HIGH/CRITICAL
                   findings fail the step, the same gate as CI.
      3c. products (after publish) writes dist/<version>/products/: one archive per product
                   (peer node, peer gateway) with that product's Compose folder from the release
                   commit, its images pinned to the published registry digests, and the start
                   commands (docs/features/release-products.md).
      3c2. manifest (after publish) writes dist/<version>/toolchain-manifest.json: for each sandbox
                   image, its published digest and the OS and toolchains the image itself reports
                   (deploy/probe-platform.sh run in the built image, no network), signed with cosign
                   (toolchain-manifest.sigstore.json). A gateway that pins cosign.pub uses it to
                   label runners of these images (docs/features/toolchain-manifests.md).
      3d. binaries cross-compiles the Go gateway, federation hub, node, sandbox runner and p2preach (static,
                   reproducible) for Linux/Windows/macOS on amd64/arm64 into
                   dist/<version>/binaries/, one archive per target.
      4. sign      writes SHA256SUMS over every file in dist/<version>/ and signs it with
                   cosign (SHA256SUMS.sigstore.json). Signing the checksum file signs every
                   image tarball and SBOM it lists.
      5. verify    checks the signature on SHA256SUMS with the public key, then every listed
                   file's SHA-256; with --images also the registry signatures and attestations.
    plus `keygen`, which creates the cosign key pair once, outside the repository.
    Runs on Windows, macOS and Linux: the only host tools are git, docker and Python. cosign
    and syft run as containers pinned by digest, so nothing is downloaded and installed on the
    host. Docs: docs/commands/release.md; procedure: docs/features/release-process.md.

Inputs and trust boundaries
    * Arguments (release operator, trusted) and the git checkout (must be clean and at the tag).
    * COSIGN_PASSWORD (secret, environment only): the passphrase of the encrypted cosign key.
      It is handed to the cosign container by name (`-e COSIGN_PASSWORD`), so its value never
      appears in a command line, `docker inspect` output or this script's output (CWE-214, CWE-532).
    * REGISTRY_USERNAME / REGISTRY_PASSWORD (secret, publish only): written to a private,
      temporary Docker config that only the cosign container reads, deleted afterwards.
    * The key directory (default ~/.p2p-ai-release): holds cosign.key (encrypted private key) and
      cosign.pub. The script refuses a key directory inside the repository (CWE-540).
    * Tool output (docker, git, cosign, syft) is parsed, never executed.
    * In `products`, published.txt (written by publish) is parsed with an allow-list; the bundled
      files come from the release commit through `git archive`, never from the working tree.
    * In `manifest`, the probe script's output comes from the image being released: it is parsed
      as JSON and every value is checked against the same allow-lists the gateway uses before it
      is signed; anything off stops the step instead of being dropped (CWE-20, CWE-345).
    * In `verify`, dist/<version>/ and SHA256SUMS are untrusted until the signature checks;
      file names in SHA256SUMS are allow-list checked before use (path traversal, CWE-22).

Security controls
    * SLSA build integrity / NIST SP 800-218 PS.2, PS.3: signed checksums, SBOM per image,
      provenance labels; release only from a clean tree at a matching tag (CM-2, CM-3).
    * NIST SP 800-57 / CWE-321, CWE-798: the signing key is encrypted, kept outside the repo and
      never logged; the passphrase comes from the environment only.
    * Tool containers are pinned by digest (CWE-494), run with `--cap-drop ALL`,
      `--security-opt no-new-privileges`, a read-only root, `--network none` whenever they do
      not need the network, and only the directories they need bind-mounted.
    * subprocess argument lists only, never a shell (CWE-78); version and image names are
      allow-list checked before use (CWE-88).
    * No transparency-log upload by default: a private project's artifact hashes and public key
      are not published to the public Rekor log. --tlog turns it on for public releases.

Dependencies
    Python 3.9+ standard library; git; docker (Docker Desktop, Docker Engine, or Podman with a
    docker-compatible CLI). Tool images: see TOOL_IMAGES below (pinned by digest).
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

# Same folder: the shared Docker/Podman choice (P2P_CONTAINER_ENGINE; docs/features/container-engines.md).
sys.path.insert(0, str(Path(__file__).resolve().parent))
import container_engine  # noqa: E402


def ctr() -> str:
    """The container command: "docker" or "podman" (P2P_CONTAINER_ENGINE, default auto, Docker first).

    With none installed it returns "docker", so the step fails with the usual "not found" message.
    """
    return container_engine.choose(fallback="docker")


def require_docker(step: str) -> None:
    """Refuse a step that needs Docker's buildx (multi-arch builds, BuildKit attestations) on Podman."""
    if container_engine.flavor(ctr()) != "docker":
        raise ReleaseError(f"{step} needs Docker with buildx; run it with P2P_CONTAINER_ENGINE=docker")

ROOT = Path(__file__).resolve().parents[1]

# SECURITY: tool images pinned by multi-arch index digest (CWE-494, SLSA). Update by looking up
# the new tag's digest (docs/commands/release.md, "Updating the tool images"), and record the
# change in docs/SECURITY-LOG.md.
TOOL_IMAGES = {
    "cosign": "ghcr.io/sigstore/cosign/cosign:v3.1.3@sha256:9e5c2f2edc34351160407ca3416c61855bdf9403c3c5936e0f0be7fc261611b8",
    # Same trivy release CI pins by binary hash (scripts/ci-install-scanners.sh).
    "trivy": "ghcr.io/aquasecurity/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c",
    "syft": "ghcr.io/anchore/syft:v1.55.0@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a",
    # Same Go toolchain image the Go gateway and node Dockerfiles build with (check-dockerfile-pins.py D1).
    "golang": "docker.io/library/golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf",
}

# The release images: name -> (build context, Dockerfile), both relative to the repo root.
IMAGES: dict[str, tuple[str, str]] = {
    "gateway": (".", "deploy/Dockerfile.gateway.go"),
    # The Go gateway is the only gateway image (ADR-031, 2026-11-17); the Python, Rust and TypeScript
    # gateway images were removed with their source.
    "node-python": (".", "deploy/Dockerfile.node.python"),
    "node-go": (".", "deploy/Dockerfile.node.go"),
    "node-rust": (".", "deploy/Dockerfile.node.rust"),
    "node-typescript": (".", "deploy/Dockerfile.node.typescript"),
    "node-cpp": (".", "deploy/Dockerfile.node.cpp"),
    "web": ("P2P-AI-Web/TypeScript", "P2P-AI-Web/TypeScript/Dockerfile"),
    "ingress": (".", "deploy/Dockerfile.ingress"),
    # p2pegress: the peer node's gateway relay (deploy/peer-node/compose.yml gateway-relay, 2026-11-12) and the
    # web runner's egress proxy. Every peer node runs it, so the peer-node archive lists it.
    "egress": (".", "deploy/Dockerfile.egress"),
    # P2P-AI-Stuns (ADR-032 phase 4): the public STUN server that registers with the master (deploy/stuns).
    "stuns": (".", "deploy/Dockerfile.stuns"),
    # Sandbox runner images (docs/features/sandbox-runner.md, docs/features/dev-images.md).
    "sandbox": (".", "deploy/Dockerfile.sandbox"),
    "sandbox-dev-core-debian12": (".", "deploy/Dockerfile.sandbox.dev-core-debian12"),
    "sandbox-dev-core-ubi9": (".", "deploy/Dockerfile.sandbox.dev-core-ubi9"),
    "sandbox-dev-core-ubuntu2604": (".", "deploy/Dockerfile.sandbox.dev-core-ubuntu2604"),
    "sandbox-dev-systems-debian12": (".", "deploy/Dockerfile.sandbox.dev-systems-debian12"),
    "sandbox-dev-data-debian12": (".", "deploy/Dockerfile.sandbox.dev-data-debian12"),
    "sandbox-dev-web-debian12": (".", "deploy/Dockerfile.sandbox.dev-web-debian12"),
    "sandbox-dev-systems-ubuntu2604": (".", "deploy/Dockerfile.sandbox.dev-systems-ubuntu2604"),
    "sandbox-dev-systems-ubi9": (".", "deploy/Dockerfile.sandbox.dev-systems-ubi9"),
    "sandbox-dev-data-ubuntu2604": (".", "deploy/Dockerfile.sandbox.dev-data-ubuntu2604"),
    "sandbox-dev-data-ubi9": (".", "deploy/Dockerfile.sandbox.dev-data-ubi9"),
}
# setup.sh --sandbox choices that are built on the volunteer's machine and never published: the opt-in
# Desktop Commander runner (docs/features/dev-images.md, "not a release image yet"; its npm tree still has one
# package without a declared licence, docs/files/dependency-licences.md). setup.sh builds it when the release
# lists no image for it.
SETUP_ONLY_SANDBOXES = ("desktop-commander-debian12",)

# SECURITY: allow-lists for values that reach docker/git arguments or file names (CWE-88, CWE-22).
VERSION_RE = re.compile(r"^v(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})(-rc\.[1-9]\d{0,2})?$")
PREFIX_RE = re.compile(r"^[a-z0-9]([a-z0-9._/-]{0,126}[a-z0-9])?(:[0-9]{1,5})?([a-z0-9._/-]{0,126}[a-z0-9])?$")
# Multi-arch publish (publish --platforms): the platforms BuildKit may build and the builder it uses.
PLATFORM_RE = re.compile(r"^linux/(amd64|arm64)$")
BUILDX_BUILDER = "p2p-ai-release"
# A line of published-platforms.txt: image, platform, per-platform digest, provenance predicate type.
PLATFORM_LINE_RE = re.compile(r"^([a-z0-9-]{1,64}) (linux/(?:amd64|arm64)) ([a-z0-9._/:-]{1,255}@sha256:[0-9a-f]{64}) (slsaprovenance1|slsaprovenance02)$")
SUMS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127}){0,2}$")
SOURCE_URL = "https://github.com/Shatoshinakamoto/nexus-p2p-network"
LICENSE = "Apache-2.0"
SUMS = "SHA256SUMS"
# cosign v3 signs with a "signing config" by default, which always includes the public Rekor
# transparency log. Offline (private) signing switches that off and the log upload with it.
NO_TLOG = ["--use-signing-config=false", "--tlog-upload=false"]
SUMS_BUNDLE = "SHA256SUMS.sigstore.json"
# Signed toolchain manifest of the sandbox images (docs/features/toolchain-manifests.md). The names
# are what the gateway's GATEWAY_TOOLCHAIN_MANIFEST_FILE / _BUNDLE_FILE default to.
MANIFEST_NAME = "toolchain-manifest.json"
MANIFEST_BUNDLE = "toolchain-manifest.sigstore.json"
MANIFEST_IMAGES = ("sandbox", "sandbox-dev-core-debian12", "sandbox-dev-core-ubi9", "sandbox-dev-core-ubuntu2604",
                   "sandbox-dev-systems-debian12", "sandbox-dev-data-debian12",
                   "sandbox-dev-web-debian12", "sandbox-dev-systems-ubuntu2604",
                   "sandbox-dev-systems-ubi9", "sandbox-dev-data-ubuntu2604", "sandbox-dev-data-ubi9")
# The same patterns the gateway applies to capability records and manifests (platform_caps.go);
# anything that does not match makes `manifest` fail rather than sign a strange value.
MF_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MF_WORD_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
MF_LANG_RE = re.compile(r"^[a-z][a-z0-9+#._-]{0,31}$")
MF_VERSION_RE = re.compile(r"^[0-9]{1,6}(\.[0-9]{1,6}){0,3}$")
MF_TOOL_RE = re.compile(r"^[a-z0-9][a-z0-9+._-]{0,31}$")
MF_OS_FAMILIES = ("linux", "windows", "darwin", "freebsd")

# The two release products (docs/platform-roadmap.md section 2, "Production packaging: two
# products"; docs/features/release-products.md). Each archive holds these repository paths, taken
# from the release commit with `git archive`, plus RELEASE-IMAGES.env and README-RELEASE.txt.
# Paths keep their place in the repository, so the relative references inside them (the
# compose files' ../.. build context, ../generate_env.py) still mean the same thing.
#   paths:  fixed, reviewed list (no globbing of the working tree).
#   images: release image name -> variable written to RELEASE-IMAGES.env.
# SECURITY: only committed files can be bundled, and product_member_ok() also refuses any
# secret-looking name, so a bundle never carries an operator's .env, keys or tokens (CWE-540).
# The peer-node archive also lists every signed sandbox runner image: deploy/peer-node/setup.sh and
# setup.ps1 read P2P_NODE_IMAGE_<LANG> for --lang and P2P_SANDBOX_IMAGE_<TOOLKIT> for --sandbox
# (base = the plain runner image "sandbox"; dev-core-ubi9 -> P2P_SANDBOX_IMAGE_DEV_CORE_UBI9).
def _sandbox_env_name(image: str) -> str:
    """RELEASE-IMAGES.env variable of a sandbox release image (the setup scripts use the same rule)."""
    toolkit = "base" if image == "sandbox" else image[len("sandbox-"):]
    return "P2P_SANDBOX_IMAGE_" + toolkit.upper().replace("-", "_")


PRODUCTS: dict[str, dict[str, object]] = {
    "peer-node": {
        "paths": ["LICENSE", "NOTICE", "deploy/peer-node"],
        "images": {
            "node-go": "P2P_NODE_IMAGE_GO",
            "node-python": "P2P_NODE_IMAGE_PYTHON",
            "node-rust": "P2P_NODE_IMAGE_RUST",
            "node-typescript": "P2P_NODE_IMAGE_TYPESCRIPT",
            "node-cpp": "P2P_NODE_IMAGE_CPP",
            # The gateway relay (and web proxy) image; setup.sh / setup.ps1 copy it to .env as P2P_EGRESS_IMAGE.
            "egress": "P2P_EGRESS_IMAGE",
            **{name: _sandbox_env_name(name) for name in MANIFEST_IMAGES},
        },
    },
    # Single-host bundle: the root docker-compose.yml stack (gateway, node, Ollama, web, ingress)
    # plus the HTTPS overlay and setup scripts of deploy/everything (docs/features/everything-bundle.md).
    "everything": {
        "paths": ["LICENSE", "NOTICE", "docker-compose.yml", "deploy/everything", "deploy/generate_env.py"],
        "images": {
            "gateway": "P2P_GATEWAY_IMAGE",
            "node-go": "P2P_NODE_IMAGE",
            "web": "P2P_WEB_IMAGE",
            "ingress": "P2P_INGRESS_IMAGE",
        },
    },
    # The public gateway plus its optional HTTPS web app (profile "web" of deploy/gateway/compose.yml:
    # the web app and its TLS front, the ingress image). The web images are listed when published.
    "peer-gateway": {
        "paths": ["LICENSE", "NOTICE", "deploy/gateway", "deploy/generate_env.py"],
        "images": {"gateway": "P2P_GATEWAY_IMAGE", "web": "P2P_WEB_IMAGE", "ingress": "P2P_INGRESS_IMAGE"},
    },
}
# Executable binaries (`binaries` command): the Go gateway, Go federation hub, Go node and the Go
# sandbox runner, cross-compiled static (CGO_ENABLED=0) for the targets users run. Entries are
# "<module>:<command>" with module gw = P2P-AI-Gateways/Go and node = P2P-AI-Nodes/Go. The
# sandbox runner is Linux only (it uses Linux namespaces/cgroups), so it is built for linux targets only.
# SECURITY: fixed lists, never taken from arguments or the environment (CWE-88).
BINARY_TARGETS = ["linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64", "darwin/amd64", "darwin/arm64"]
# Go module and build cache for `binaries`: a host folder on POSIX hosts, a Docker volume on Windows.
DEFAULT_GO_CACHE_DIR = "~/.cache/p2p-ai-gocache"
GO_CACHE_VOLUME = "p2p-ai-gocache"
# p2preach is the connectivity agent and, as `p2preach stuns`, the P2P-AI-Stuns server (ADR-032 phase 4).
BINARY_COMMANDS = ["gw:gateway", "gw:federation-hub", "node:p2pnode", "node:p2psandbox", "node:p2preach"]
LINUX_ONLY_COMMANDS = {"node:p2psandbox"}
# Runs inside the pinned golang container. Only constants from this file reach it. -trimpath,
# -buildvcs=false and an empty build id keep the bytes independent of the build path, so the same
# commit gives the same binary on the same toolchain image. Modules are verified against go.sum
# (-mod=readonly) and the Go checksum database.
BINARY_BUILD_SCRIPT = r"""
set -eu
export CGO_ENABLED=0 GOFLAGS=-mod=readonly GOCACHE=/cache/go-build GOMODCACHE=/cache/mod GOTELEMETRY=off
for t in $TARGETS; do
  os=${t%/*}; arch=${t#*/}; ext=""
  [ "$os" = windows ] && ext=.exe
  mkdir -p "/out/$os-$arch"
  for b in $COMMANDS; do
    mod=${b%%:*}; cmd=${b#*:}
    if [ "$os" != linux ]; then
      case " $LINUX_ONLY " in *" $b "*) continue;; esac
    fi
    if [ "$mod" = gw ]; then dir=/src/P2P-AI-Gateways/Go; else dir=/src/P2P-AI-Nodes/Go; fi
    (cd "$dir" && GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
       -o "/out/$os-$arch/$cmd$ext" "./cmd/$cmd")
  done
done
"""
# A registry reference pinned by digest, as publish writes it to published.txt.
PINNED_RE = re.compile(r"^[a-z0-9._/:-]{1,255}@sha256:[0-9a-f]{64}$")
# Archive member names: repository-style relative paths only (CWE-22).
MEMBER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(/[A-Za-z0-9._][A-Za-z0-9._-]{0,127}){0,15}$")
# SECURITY: names that hold secrets in this project's layouts (.env, secrets/enroll_token,
# tls/gateway.key, identity keys). They are git-ignored; refusing them here as well means a
# mistakenly committed secret stops the release instead of shipping in it (CWE-540, CWE-798).
SECRET_PARTS = {"secrets", "tls", ".env"}
SECRET_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".token")


class ReleaseError(Exception):
    """A step failed; the message is safe to print (no secrets)."""


def run(args: list[str], *, env: dict[str, str] | None = None, capture: bool = True,
        timeout: int = 3600, cwd: Path = ROOT) -> str:
    """Run a command (argument list, no shell) and return stdout.

    Args:
        args: program and arguments. Never passed to a shell (CWE-78).
        env: child environment (default: inherited).
        capture: capture stdout (True) or let it stream to the console (False, for builds).
        timeout: seconds before the command is killed (CWE-400).
        cwd: working directory.
    Returns:
        stdout as text ("" when not captured).
    Raises:
        ReleaseError: non-zero exit, timeout or missing program. The message names the program
            and shows the last stderr lines, which come from docker/git/cosign and hold no secrets
            (passphrases only travel through the environment).
    """
    try:
        proc = subprocess.run(args, cwd=cwd, env=env, timeout=timeout, check=False,
                              stdout=subprocess.PIPE if capture else None,
                              stderr=subprocess.PIPE if capture else None)
    except FileNotFoundError:
        raise ReleaseError(f"{args[0]} not found on PATH") from None
    except subprocess.TimeoutExpired:
        raise ReleaseError(f"{args[0]} {args[1] if len(args) > 1 else ''} timed out") from None
    if proc.returncode != 0:
        tail = ""
        if capture and proc.stderr:
            tail = "\n".join(proc.stderr.decode("utf-8", "replace").strip().splitlines()[-5:])
        raise ReleaseError(f"{' '.join(args[:3])} ... exited {proc.returncode}\n{tail}".rstrip())
    return proc.stdout.decode("utf-8", "replace") if capture and proc.stdout is not None else ""


def check_version(version: str) -> str:
    """Return `version` if it is vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N, else raise."""
    if not VERSION_RE.fullmatch(version):
        raise ReleaseError("version must look like v1.2.3 or v1.2.3-rc.1")
    return version


def check_prefix(prefix: str) -> str:
    """Return the image name prefix (e.g. p2p-ai or ghcr.io/owner/p2p-ai) if valid, else raise."""
    if not PREFIX_RE.fullmatch(prefix) or ".." in prefix or "//" in prefix:
        raise ReleaseError("invalid --prefix (lowercase registry/repository path, e.g. ghcr.io/owner/p2p-ai)")
    return prefix


def select_images(names: str | None) -> list[str]:
    """Parse --images a,b,c against IMAGES (default: all)."""
    if not names:
        return list(IMAGES)
    chosen = [n.strip() for n in names.split(",") if n.strip()]
    unknown = [n for n in chosen if n not in IMAGES]
    if unknown or not chosen:
        raise ReleaseError(f"unknown image(s): {', '.join(unknown) or '(none)'}; known: {', '.join(IMAGES)}")
    return chosen


def image_ref(prefix: str, name: str, version: str) -> str:
    """The release tag of one image: <prefix>-<name>:<version>."""
    return f"{prefix}-{name}:{version}"


def dist_dir(version: str) -> Path:
    """dist/<version>/ in the repository (git-ignored)."""
    return ROOT / "dist" / version


def release_dir(a: argparse.Namespace, version: str) -> Path:
    """The folder `sign` works on: --dir when given (inside dist/, e.g. dist/apps/<app>/<version>/
    from release_app.py), else dist/<version>/.

    Security: --dir must resolve inside this repository's dist/ folder, so signing can never be
    pointed at an arbitrary folder and sign files nobody meant to release (CWE-22).
    """
    if not getattr(a, "dir", None):
        return dist_dir(version)
    d = Path(a.dir).resolve()
    try:
        d.relative_to((ROOT / "dist").resolve())
    except ValueError:
        raise ReleaseError("--dir must be inside this repository's dist/ folder") from None
    return d


def git_state(version: str, allow_dirty: bool) -> tuple[str, int]:
    """Return (commit, commit time) and enforce a clean tree at the release tag.

    Security:
        A release must be reproducible from a reviewed commit (NIST CM-2, SSDF PS.3): the tree
        must be clean and, unless --allow-dirty (for test runs only), HEAD must carry the tag.
    """
    commit = run(["git", "rev-parse", "HEAD"]).strip()
    when = int(run(["git", "log", "-1", "--format=%ct"]).strip())
    dirty = run(["git", "status", "--porcelain", "--untracked-files=no"]).strip()
    tags = run(["git", "tag", "--points-at", "HEAD"]).split()
    if not allow_dirty:
        if dirty:
            raise ReleaseError("the working tree has uncommitted changes (commit them, or --allow-dirty for a test run)")
        if version not in tags:
            raise ReleaseError(f"HEAD is not tagged {version} (git tag -s {version}), or use --allow-dirty for a test run")
    elif dirty or version not in tags:
        print(f"WARNING: test release: tree {'dirty' if dirty else 'clean'}, tag {version} "
              f"{'present' if version in tags else 'missing'}. Do not publish it.")
    return commit, when


def tool_run(tool: str, args: list[str], mounts: list[tuple[Path, str, bool]], *,
             network: bool = False, env_names: tuple[str, ...] = (), env_values: dict[str, str] | None = None,
             child_env: dict[str, str] | None = None, capture: bool = True,
             volumes: list[tuple[str, str]] = ()) -> str:
    """Run cosign, syft, trivy or the Go toolchain in its pinned container.

    Args:
        tool: key of TOOL_IMAGES.
        args: arguments after the image (the tool's own command line).
        mounts: (host path, container path, read_only) bind mounts.
        network: give the container network access (registry pushes); default none.
        env_names: environment variables passed through by name only, so secret values are not
            in the docker command line or `docker inspect` (CWE-214).
        env_values: non-secret variables to set.
        child_env: environment of the docker CLI process (must hold the env_names values).
        capture: capture stdout.
        volumes: (Docker named volume, container path) read-write mounts. Used for build caches on
            Windows hosts: Docker Desktop runs containers in a WSL 2 VM, where a bind-mounted Windows
            folder is slow for many small files; a volume stays on the VM's Linux filesystem.
    Security:
        --cap-drop ALL, no-new-privileges, read-only root with a tmpfs HOME, --network none
        unless needed, and only the given directories mounted (CIS Docker 5.3, 5.12, 5.25, 5.31).
    """
    engine = ctr()
    cmd = [engine, "run", "--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--read-only", "--tmpfs", "/tmp", "-e", "HOME=/tmp", "--pids-limit", "256", "--memory", "2g"]
    if not network:
        cmd += ["--network", "none"]
    keep_id = container_engine.userns_args(engine)
    if keep_id:
        # Rootless Podman: the caller's uid inside, so output files stay the caller's (not a sub-uid).
        cmd += keep_id
    elif hasattr(os, "getuid"):
        # POSIX hosts: write output files as the invoking user, not root (CIS Docker 4.1).
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
    for host, target, ro in mounts:
        # --mount handles Windows drive letters (D:\...) that the short -v syntax splits on ':'.
        spec = f"type=bind,source={host},target={target}" + (",readonly" if ro else "")
        cmd += ["--mount", spec]
    for name, target in volumes:
        # SECURITY: volume names come from constants in this file, never from arguments (CWE-88).
        cmd += ["--mount", f"type=volume,source={name},target={target}"]
    for name in env_names:
        cmd += ["-e", name]
    for name, value in (env_values or {}).items():
        cmd += ["-e", f"{name}={value}"]
    cmd.append(TOOL_IMAGES[tool])
    return run(cmd + args, env=child_env, capture=capture)


def require_password() -> dict[str, str]:
    """Return an environment that carries COSIGN_PASSWORD, or raise if it is missing or weak.

    Security: at least 16 characters (NIST SP 800-63B length over composition); read from the
    environment only and never printed.
    """
    pw = os.environ.get("COSIGN_PASSWORD", "")
    if len(pw) < 16:
        raise ReleaseError("set COSIGN_PASSWORD (at least 16 characters) in the environment")
    return dict(os.environ)


def check_key(kd: Path, env: dict[str, str]) -> None:
    """Fail early unless COSIGN_PASSWORD unlocks cosign.key and it matches cosign.pub.

    `publish` pushes before it signs, so a wrong passphrase used to leave an unsigned image in the
    registry (found on the first PC run, 2026-11-17). This decrypts the key in the pinned cosign
    container (no network) and compares the public key it derives with cosign.pub, before anything
    is built or pushed.
    Security: fail closed (NIST SI-7); the passphrase goes to cosign by name only (CWE-214).
    """
    if not (kd / "cosign.key").is_file() or not (kd / "cosign.pub").is_file():
        raise ReleaseError(f"no cosign.key / cosign.pub in {kd}; run `release.py keygen` first")
    try:
        derived = tool_run("cosign", ["public-key", "--key", "/keys/cosign.key"], [(kd, "/keys", True)],
                           env_names=("COSIGN_PASSWORD",), child_env=env)
    except ReleaseError:
        raise ReleaseError("COSIGN_PASSWORD does not unlock cosign.key (wrong passphrase?); nothing was pushed") from None
    if "".join(derived.split()) != "".join((kd / "cosign.pub").read_text(encoding="utf-8").split()):
        raise ReleaseError("cosign.key does not match cosign.pub in the key directory; nothing was pushed")


def key_dir(path: str) -> Path:
    """Resolve the key directory and refuse one inside the repository (CWE-540)."""
    kd = Path(path).expanduser().resolve()
    try:
        kd.relative_to(ROOT)
    except ValueError:
        return kd
    raise ReleaseError("the key directory must be outside the repository")


# ---------------------------------------------------------------- subcommands

def cmd_keygen(a: argparse.Namespace) -> None:
    """Create cosign.key (encrypted with COSIGN_PASSWORD) and cosign.pub in the key directory."""
    kd = key_dir(a.key_dir)
    if (kd / "cosign.key").exists():
        raise ReleaseError(f"{kd / 'cosign.key'} already exists; refusing to overwrite a signing key")
    kd.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(kd, 0o700)  # SECURITY: owner-only key directory (NIST SP 800-57, CWE-732).
    env = require_password()
    tool_run("cosign", ["generate-key-pair", "--output-key-prefix", "/keys/cosign"],
             [(kd, "/keys", False)], env_names=("COSIGN_PASSWORD",), child_env=env)
    if os.name != "nt":
        os.chmod(kd / "cosign.key", 0o600)
    else:
        print("NOTE: on Windows, restrict the key folder to your account (commands: docs/commands/release.md).")
    print(f"created {kd / 'cosign.key'} (encrypted) and {kd / 'cosign.pub'}")
    print("Back up cosign.key and its passphrase separately (password manager or offline media).")
    print("Publish cosign.pub where users get the release (it is not secret).")


def cmd_build(a: argparse.Namespace) -> None:
    """Build every selected image with OCI provenance labels and the release tag."""
    version, prefix = check_version(a.version), check_prefix(a.prefix)
    commit, when = git_state(version, a.allow_dirty)
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(when))
    created = run(["git", "log", "-1", "--format=%cI"]).strip()
    for name in select_images(a.images):
        context, dockerfile = IMAGES[name]
        ref = image_ref(prefix, name, version)
        print(f"==> build {ref}")
        labels = {
            "org.opencontainers.image.title": f"p2p-ai-{name}",
            "org.opencontainers.image.version": version,
            "org.opencontainers.image.revision": commit,
            "org.opencontainers.image.source": SOURCE_URL,
            "org.opencontainers.image.licenses": LICENSE,
            "org.opencontainers.image.created": created,
        }
        cmd = [ctr(), "build", "-f", str(ROOT / dockerfile), "-t", ref]
        for k, v in labels.items():
            cmd += ["--label", f"{k}={v}"]
        cmd.append(str(ROOT / context))
        run(cmd, env=env, capture=False, timeout=7200)


def cmd_package(a: argparse.Namespace) -> None:
    """Write image tarballs, SBOMs, the source archive and images.txt into dist/<version>/."""
    version, prefix = check_version(a.version), check_prefix(a.prefix)
    commit, _ = git_state(version, a.allow_dirty)
    out = dist_dir(version)
    (out / "images").mkdir(parents=True, exist_ok=True)
    (out / "sbom").mkdir(parents=True, exist_ok=True)
    lines = []
    for name in select_images(a.images):
        ref = image_ref(prefix, name, version)
        image_id = run([ctr(), "image", "inspect", "--format", "{{.Id}}", ref]).strip()
        if re.fullmatch(r"[0-9a-f]{64}", image_id):
            image_id = "sha256:" + image_id  # Podman prints the id without the algorithm prefix
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            raise ReleaseError(f"unexpected image id for {ref}")
        tar = out / "images" / f"{name}.tar"
        print(f"==> save {ref} -> {tar.relative_to(ROOT)}")
        run([ctr(), "image", "save", "-o", str(tar), ref], timeout=3600)
        print(f"==> sbom {name}")
        # SECURITY: syft reads the saved tarball, not the Docker socket, and has no network.
        tool_run("syft", ["scan", f"docker-archive:/in/{name}.tar", "--quiet",
                          "-o", f"spdx-json=/out/{name}.spdx.json",
                          "-o", f"cyclonedx-json=/out/{name}.cdx.json"],
                 [(out / "images", "/in", True), (out / "sbom", "/out", False)],
                 env_values={"SYFT_CHECK_FOR_APP_UPDATE": "false"})
        lines.append(f"{name} {ref} {image_id}")
    src = out / f"p2p-ai-{version}-src.tar.gz"
    print(f"==> source archive {src.relative_to(ROOT)}")
    run(["git", "archive", "--format=tar.gz", f"--prefix=p2p-ai-{version}/", "-o", str(src), commit])
    (out / "images.txt").write_text(
        f"# P2P-AI {version}, commit {commit}\n# name tag image-id (config digest)\n" + "\n".join(lines) + "\n",
        encoding="utf-8", newline="\n")
    print(f"packaged {len(lines)} image(s) in {out.relative_to(ROOT)}")


def cmd_scan(a: argparse.Namespace) -> None:
    """Scan each saved image tarball with trivy; fail on fixable HIGH/CRITICAL findings.

    Security:
        NIST RA-5 / SI-2, SSDF RV.1.1: the exact artifacts being released are scanned, not an
        earlier build. trivy reads the tarball (no Docker socket). It needs the network only to
        download its vulnerability database, cached in --cache-dir between runs.
    """
    version = check_version(a.version)
    out = dist_dir(version)
    cache = Path(a.cache_dir).expanduser().resolve()
    cache.mkdir(parents=True, exist_ok=True)
    (out / "scan").mkdir(parents=True, exist_ok=True)
    failed = []
    for name in select_images(a.images):
        if not (out / "images" / f"{name}.tar").is_file():
            raise ReleaseError(f"no images/{name}.tar; run `release.py package` first")
        mounts = [(out / "images", "/in", True), (out / "scan", "/out", False), (cache, "/cache", False)]
        # trivy's default 5-minute analysis timeout is too short for the toolchain images (the Rust
        # libraries of dev-systems timed out on the PC on 2026-11-11); a timeout must fail the gate
        # loudly rather than pass, and 30 minutes stays under tool_run's own limit (CWE-400).
        base = ["image", "--cache-dir", "/cache", "--scanners", "vuln", "--no-progress", "--timeout", "30m",
                "--input", f"/in/{name}.tar"]
        print(f"==> scan {name}")
        # Full report (every severity, fixed or not) for the release and for triage.
        tool_run("trivy", base + ["--format", "json", "--output", f"/out/{name}.trivy.json"], mounts, network=True)
        try:
            # The gate: fixable HIGH/CRITICAL fail, as in CI (accepted-risk policy for unfixed ones in
            # docs/features/ci-security-scanning.md).
            tool_run("trivy", base + ["--skip-db-update", "--severity", "HIGH,CRITICAL", "--ignore-unfixed",
                                      "--exit-code", "1"], mounts, capture=False)
        except ReleaseError:
            failed.append(name)
    if failed:
        raise ReleaseError(f"fixable HIGH/CRITICAL findings in: {', '.join(failed)} (reports in {out / 'scan'})")
    print(f"no fixable HIGH/CRITICAL findings; reports in {(out / 'scan').relative_to(ROOT)}")


def sha256_file(path: Path) -> str:
    """Hex SHA-256 of a file, read in 1 MiB chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_sign(a: argparse.Namespace) -> None:
    """Write SHA256SUMS for every file in dist/<version>/ and sign it with cosign."""
    version = check_version(a.version)
    out, kd = release_dir(a, version), key_dir(a.key_dir)
    if not (kd / "cosign.key").is_file():
        raise ReleaseError(f"no {kd / 'cosign.key'}; run `release.py keygen` first")
    files = sorted(p for p in out.rglob("*") if p.is_file() and p.name not in (SUMS, SUMS_BUNDLE, "cosign.pub"))
    if not files:
        raise ReleaseError(f"nothing to sign in {out}; run `release.py package` first")
    body = "".join(f"{sha256_file(p)}  {p.relative_to(out).as_posix()}\n" for p in files)
    (out / SUMS).write_text(body, encoding="utf-8", newline="\n")
    env = require_password()
    args = ["sign-blob", "--yes", "--key", "/keys/cosign.key", "--bundle", f"/out/{SUMS_BUNDLE}"]
    if not a.tlog:
        args += NO_TLOG
    tool_run("cosign", args + [f"/out/{SUMS}"], [(kd, "/keys", True), (out, "/out", False)],
             network=a.tlog, env_names=("COSIGN_PASSWORD",), child_env=env)
    shutil.copyfile(kd / "cosign.pub", out / "cosign.pub")
    print(f"signed {len(files)} file(s): {(out / SUMS).relative_to(ROOT)} + {SUMS_BUNDLE}")
    print("cosign.pub was copied next to them for convenience; users must get the key from a "
          "separate trusted place, not from the release itself.")


def parse_sums(text: str) -> list[tuple[str, str]]:
    """Parse SHA256SUMS lines (`<64 hex>  <relative path>`), refusing unsafe names (CWE-22)."""
    entries = []
    for n, line in enumerate(text.splitlines(), 1):
        m = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        if not m or not SUMS_NAME_RE.fullmatch(m.group(2)) or ".." in m.group(2).split("/"):
            raise ReleaseError(f"{SUMS} line {n} is malformed or names an unsafe path")
        entries.append((m.group(1), m.group(2)))
    if not entries:
        raise ReleaseError(f"{SUMS} is empty")
    return entries


def cmd_verify(a: argparse.Namespace) -> None:
    """Verify the SHA256SUMS signature with a public key, then every file it lists."""
    version = check_version(a.version)
    out = Path(a.dir).resolve() if a.dir else dist_dir(version)
    pub = Path(a.public_key).expanduser().resolve()
    if not pub.is_file():
        raise ReleaseError(f"public key {pub} not found")
    # SECURITY: the signature is checked before any file named in SHA256SUMS is trusted.
    args = ["verify-blob", "--key", "/key/cosign.pub", "--bundle", f"/in/{SUMS_BUNDLE}"]
    if not a.tlog:
        # The bundle has no transparency-log entry (signed with --tlog-upload=false): trust
        # rests on the public key alone, which the verifier obtained separately.
        args += ["--insecure-ignore-tlog=true"]
    tmp = Path(tempfile.mkdtemp(prefix="p2p-verify-"))
    try:
        shutil.copyfile(pub, tmp / "cosign.pub")
        tool_run("cosign", args + [f"/in/{SUMS}"], [(tmp, "/key", True), (out, "/in", True)], network=a.tlog)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"PASS signature on {SUMS}")
    bad = 0
    for digest, name in parse_sums((out / SUMS).read_text(encoding="utf-8")):
        path = out / name
        ok = path.is_file() and sha256_file(path) == digest
        bad += not ok
        print(f"{'PASS' if ok else 'FAIL'} {name}")
    if bad:
        raise ReleaseError(f"{bad} file(s) do not match {SUMS}")
    if a.images:
        verify_images(a, out, pub)
    print("release verified")


def registry_auth_dir(registry: str) -> Path:
    """Write a private, temporary Docker config with registry credentials for cosign.

    Security: values come from REGISTRY_USERNAME/REGISTRY_PASSWORD (environment only); the file
    is created owner-only in a fresh mkdtemp directory and the caller deletes it (CWE-312).
    """
    user, password = os.environ.get("REGISTRY_USERNAME", ""), os.environ.get("REGISTRY_PASSWORD", "")
    if not user or not password:
        raise ReleaseError("set REGISTRY_USERNAME and REGISTRY_PASSWORD (a token with push rights)")
    d = Path(tempfile.mkdtemp(prefix="p2p-regauth-"))
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    path = d / "config.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"auths": {registry: {"auth": token}}}, fh)
    return d


def cmd_publish(a: argparse.Namespace) -> None:
    """Push the images, sign each pushed digest and attach its SPDX SBOM as an attestation."""
    version, prefix = check_version(a.version), check_prefix(a.prefix)
    git_state(version, a.allow_dirty)
    require_docker("publish")
    if "/" not in prefix or "." not in prefix.split("/")[0]:
        raise ReleaseError("--prefix must name a registry for publish, e.g. ghcr.io/owner/p2p-ai")
    out, kd = dist_dir(version), key_dir(a.key_dir)
    registry = prefix.split("/")[0]
    env = require_password()
    check_key(kd, env)  # before any push, so a wrong passphrase never leaves an unsigned image behind
    auth = registry_auth_dir(registry)
    published = []
    platforms = select_platforms(a.platforms)
    if platforms:
        try:
            publish_multiarch(a, version, prefix, out, kd, auth, env, platforms)
        finally:
            shutil.rmtree(auth, ignore_errors=True)
        return
    try:
        for name in select_images(a.images):
            ref = image_ref(prefix, name, version)
            print(f"==> push {ref}")
            run(["docker", "push", ref], capture=False)
            digests = json.loads(run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", ref]))
            repo = ref.rsplit(":", 1)[0]
            match = [d for d in digests if d.startswith(repo + "@sha256:")]
            if not match:
                raise ReleaseError(f"no registry digest for {ref} after push")
            pinned = match[0]
            sign = ["sign", "--yes", "--key", "/keys/cosign.key"] + ([] if a.tlog else NO_TLOG)
            mounts = [(kd, "/keys", True), (auth, "/auth", True), (out / "sbom", "/sbom", True)]
            common = dict(network=True, env_names=("COSIGN_PASSWORD",), env_values={"DOCKER_CONFIG": "/auth"},
                          child_env=env)
            print(f"==> sign {pinned}")
            tool_run("cosign", sign + [pinned], mounts, **common)
            print(f"==> attest SBOM {pinned}")
            attest = ["attest", "--yes", "--key", "/keys/cosign.key", "--type", "spdxjson",
                      "--predicate", f"/sbom/{name}.spdx.json"] + ([] if a.tlog else NO_TLOG)
            tool_run("cosign", attest + [pinned], mounts, **common)
            published.append(f"{name} {pinned}")
    finally:
        shutil.rmtree(auth, ignore_errors=True)
    (out / "published.txt").write_text("\n".join(published) + "\n", encoding="utf-8", newline="\n")
    print(f"published {len(published)} image(s); run `release.py sign` again so SHA256SUMS covers published.txt")


def select_platforms(value: str | None) -> list[str]:
    """Parse --platforms (e.g. linux/amd64,linux/arm64) against PLATFORM_RE; [] means single-arch publish."""
    if not value:
        return []
    chosen = sorted({p.strip() for p in value.split(",") if p.strip()})
    bad = [p for p in chosen if not PLATFORM_RE.fullmatch(p)]
    if bad or not chosen:
        raise ReleaseError("--platforms takes linux/amd64 and/or linux/arm64")
    return chosen


def ensure_builder() -> None:
    """Create the docker-container buildx builder once (it builds other platforms through QEMU).

    Security: the builder runs BuildKit in a container on the release machine; it pulls only the
    digest-pinned bases our Dockerfiles name (check-dockerfile-pins.py D1).
    """
    try:
        run(["docker", "buildx", "inspect", BUILDX_BUILDER])
    except ReleaseError:
        run(["docker", "buildx", "create", "--name", BUILDX_BUILDER, "--driver", "docker-container", "--bootstrap"],
            capture=False, timeout=600)


def by_platform(value: object, key: str, platforms: list[str]) -> dict[str, dict]:
    """Return {platform: document} from `imagetools inspect --format '{{json .X}}'` output.

    Single-platform images print {key: doc}; multi-platform ones print {platform: {key: doc}}.
    Raises ReleaseError when a requested platform has no document (fail closed).
    """
    if not isinstance(value, dict):
        raise ReleaseError(f"no {key} attestation in the pushed image")
    if key in value and len(platforms) == 1:
        value = {platforms[0]: value}
    found = {}
    for plat in platforms:
        doc = value.get(plat, {}).get(key) if isinstance(value.get(plat), dict) else None
        if not isinstance(doc, dict):
            raise ReleaseError(f"no {key} attestation for {plat} in the pushed image")
        found[plat] = doc
    return found


def platform_digests(pinned: str, platforms: list[str]) -> dict[str, str]:
    """Return {platform: repo@sha256:...} for the image manifests in a pushed OCI index."""
    index = json.loads(run(["docker", "buildx", "imagetools", "inspect", "--raw", pinned]))
    repo = pinned.split("@", 1)[0]
    found = {}
    for m in index.get("manifests", []):
        plat = m.get("platform", {})
        name = f"{plat.get('os')}/{plat.get('architecture')}"
        # Attestation manifests are listed with platform unknown/unknown; skip them.
        if name in platforms and re.fullmatch(r"sha256:[0-9a-f]{64}", str(m.get("digest", ""))):
            found[name] = f"{repo}@{m['digest']}"
    missing = [p for p in platforms if p not in found]
    if missing:
        raise ReleaseError(f"the pushed index has no manifest for {', '.join(missing)}")
    return found


def publish_multiarch(a: argparse.Namespace, version: str, prefix: str, out: Path, kd: Path, auth: Path,
                      env: dict[str, str], platforms: list[str]) -> None:
    """Build and push multi-arch images with buildx, then sign them and attest SBOM + SLSA provenance.

    For each image:
      1. `docker buildx build --platform ... --push` with BuildKit's SLSA provenance (mode=max) and SPDX
         SBOM attestations, the same OCI labels as `build`, and SOURCE_DATE_EPOCH from the commit;
      2. `cosign sign --recursive` on the index digest, which signs the index and every manifest in it
         (the attestation manifests included);
      3. per platform: the provenance and SBOM documents BuildKit made are saved under
         dist/<version>/provenance/ and sbom/, and attached again as cosign-signed attestations
         (slsaprovenance1/02 and spdxjson), so `cosign verify-attestation --key cosign.pub` checks them
         with the project key instead of trusting the registry.
    Writes published.txt (index digests, read by products/manifest) and published-platforms.txt.

    Security: SLSA v1.0 Build L2-style provenance signed by the release key (SSDF PS.2/PS.3, NIST SI-7,
    SR-4); digests come from the registry's own index, never from a tag (CWE-494). Provenance mode=max
    records build arguments: our Dockerfiles take none that are secret (only APT_SNAPSHOT), and registry
    credentials reach buildx through the operator's `docker login`, never as build arguments (CWE-532).
    """
    commit, when = git_state(version, a.allow_dirty)
    created = run(["git", "log", "-1", "--format=%cI"]).strip()
    build_env = dict(env, SOURCE_DATE_EPOCH=str(when))
    ensure_builder()
    (out / "provenance").mkdir(parents=True, exist_ok=True)
    (out / "sbom").mkdir(parents=True, exist_ok=True)
    published, per_platform = [], []
    extra = [] if a.tlog else NO_TLOG
    common = dict(network=True, env_names=("COSIGN_PASSWORD",), env_values={"DOCKER_CONFIG": "/auth"}, child_env=env)
    for name in select_images(a.images):
        context, dockerfile = IMAGES[name]
        ref = image_ref(prefix, name, version)
        meta_dir = Path(tempfile.mkdtemp(prefix="p2p-buildx-"))
        try:
            meta_file = meta_dir / "metadata.json"
            cmd = ["docker", "buildx", "build", "--builder", BUILDX_BUILDER, "--platform", ",".join(platforms),
                   "-f", str(ROOT / dockerfile), "-t", ref,
                   # SECURITY: BuildKit SLSA provenance and SBOM attestations stored with the image (SLSA, SR-4).
                   "--provenance", "mode=max", "--sbom", "true",
                   "--metadata-file", str(meta_file), "--push"]
            for k, v in {
                "org.opencontainers.image.title": f"p2p-ai-{name}", "org.opencontainers.image.version": version,
                "org.opencontainers.image.revision": commit, "org.opencontainers.image.source": SOURCE_URL,
                "org.opencontainers.image.licenses": LICENSE, "org.opencontainers.image.created": created,
            }.items():
                cmd += ["--label", f"{k}={v}"]
            cmd.append(str(ROOT / context))
            print(f"==> buildx {ref} for {', '.join(platforms)} (emulated platforms can take a long time)")
            run(cmd, env=build_env, capture=False, timeout=6 * 3600)
            digest = json.loads(meta_file.read_text(encoding="utf-8")).get("containerimage.digest", "")
        finally:
            shutil.rmtree(meta_dir, ignore_errors=True)
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ReleaseError(f"buildx reported no index digest for {ref}")
        pinned = f"{ref.rsplit(':', 1)[0]}@{digest}"
        mounts = [(kd, "/keys", True), (auth, "/auth", True), (out, "/out", True)]
        print(f"==> sign {pinned} (index and every manifest)")
        tool_run("cosign", ["sign", "--yes", "--recursive", "--key", "/keys/cosign.key"] + extra + [pinned], mounts, **common)
        provs = by_platform(json.loads(run(["docker", "buildx", "imagetools", "inspect", pinned, "--format",
                                            "{{json .Provenance}}"])), "SLSA", platforms)
        sboms = by_platform(json.loads(run(["docker", "buildx", "imagetools", "inspect", pinned, "--format",
                                            "{{json .SBOM}}"])), "SPDX", platforms)
        for plat, pdigest in platform_digests(pinned, platforms).items():
            tag = plat.replace("/", "-")
            ptype = "slsaprovenance1" if "buildDefinition" in provs[plat] else "slsaprovenance02"
            prov_rel, sbom_rel = f"provenance/{name}-{tag}.slsa.json", f"sbom/{name}-{tag}.spdx.json"
            (out / prov_rel).write_text(json.dumps(provs[plat], indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
            (out / sbom_rel).write_text(json.dumps(sboms[plat], indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
            print(f"==> attest provenance ({ptype}) and SBOM {pdigest}")
            for ptype_arg, rel in ((ptype, prov_rel), ("spdxjson", sbom_rel)):
                tool_run("cosign", ["attest", "--yes", "--key", "/keys/cosign.key", "--type", ptype_arg,
                                    "--predicate", f"/out/{rel}"] + extra + [pdigest], mounts, **common)
            per_platform.append(f"{name} {plat} {pdigest} {ptype}")
        published.append(f"{name} {pinned}")
    (out / "published.txt").write_text("\n".join(published) + "\n", encoding="utf-8", newline="\n")
    (out / "published-platforms.txt").write_text("\n".join(per_platform) + "\n", encoding="utf-8", newline="\n")
    print(f"published {len(published)} multi-arch image(s); run `release.py sign` again so SHA256SUMS covers them")


def read_published(out: Path) -> dict[str, str]:
    """Return {image name: registry reference pinned by digest} from dist/<version>/published.txt.

    Raises:
        ReleaseError: no published.txt (publish has not run), a malformed line, an unknown image
            name or a name listed twice.
    Security: every line is allow-list checked before its reference is written into a bundle
    (CWE-20, CWE-88); a reference must carry a digest, never a tag alone.
    """
    listing = out / "published.txt"
    if not listing.is_file():
        raise ReleaseError("no published.txt: run `release.py publish` first (products pin images by registry digest)")
    found: dict[str, str] = {}
    for line in listing.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[0] not in IMAGES or not PINNED_RE.fullmatch(parts[1]) or parts[0] in found:
            raise ReleaseError("published.txt has a malformed, unknown or repeated line")
        found[parts[0]] = parts[1]
    return found


def manifest_entry(name: str, pinned: str, record: object) -> dict:
    """Distil one manifest entry from an image's own capability record.

    Args:
        name: release image name (a key of IMAGES).
        pinned: its registry reference pinned by digest (`repo@sha256:...`, from published.txt).
        record: the decoded JSON that deploy/probe-platform.sh printed inside the image.
    Returns:
        {name, digest, os: {family, distro?, version?}, toolchains: [...]}. The architecture is
        left out: the digest of a multi-architecture image covers every architecture and the
        toolchain versions do not depend on it; the gateway's probe confirms the real one.
    Raises:
        ReleaseError: any value outside the allow-lists, a repeated toolchain, or a wrong shape.
    Security: the record is parsed, never executed, and each value is checked against the
    patterns the gateway uses (CWE-20); a strange value stops the release instead of being
    dropped, because the manifest is signed and must say exactly what the image holds (CWE-345).
    """
    def bad(why: str) -> ReleaseError:
        return ReleaseError(f"{name}: probe record {why}")

    if not isinstance(record, dict) or record.get("capabilities_version") != 1:
        raise bad("is not a capability record v1")
    osr = record.get("os")
    if not isinstance(osr, dict) or osr.get("family") not in MF_OS_FAMILIES:
        raise bad("has no valid os.family")
    out_os = {"family": osr["family"]}
    for key, pattern in (("distro", MF_WORD_RE), ("version", MF_VERSION_RE)):
        if key in osr:
            if not isinstance(osr[key], str) or not pattern.fullmatch(osr[key]):
                raise bad(f"has an invalid os.{key}")
            out_os[key] = osr[key]
    chains = record.get("toolchains", [])
    if not isinstance(chains, list) or len(chains) > 32:
        raise bad("has no valid toolchains list")
    out_chains, seen = [], set()
    for tc in chains:
        if not isinstance(tc, dict):
            raise bad("has a toolchain that is not an object")
        lang, ver, runtime = tc.get("language"), tc.get("version"), tc.get("runtime")
        if not (isinstance(lang, str) and MF_LANG_RE.fullmatch(lang) and isinstance(ver, str)
                and MF_VERSION_RE.fullmatch(ver)):
            raise bad("has a toolchain with an invalid language or version")
        if runtime is not None and not (isinstance(runtime, str) and MF_LANG_RE.fullmatch(runtime)):
            raise bad("has a toolchain with an invalid runtime")
        tools = tc.get("tools", [])
        if not isinstance(tools, list) or len(tools) > 16 or not all(
                isinstance(t, str) and MF_TOOL_RE.fullmatch(t) for t in tools):
            raise bad("has a toolchain with invalid tools")
        key = (lang, runtime or "", ver)
        if key in seen:
            raise bad(f"lists {lang} {ver} twice")
        seen.add(key)
        entry: dict = {"language": lang, "version": ver, "tools": sorted(set(tools))}
        if runtime:
            entry["runtime"] = runtime
        out_chains.append(entry)
    digest = pinned.rsplit("@", 1)[-1]
    if not PINNED_RE.fullmatch(pinned) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ReleaseError(f"{name}: not a digest-pinned reference")
    out_chains.sort(key=lambda c: (c["language"], c.get("runtime", ""), c["version"]))
    return {"name": name, "digest": digest, "os": out_os, "toolchains": out_chains}


def manifest_bytes(version: str, entries: list[dict]) -> bytes:
    """The exact bytes that are signed: sorted keys, two-space indent, one trailing newline.

    Deterministic, so the same published images give the same bytes. Two entries with one digest
    (the same image published under two names) are refused: the gateway refuses them too.
    """
    digests = [e["digest"] for e in entries]
    if not entries or len(set(digests)) != len(digests):
        raise ReleaseError("the manifest needs at least one image, each with its own digest")
    doc = {"manifest_version": 1, "release": version, "images": sorted(entries, key=lambda e: e["name"])}
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def probe_image(ref: str) -> object:
    """Run deploy/probe-platform.sh inside a built image and return its decoded JSON.

    Security: the container has no network, a read-only root, no capabilities and small limits;
    the script is the image's own copy, found at a fixed path; the output is size-bounded here
    and parsed as JSON only (CWE-78, CWE-400, CIS Docker 5.3, 5.10, 5.25).
    """
    out = run([ctr(), "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m",
               "--tmpfs", "/tmp", "--entrypoint", "/bin/sh", ref, "/app/probe-platform.sh"], timeout=300)
    if len(out) > 65536:
        raise ReleaseError(f"{ref}: the probe printed more than 64 KiB")
    try:
        return json.loads(out)
    except ValueError:
        raise ReleaseError(f"{ref}: the probe did not print JSON") from None


def cmd_manifest(a: argparse.Namespace) -> None:
    """Write and sign dist/<version>/toolchain-manifest.json for the published sandbox images."""
    version, prefix = check_version(a.version), check_prefix(a.prefix)
    git_state(version, a.allow_dirty)
    out, kd = dist_dir(version), key_dir(a.key_dir)
    if not (kd / "cosign.key").is_file():
        raise ReleaseError(f"no {kd / 'cosign.key'}; run `release.py keygen` first")
    published = read_published(out)
    names = [n for n in MANIFEST_IMAGES if n in published]
    if not names:
        raise ReleaseError("no sandbox image in published.txt: run `release.py publish` for the sandbox images first")
    entries = []
    for name in names:
        print(f"==> probe {name}")
        # The local image is the one that was pushed; its digest is the published one.
        entries.append(manifest_entry(name, published[name], probe_image(image_ref(prefix, name, version))))
    body = manifest_bytes(version, entries)
    (out / MANIFEST_NAME).write_bytes(body)
    env = require_password()
    args = ["sign-blob", "--yes", "--key", "/keys/cosign.key", "--bundle", f"/out/{MANIFEST_BUNDLE}"]
    if not a.tlog:
        args += NO_TLOG
    tool_run("cosign", args + [f"/out/{MANIFEST_NAME}"], [(kd, "/keys", True), (out, "/out", False)],
             network=a.tlog, env_names=("COSIGN_PASSWORD",), child_env=env)
    # SECURITY: check what was just signed with the public key alone, from a folder that does not
    # hold the private key, the way a gateway operator will (CWE-347).
    tmp = Path(tempfile.mkdtemp(prefix="p2p-manifest-"))
    try:
        shutil.copyfile(kd / "cosign.pub", tmp / "cosign.pub")
        vargs = ["verify-blob", "--key", "/key/cosign.pub", "--bundle", f"/in/{MANIFEST_BUNDLE}"]
        if not a.tlog:
            vargs += ["--insecure-ignore-tlog=true"]
        tool_run("cosign", vargs + [f"/in/{MANIFEST_NAME}"], [(tmp, "/key", True), (out, "/in", True)], network=a.tlog)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"signed {len(entries)} image(s): {out.name}/{MANIFEST_NAME} + {MANIFEST_BUNDLE}")
    print("run `release.py sign` next, so SHA256SUMS covers them; gateways pin cosign.pub "
          "(GATEWAY_TOOLCHAIN_MANIFEST_KEY_FILE)")


def product_member_ok(name: str) -> bool:
    """Report whether a repository path may go into a product archive.

    Security: relative, allow-listed characters, no "." or ".." component (CWE-22), and no
    secret-looking name (SECRET_PARTS, SECRET_SUFFIXES; CWE-540). `.env.example` is allowed.
    """
    if not MEMBER_RE.fullmatch(name):
        return False
    for part in name.split("/"):
        if part in (".", "..") or part in SECRET_PARTS or (part.startswith(".env.") and part != ".env.example"):
            return False
    return not name.lower().endswith(SECRET_SUFFIXES)


def product_texts(product: str, version: str, commit: str, images: dict[str, str]) -> dict[str, str]:
    """The two generated files of a product archive: RELEASE-IMAGES.env and README-RELEASE.txt.

    Args:
        product: key of PRODUCTS.
        version, commit: the release (already validated).
        images: {release image name: pinned reference} for this product's images.
    Security: every value written here was allow-list checked (version, commit, PINNED_RE), so
    the files cannot carry injected lines or shell syntax (CWE-93, CWE-78).
    """
    names = PRODUCTS[product]["images"]
    env = [f"# P2P-AI {version} ({commit}): {product} images pinned by registry digest.",
           "# Generated by scripts/release.py products. Each image is cosign-signed with the release key."]
    env += [f"{names[n]}={ref}" for n, ref in images.items()]
    head = [f"P2P-AI {version} {product} (commit {commit})", "",
            # Deprecation (docs/DECISIONS.md ADR-025 follow-up, 2026-11-17): all three products are replaced by
            # deploy/volunteer and the desktop app and are removed after the next release. Fixed text only.
            "DEPRECATED: this product is replaced by deploy/volunteer and the P2P-AI desktop app and is",
            "removed after the next release. It still works and gets security fixes until then.", "",
            "1. Verify the release before you run anything (the project's docs/features/release-process.md).",
            "   With a checkout of the project at this version:",
            "     python3 -I scripts/release.py verify --version " + version + " --public-key cosign.pub --images",
            "   Or with cosign alone: cosign verify-blob on SHA256SUMS (with SHA256SUMS.sigstore.json),",
            "   sha256sum -c SHA256SUMS, and for each image below: cosign verify --key cosign.pub <image>",
            "   Get cosign.pub from the project, not from this archive.", ""]
    if product == "peer-node":
        langs = [n.split("-", 1)[1] for n in images if n.startswith("node-")]
        runners = ["base" if n == "sandbox" else n[len("sandbox-"):] for n in images if n.startswith("sandbox")]
        steps = ["2. cd deploy/peer-node",
                 "3. Start the node. setup.sh (Windows: setup.ps1) takes the signed images listed in",
                 "   RELEASE-IMAGES.env by itself; --image / --sandbox-image still override them.",
                 "   Other options: ./setup.sh --help, docs/commands/peer-node-setup.md.",
                 ("     ./setup.sh --lang <" + "|".join(langs) + "> --gateway-url <url> --gateway-id <id> "
                  "--pubkey <hex> --token-file <file>"),
                 "     Windows: .\\setup.ps1 -Lang <language> -GatewayUrl <url> ..."]
        if runners:
            steps += ["4. To also run signed jobs for the gateway, add --sandbox <runner> (Windows: -Sandbox), one of:",
                      "     " + ", ".join(runners)]
        steps += ["", "Images (the same lines as RELEASE-IMAGES.env):"] + [f"  {n}: {ref}" for n, ref in images.items()]
    elif product == "everything":
        steps = ["2. In this folder: sh deploy/everything/setup.sh   (Windows: .\\deploy\\everything\\setup.ps1)",
                 "   It writes deploy/.env and a local HTTPS certificate in .local-tls/ and prints how to trust it.",
                 "3. Add the lines from RELEASE-IMAGES.env to deploy/.env, so Compose runs the signed images,",
                 "   and pass --image <ingress reference> to setup.sh if the ingress image is not built locally.",
                 "4. docker compose --env-file deploy/.env -f docker-compose.yml -f deploy/everything/compose.tls.yml \\",
                 "     --profile p2p-node up -d --no-build   (set NODE_LANG=go; --no-build: never build from source here)",
                 "5. Open https://localhost:3000"]
    else:
        steps = ["2. cd deploy/gateway, then follow the steps at the top of compose.yml (.env, tls/).",
                 "3. Add the lines from RELEASE-IMAGES.env to .env, so Compose runs the signed images:"]
        steps += [f"     {names[n]}={ref}" for n, ref in images.items()]
        steps += ["4. docker compose up -d --no-build   (--no-build: never build from source here)"]
        # SECURITY: the web profile is offered only when both of its images were published and signed,
        # so --no-build never falls back to a local tag that nobody verified (SLSA, NIST SI-7).
        if "web" in images and "ingress" in images:
            steps += ["5. Optional HTTPS web app on port 3000: set GATEWAY_PUBLIC_HOST (a name in the gateway",
                      "   certificate) and the WEB_* settings in .env (docs/configuration/gateway-compose.md), then",
                      "     docker compose --profile web up -d --no-build"]
    return {"RELEASE-IMAGES.env": "\n".join(env) + "\n", "README-RELEASE.txt": "\n".join(head + steps) + "\n"}


def build_product(product: str, version: str, commit: str, when: int, images: dict[str, str], dest: Path) -> Path:
    """Write dest/p2p-ai-<product>-<version>.tar.gz and return its path.

    The archive holds PRODUCTS[product]["paths"] from the release commit (`git archive`), then
    the two files from product_texts(), all under p2p-ai-<product>-<version>/.

    Security and reproducibility: only regular files are copied; a link, device or any other
    member type stops the build (CWE-59), as does a name product_member_ok() refuses. Entries
    are sorted, owned by 0:0 with no user or group names, mode 0755 (executable in git) or 0644,
    and dated `when` (the commit time, the build's SOURCE_DATE_EPOCH); the gzip header carries
    the same time and no file name. The same commit therefore always gives the same bytes.
    """
    root = f"p2p-ai-{product}-{version}"
    with tempfile.TemporaryDirectory(prefix="p2p-product-") as tmp:
        raw = Path(tmp) / "src.tar"
        run(["git", "archive", "--format=tar", "-o", str(raw), commit, "--", *PRODUCTS[product]["paths"]])
        files: dict[str, tuple[bytes, int]] = {}
        with tarfile.open(raw, "r:") as src:
            for m in src.getmembers():
                if m.isdir() or m.type in (tarfile.XGLTYPE, tarfile.XHDTYPE):
                    continue  # directories are implied by the file paths; pax headers carry no content
                if not m.isreg() or not product_member_ok(m.name):
                    raise ReleaseError(f"{product}: refusing archive member {m.name!r} (not a plain, allowed file)")
                fh = src.extractfile(m)
                files[m.name] = (fh.read() if fh else b"", 0o755 if m.mode & 0o111 else 0o644)
    for name, text in product_texts(product, version, commit, images).items():
        files[name] = (text.encode("utf-8"), 0o644)
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / f"{root}.tar.gz"
    part = path.with_name(path.name + ".part")
    with open(part, "wb") as fh, gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=when) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(files):
            data, mode = files[name]
            info = tarfile.TarInfo(f"{root}/{name}")
            info.size, info.mode, info.mtime = len(data), mode, when
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    os.replace(part, path)
    return path


def cmd_products(a: argparse.Namespace) -> None:
    """Write the product archives into dist/<version>/products/ (run after publish, before sign)."""
    version = check_version(a.version)
    commit, when = git_state(version, a.allow_dirty)
    out = dist_dir(version)
    published = read_published(out)
    chosen = [p.strip() for p in (a.products or ",".join(PRODUCTS)).split(",") if p.strip()]
    unknown = [p for p in chosen if p not in PRODUCTS]
    if unknown or not chosen:
        raise ReleaseError(f"unknown product(s): {', '.join(unknown) or '(none)'}; known: {', '.join(PRODUCTS)}")
    for product in chosen:
        wanted = PRODUCTS[product]["images"]
        images = {n: published[n] for n in wanted if n in published}
        if not images:
            raise ReleaseError(f"{product}: none of its images ({', '.join(wanted)}) is in published.txt")
        missing = [n for n in wanted if n not in images]
        if missing:
            print(f"NOTE: {product} without {', '.join(missing)} (not published in this release)")
        path = build_product(product, version, commit, when, images, out / "products")
        print(f"==> {out.name}/products/{path.name} ({path.stat().st_size} bytes, {len(images)} image(s))")
    print("run `release.py sign` next, so SHA256SUMS and its signature cover the product archives")


def binaries_readme(version: str, commit: str, target: str, names: list[str]) -> str:
    """README-BINARIES.txt for one target archive: contents, checksum/verify note, start hints."""
    os_name = target.split("-")[0]
    exe = ".exe" if os_name == "windows" else ""
    lines = [f"P2P-AI {version} executables for {target} (commit {commit})", "",
             "Files:"] + [f"  {n}{exe}" for n in names] + [
             "", "These are static Go programs (no runtime, no installer). They are the same code as the",
             "container images. Check them before running: verify the release's SHA256SUMS signature with",
             "the maintainer's public key (docs/files/release-signing-key.pub), then compare this archive's",
             "SHA-256 with its line in SHA256SUMS (`python3 scripts/release.py verify`).", "",
             "Start (see docs/features/release-products.md and docs/configuration for every setting):",
             f"  gateway{exe}          the gateway (set GATEWAY_* variables first; run `gateway{exe} --help`)",
             f"  p2pnode{exe}          a peer node (needs the gateway's node port, id, public key and an enrollment token)"]
    if os_name == "linux":
        lines.append("  p2psandbox            the sandbox runner for peer nodes (Linux only)")
    return "\n".join(lines) + "\n"


def build_binary_archive(version: str, commit: str, when: int, target: str, src: Path, dest: Path,
                         notices: dict[str, bytes]) -> Path:
    """Pack /out/<target>/* plus LICENSE, NOTICE and README into one archive (tar.gz, zip for Windows).

    Reproducible: sorted entries, owner 0:0, fixed mode, times = commit time. Only regular files
    produced by the build are packed (CWE-59).
    """
    root = f"p2p-ai-{version}-{target}"
    files: dict[str, bytes] = {}
    names = sorted(p.name for p in src.iterdir() if p.is_file() and not p.is_symlink())
    if not names:
        raise ReleaseError(f"no binaries were built for {target}")
    for n in names:
        files[f"bin/{n}"] = (src / n).read_bytes()
    files.update(notices)
    stems = [n[:-4] if n.endswith(".exe") else n for n in names]
    files["README-BINARIES.txt"] = binaries_readme(version, commit, target, stems).encode("utf-8")
    dest.mkdir(parents=True, exist_ok=True)
    if target.startswith("windows-"):
        import zipfile
        path = dest / f"{root}.zip"
        part = path.with_name(path.name + ".part")
        stamp = max(when, 315532800)  # zip cannot store dates before 1980
        t = __import__("time").gmtime(stamp)[:6]
        with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED) as z:
            for name in sorted(files):
                zi = zipfile.ZipInfo(f"{root}/{name}", date_time=t)
                zi.external_attr = (0o755 if name.startswith("bin/") else 0o644) << 16
                zi.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(zi, files[name])
        os.replace(part, path)
        return path
    path = dest / f"{root}.tar.gz"
    part = path.with_name(path.name + ".part")
    with open(part, "wb") as fh, gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=when) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(files):
            info = tarfile.TarInfo(f"{root}/{name}")
            info.size, info.mtime = len(files[name]), when
            info.mode = 0o755 if name.startswith("bin/") else 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(files[name]))
    os.replace(part, path)
    return path


def go_cache_mounts(cache_dir: str | None, *, windows: bool) -> tuple[list[tuple[Path, str, bool]], list[tuple[str, str]]]:
    """Choose where the Go module and build cache of `binaries` lives; return (bind mounts, volumes).

    Args:
        cache_dir: the operator's --cache-dir, or None for the default.
        windows: True on a Windows host.
    Without --cache-dir, a Windows host uses the Docker volume GO_CACHE_VOLUME: Docker Desktop runs
    the container in its WSL 2 VM, and a cache bind-mounted from a Windows drive is slow there (9P;
    WSL warns about I/O intensive tools on Windows drives). POSIX hosts keep the host folder: the
    container runs as the invoking user there, and a fresh volume would be owned by root.
    Security: the cache holds only public module code and build output; modules are re-checked
    against go.sum on every build (-mod=readonly, CWE-494).
    """
    if cache_dir is None and windows:
        return [], [(GO_CACHE_VOLUME, "/cache")]
    cache = Path(cache_dir or DEFAULT_GO_CACHE_DIR).expanduser().resolve()
    cache.mkdir(parents=True, exist_ok=True)
    return [(cache, "/cache", False)], []


def cmd_binaries(a: argparse.Namespace) -> None:
    """Cross-compile the Go programs from the release commit and write dist/<version>/binaries/.

    Source comes from `git archive` of the commit, never the working tree; the build runs in the
    digest-pinned golang container with the network on (module download, checked against go.sum
    and the Go checksum database) and read-only root. One archive per OS/arch.
    """
    version = check_version(a.version)
    commit, when = git_state(version, a.allow_dirty)
    out = dist_dir(version)
    targets = BINARY_TARGETS
    if a.targets:
        targets = [t.strip() for t in a.targets.split(",") if t.strip()]
        bad = [t for t in targets if t not in BINARY_TARGETS]
        if bad or not targets:
            raise ReleaseError(f"unknown target(s): {', '.join(bad) or '(none)'}; known: {', '.join(BINARY_TARGETS)}")
    mounts, volumes = go_cache_mounts(a.cache_dir, windows=os.name == "nt")
    tmp = Path(tempfile.mkdtemp(prefix="p2p-binaries-"))
    try:
        (tmp / "src").mkdir()
        (tmp / "out").mkdir()
        raw = tmp / "src.tar"
        run(["git", "archive", "--format=tar", "-o", str(raw), commit, "--",
             "P2P-AI-Gateways/Go", "P2P-AI-Nodes/Go", "LICENSE", "NOTICE"])
        notices: dict[str, bytes] = {}
        with tarfile.open(raw, "r:") as t:
            for m in t.getmembers():
                if m.isdir() or m.type in (tarfile.XGLTYPE, tarfile.XHDTYPE):
                    continue
                # SECURITY: only plain files with relative, traversal-free names are extracted (CWE-22, CWE-59).
                if not m.isreg() or m.name.startswith(("/", "..")) or ".." in m.name.split("/"):
                    raise ReleaseError(f"refusing source archive member {m.name!r}")
                dst = tmp / "src" / m.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                fh = t.extractfile(m)
                data = fh.read() if fh else b""
                dst.write_bytes(data)
                if m.name in ("LICENSE", "NOTICE"):
                    notices[m.name] = data
        print(f"==> go build {len(targets)} target(s) in the pinned golang container")
        tool_run("golang", ["sh", "-c", BINARY_BUILD_SCRIPT],
                 [(tmp / "src", "/src", True), (tmp / "out", "/out", False)] + mounts,
                 network=True, volumes=volumes, env_values={"TARGETS": " ".join(targets), "COMMANDS": " ".join(BINARY_COMMANDS),
                                           "LINUX_ONLY": " ".join(sorted(LINUX_ONLY_COMMANDS))},
                 capture=False)
        for target in targets:
            path = build_binary_archive(version, commit, when, target.replace("/", "-"),
                                        tmp / "out" / target.replace("/", "-"), out / "binaries", notices)
            print(f"==> {out.name}/binaries/{path.name} ({path.stat().st_size} bytes)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("run `release.py sign` next, so SHA256SUMS and its signature cover the binary archives")


def verify_images(a: argparse.Namespace, out: Path, pub: Path) -> None:
    """Verify registry signatures and SBOM attestations for every digest in published.txt."""
    listing = out / "published.txt"
    if not listing.is_file():
        raise ReleaseError("no published.txt in the release (images were not published)")
    lines = listing.read_text(encoding="utf-8").splitlines()
    tmp = Path(tempfile.mkdtemp(prefix="p2p-verify-"))
    auth: Path | None = None
    try:
        shutil.copyfile(pub, tmp / "cosign.pub")
        mounts: list[tuple[Path, str, bool]] = [(tmp, "/key", True)]
        env_values: dict[str, str] | None = None
        # Private packages (GHCR makes new packages private) need pull credentials. They are optional:
        # public images verify without them. SECURITY: same owner-only temporary Docker config as publish,
        # mounted read-only and deleted in the finally block; the token never reaches argv (CWE-214, CWE-312).
        if os.environ.get("REGISTRY_USERNAME") and os.environ.get("REGISTRY_PASSWORD") and lines:
            auth = registry_auth_dir(lines[0].split()[-1].split("/")[0])
            mounts.append((auth, "/auth", True))
            env_values = {"DOCKER_CONFIG": "/auth"}
        extra = [] if a.tlog else ["--insecure-ignore-tlog=true"]
        # Multi-arch releases (publish --platforms) attest the SBOM and provenance on each platform
        # manifest, not on the index; the index carries the signature only. SECURITY: verify still
        # fails closed: every image in published.txt must have at least one platform line, and every
        # platform line is checked below (SLSA build integrity, NIST SI-7).
        plats = out / "published-platforms.txt"
        plat_matches = []
        if plats.is_file():
            for line in plats.read_text(encoding="utf-8").splitlines():
                m = PLATFORM_LINE_RE.fullmatch(line)
                if not m:
                    raise ReleaseError("published-platforms.txt has a malformed line")
                plat_matches.append(m)
        multiarch = {m.group(1) for m in plat_matches}
        for line in lines:
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[a-z0-9._/:-]{1,255}@sha256:[0-9a-f]{64}", parts[1]):
                raise ReleaseError("published.txt has a malformed line")
            if plat_matches and parts[0] not in multiarch:
                raise ReleaseError(f"published-platforms.txt has no platform for {parts[0]}")
            tool_run("cosign", ["verify", "--key", "/key/cosign.pub"] + extra + [parts[1]],
                     mounts, network=True, env_values=env_values)
            if parts[0] in multiarch:
                print(f"PASS signature {parts[1]} (SBOM and provenance checked per platform)")
                continue
            tool_run("cosign", ["verify-attestation", "--key", "/key/cosign.pub", "--type", "spdxjson"]
                     + extra + [parts[1]], mounts, network=True, env_values=env_values)
            print(f"PASS signature and SBOM attestation {parts[1]}")
        if plat_matches:
            for m in plat_matches:
                for ptype in (m.group(4), "spdxjson"):
                    tool_run("cosign", ["verify-attestation", "--key", "/key/cosign.pub", "--type", ptype]
                             + extra + [m.group(3)], mounts, network=True, env_values=env_values)
                print(f"PASS provenance and SBOM attestations {m.group(1)} {m.group(2)}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if auth is not None:
            shutil.rmtree(auth, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and run one subcommand. Exit 0 on success, 1 on failure, 2 on usage."""
    ap = argparse.ArgumentParser(description="Build, package, sign and verify a P2P-AI release.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser, *, images: bool = True, prefix: bool = True) -> None:
        p.add_argument("--version", required=True, help="release version, e.g. v1.0.0 or v1.0.0-rc.1")
        if images:
            p.add_argument("--images", help=f"comma-separated subset of: {', '.join(IMAGES)} (default: all)")
        if prefix:
            p.add_argument("--prefix", default="p2p-ai", help="image name prefix (default p2p-ai)")
        p.add_argument("--allow-dirty", action="store_true",
                       help="TEST RUNS ONLY: allow uncommitted changes and a missing tag")

    k = sub.add_parser("keygen", help="create the cosign key pair (once)")
    k.add_argument("--key-dir", default="~/.p2p-ai-release")
    b = sub.add_parser("build", help="build the release images")
    common(b)
    pk = sub.add_parser("package", help="save images, write SBOMs, source archive, images.txt")
    common(pk)
    pb = sub.add_parser("publish", help="push, sign and attest images in a registry")
    common(pb)
    pb.add_argument("--key-dir", default="~/.p2p-ai-release")
    pb.add_argument("--tlog", action="store_true", help="also record signatures in the public Rekor log")
    pb.add_argument("--platforms", help="multi-arch publish with buildx, e.g. linux/amd64,linux/arm64: builds and pushes "
                    "in one step and adds signed SLSA provenance per platform (default: push the local single-arch build)")
    mf = sub.add_parser("manifest", help="write and sign the toolchain manifest of the published sandbox images")
    mf.add_argument("--version", required=True, help="release version, e.g. v1.0.0 or v1.0.0-rc.1")
    mf.add_argument("--prefix", default="p2p-ai", help="image name prefix used by build (default p2p-ai)")
    mf.add_argument("--key-dir", default="~/.p2p-ai-release")
    mf.add_argument("--tlog", action="store_true", help="also record the signature in the public Rekor log")
    mf.add_argument("--allow-dirty", action="store_true",
                    help="TEST RUNS ONLY: allow uncommitted changes and a missing tag")
    pr = sub.add_parser("products", help="write the peer-node and peer-gateway archives (after publish)")
    pr.add_argument("--version", required=True, help="release version, e.g. v1.0.0 or v1.0.0-rc.1")
    pr.add_argument("--products", help=f"comma-separated subset of: {', '.join(PRODUCTS)} (default: all)")
    pr.add_argument("--allow-dirty", action="store_true",
                    help="TEST RUNS ONLY: allow uncommitted changes and a missing tag")
    bi = sub.add_parser("binaries", help="cross-compile the Go gateway, hub, node and sandbox runner")
    bi.add_argument("--version", required=True, help="release version, e.g. v1.0.0 or v1.0.0-rc.1")
    bi.add_argument("--targets", help=f"comma-separated subset of: {', '.join(BINARY_TARGETS)} (default: all)")
    bi.add_argument("--cache-dir", default=None,
                    help=f"Go module and build cache folder (default: {DEFAULT_GO_CACHE_DIR}; on Windows the Docker "
                         f"volume {GO_CACHE_VOLUME}, because a Windows folder is slow under Docker Desktop/WSL)")
    bi.add_argument("--allow-dirty", action="store_true",
                    help="TEST RUNS ONLY: allow uncommitted changes and a missing tag")
    sc = sub.add_parser("scan", help="trivy-scan the saved images (fixable HIGH/CRITICAL fail)")
    sc.add_argument("--version", required=True)
    sc.add_argument("--images", help=f"comma-separated subset of: {', '.join(IMAGES)} (default: all)")
    sc.add_argument("--cache-dir", default="~/.cache/p2p-ai-trivy", help="trivy database cache")
    s = sub.add_parser("sign", help="write and sign SHA256SUMS")
    s.add_argument("--version", required=True)
    s.add_argument("--key-dir", default="~/.p2p-ai-release")
    s.add_argument("--dir", help="folder to sign inside dist/ (default dist/<version>; release_app.py passes dist/apps/<app>/<version>)")
    s.add_argument("--tlog", action="store_true", help="also record the signature in the public Rekor log")
    v = sub.add_parser("verify", help="verify a release with its public key")
    v.add_argument("--version", required=True)
    v.add_argument("--public-key", required=True, help="cosign.pub obtained from a trusted place")
    v.add_argument("--dir", help="release directory (default dist/<version>)")
    v.add_argument("--images", action="store_true", help="also verify registry signatures and attestations")
    v.add_argument("--tlog", action="store_true", help="require transparency-log entries")
    a = ap.parse_args(argv)
    handlers = {"keygen": cmd_keygen, "build": cmd_build, "package": cmd_package,
                "publish": cmd_publish, "manifest": cmd_manifest, "products": cmd_products, "binaries": cmd_binaries, "scan": cmd_scan, "sign": cmd_sign,
                "verify": cmd_verify}
    try:
        handlers[a.cmd](a)
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
