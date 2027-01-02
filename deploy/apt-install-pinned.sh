#!/bin/sh
# deploy/apt-install-pinned.sh -- install Debian/Ubuntu packages from a dated archive snapshot.
#
# Purpose:  make `apt-get install` in the Dockerfiles reproducible. Every package version comes
#           from the distribution's archive as it was at APT_SNAPSHOT (snapshot.ubuntu.com or
#           snapshot.debian.org), so the same Dockerfile and the same snapshot date always install
#           the same versions. The base image's own packages are first upgraded to the same
#           snapshot, so their security fixes up to that date reach the image as well. Security
#           fixes arrive by moving the date forward (one ARG per Dockerfile, bumped at every
#           release; docs/files/os-package-pinning.md).
# Usage:    in a Dockerfile, with BuildKit bind mounts so neither file is left in an image layer:
#             RUN --mount=type=bind,source=deploy/apt-install-pinned.sh,target=/tmp/apt-install-pinned.sh \
#                 --mount=type=bind,from=<digest-pinned image>,source=/etc/ssl/certs/ca-certificates.crt,target=/tmp/apt-bootstrap-ca.crt \
#                 APT_SNAPSHOT="$APT_SNAPSHOT" sh /tmp/apt-install-pinned.sh pkg1 pkg2 ...
#           (the CA mount is needed for Ubuntu only; APT_SNAPSHOT comes from an ARG of the same
#           name, declared once at the top of the Dockerfile). With no package names the script
#           only upgrades the base image's packages to the snapshot.
# Inputs:   APT_SNAPSHOT: YYYYmmddTHHMMSSZ (UTC), or "live" to use today's archive (unpinned, for
#           an emergency rebuild only; prints a warning). Package names as arguments (none:
#           upgrade only).
#           /etc/os-release and /etc/apt/sources.list.d/{ubuntu,debian}.sources of the base image.
#           /tmp/apt-bootstrap-ca.crt: a CA bundle for HTTPS to snapshot.ubuntu.com (see Security).
# Outputs:  the packages installed; /usr/share/p2p-ai/apt-packages.txt lists every installed
#           package and version (also in the image SBOM). The base image's sources file and apt
#           settings are restored afterwards and the APT lists removed.
# Security: * Package integrity comes from apt itself: it verifies the InRelease signature with the
#             distribution keyring already in the base image, then every index and package hash
#             against it (NIST SI-7, CWE-494, CWE-345). The transport is defence in depth only.
#           * Debian: snapshot.debian.org over plain HTTP, like the base images' own deb.debian.org
#             sources (the signature check above is what protects the packages).
#           * Ubuntu: snapshot.ubuntu.com only serves HTTPS (plain HTTP redirects), and the minimal
#             Ubuntu base has no CA certificates. The Dockerfile copies a CA bundle from a
#             digest-pinned image to /tmp/apt-bootstrap-ca.crt and apt uses it for this run only
#             (Acquire::https::CAInfo). TLS verification stays on (never Verify-Peer=false).
#             The installed ca-certificates package then provides the image's own bundle.
#           * SECURITY-WARNING: Acquire::Check-Valid-Until=false for this run. A snapshot's Release
#             files are, by design, older than their Valid-Until date; apt would refuse them. That
#             check normally stops an attacker replaying old metadata; here the date is chosen on
#             purpose and fixed in the reviewed Dockerfile, and the signature check stays on. The
#             setting is removed again before the script exits, so it never reaches the image.
#             The trivy release gate (scripts/release.py scan) flags any fixable HIGH/CRITICAL
#             issue a stale date leaves in, which forces a date bump.
#           * APT_SNAPSHOT and package names are allow-list checked (CWE-78, CWE-88); the script
#             never evaluates them. --no-install-recommends keeps the image small (NIST CM-7).
# Depends:  /bin/sh, sed, grep, cp and apt-get from the base image only.
set -eu

CONF=/etc/apt/apt.conf.d/99p2p-snapshot
BOOTSTRAP_CA=/tmp/apt-bootstrap-ca.crt

die() { echo "apt-install-pinned: $*" >&2; exit 2; }

# Usage: APT_SNAPSHOT=YYYYmmddTHHMMSSZ apt-install-pinned.sh [PACKAGE...]; no packages = upgrade only.
snap="${APT_SNAPSHOT:-}"
case "$snap" in
    live) echo "apt-install-pinned: WARNING: APT_SNAPSHOT=live, package versions are NOT pinned" >&2 ;;
    # SECURITY: fixed format only; the value ends up in a URL and a sed expression (CWE-88).
    *) printf '%s' "$snap" | grep -Eqx '20[0-9]{6}T[0-9]{6}Z' || die "APT_SNAPSHOT must be YYYYmmddTHHMMSSZ or live" ;;
esac
for pkg in "$@"; do
    # SECURITY: Debian package names, optionally with :arch; no options or shell syntax (CWE-88).
    printf '%s' "$pkg" | grep -Eqx '[a-z0-9][a-z0-9+.-]{0,62}(:[a-z0-9]{1,16})?' || die "invalid package name"
done

. /etc/os-release
src=""
if [ "$snap" != live ]; then
    case "${ID:-}" in
        ubuntu)
            src=/etc/apt/sources.list.d/ubuntu.sources
            [ -f "$src" ] || die "$src not found"
            # SECURITY: HTTPS needs a CA bundle; refuse rather than fall back to an unverified fetch.
            [ -s "$BOOTSTRAP_CA" ] || die "Ubuntu snapshots need HTTPS: COPY a CA bundle to $BOOTSTRAP_CA"
            cp -p "$src" "$src.p2p-orig"
            sed -i -E "s#^URIs: https?://(archive|security)\.ubuntu\.com/ubuntu/?\$#URIs: https://snapshot.ubuntu.com/ubuntu/${snap}/#" "$src"
            grep -q "snapshot.ubuntu.com/ubuntu/${snap}/" "$src" || die "could not point $src at the snapshot"
            echo "Acquire::https::CAInfo \"$BOOTSTRAP_CA\";" > "$CONF"
            ;;
        debian)
            src=/etc/apt/sources.list.d/debian.sources
            [ -f "$src" ] || die "$src not found"
            cp -p "$src" "$src.p2p-orig"
            sed -i -E \
                -e "s#^URIs: http://deb\.debian\.org/debian-security/?\$#URIs: http://snapshot.debian.org/archive/debian-security/${snap}/#" \
                -e "s#^URIs: http://deb\.debian\.org/debian/?\$#URIs: http://snapshot.debian.org/archive/debian/${snap}/#" "$src"
            grep -q "snapshot.debian.org/archive/debian/${snap}/" "$src" || die "could not point $src at the snapshot"
            : > "$CONF"
            ;;
        *) die "unsupported distribution: ${ID:-unknown}" ;;
    esac
    # SECURITY-WARNING: see the header (snapshot Release files are past Valid-Until by design).
    echo 'Acquire::Check-Valid-Until "false";' >> "$CONF"
    # Every source line must now point at the snapshot; a leftover live mirror would make the
    # versions depend on the build date again.
    if grep -E '^URIs:' "$src" | grep -Evq "snapshot\.(ubuntu\.com|debian\.org)/.*/${snap}/"; then
        die "$src still has a source that is not the snapshot"
    fi
fi

export DEBIAN_FRONTEND=noninteractive
# Retry transient snapshot.ubuntu.com / snapshot.debian.org HTTP 503s without
# weakening APT_SNAPSHOT pinning, InRelease verification, or TLS (NIST SI-7).
apt_retry() {
    attempt=1
    while :; do
        if apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 "$@"; then
            return 0
        fi
        if [ "$attempt" -ge 3 ]; then
            return 1
        fi
        sleep_s=$((attempt * 15))
        echo "apt-install-pinned: apt-get attempt ${attempt} failed; retrying in ${sleep_s}s" >&2
        sleep "$sleep_s"
        attempt=$((attempt + 1))
    done
}
apt_retry update
# SECURITY: bring the base image's own packages (apt, zlib, libc, ...) to the versions in the same
# snapshot first, so the distribution's security fixes up to APT_SNAPSHOT reach them too (NIST SI-2;
# the 2026-11-09 image scan found fixable HIGH findings in exactly these packages). The result is
# still fixed by the date (NIST CM-2). `upgrade` never removes a package or adds a new one, and
# --force-confold keeps the base image's configuration files instead of prompting (NIST CM-6).
apt_retry -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade
if [ "$#" -gt 0 ]; then
    apt_retry install -y --no-install-recommends "$@"
fi
mkdir -p /usr/share/p2p-ai
dpkg-query -W -f '${Package} ${Version}\n' > /usr/share/p2p-ai/apt-packages.txt
echo "apt-install-pinned: snapshot ${snap}: $(wc -l < /usr/share/p2p-ai/apt-packages.txt) packages installed in total"
apt-get clean
rm -rf /var/lib/apt/lists/*
# SECURITY: put the base image's apt configuration back, so the image keeps no Valid-Until
# exception and no bootstrap CA (NIST CM-6: the shipped configuration is the reviewed baseline).
if [ -n "$src" ]; then
    mv "$src.p2p-orig" "$src"
    rm -f "$CONF"
fi
