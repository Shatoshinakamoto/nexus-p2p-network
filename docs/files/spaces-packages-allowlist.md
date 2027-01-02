# Package hosts that workspaces may reach

- **What it is:** the default of `P2P_SPACES_EGRESS_HOSTS` in `deploy/volunteer/compose.spaces-packages.yml`.
- **Read by:** the proxy `spaces-egress` (`p2pegress`, mode `docs`). Ports: 443 tunnels, and GET or HEAD on port 80.
- **Format:** host names separated by spaces. `.example.org` also covers every name below it.

All entries were added on 2027-01-02 for plan row PSB-10, requested by the owner's peer-sandbox request (A-2).

| Host | Why |
|---|---|
| `pypi.org`, `files.pythonhosted.org` | Python packages |
| `registry.npmjs.org` | Node packages |
| `proxy.golang.org`, `sum.golang.org` | Go modules and their checksums |
| `crates.io`, `index.crates.io`, `static.crates.io` | Rust crates |
| `deb.debian.org`, `security.debian.org` | Debian packages |
| `archive.ubuntu.com`, `security.ubuntu.com` | Ubuntu packages |
| `dl-cdn.alpinelinux.org` | Alpine packages |

**Changing it:** the provider sets `P2P_SPACES_EGRESS_HOSTS` in `.env` (it replaces the list) and runs `setup.sh` again. A
change of the default needs the owner's review.

**Risk of a wrong entry:** strangers' programs run behind this list. A host that takes arbitrary uploads or serves any
user's content lets data out, and a wildcard entry widens it to names you have not seen.
