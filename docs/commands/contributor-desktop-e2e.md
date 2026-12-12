# `scripts/contributor_desktop_e2e.py`: desktop contributor path with real processes

**Purpose.** Checks the path the desktop's **Contribute this computer** panel uses
([features/contributor-accounts.md](../features/contributor-accounts.md) 4.1) with real binaries: the account service
(`cmd/p2p-accounts`), a gateway with contributor accounts and a node port (`cmd/gateway`), and the Go node
(`cmd/p2pnode --contributor`). Everything runs on 127.0.0.1 in a temporary 0700 folder that is deleted at the end.

**Synopsis.** `python3 scripts/contributor_desktop_e2e.py` (no flags, no arguments). Runs as a normal user; no root.

**What it does.** Builds the three programs; starts the account service and a gateway with
`GATEWAY_ACCOUNTS_ACCEPT=on`, `GATEWAY_NODE_REQUIRE_APPROVAL=true`, `GATEWAY_CONTRIBUTOR_ACCOUNTS=on` and
`GATEWAY_NODE_LISTEN`; writes a `node.json` + identity key like the desktop's built-in node; makes an account, changes
its password, turns TOTP on, checks that a password-only sign-in asking for `contribute` is refused, signs in with
password + TOTP code, gets a gateway token with scope `contribute`, then runs `p2pnode --contributor status`, `bind`,
`status`, `unbind`, `status` against the node port. Refusals checked: a token without `contribute`, a malformed token
(exit 2), a bad peer id, a missing identity key (and no key created), a `node.json` naming another gateway. Finally
both service logs are searched for the token, the TOTP secret and the password.

**Security.** SECURITY-WARNING: plain HTTP on loopback only (INSECURE — DEV ONLY). All secrets are random per run,
go to children by environment or stdin (never argv, CWE-214) and are never printed (CWE-532). TOTP uses RFC 6238
(HMAC-SHA1) because that is what the service and authenticator apps use.

**Environment variables read.** `PATH` only (passed to the children). **Output.** One `PASS`/`FAIL` line per check,
then `N failed`. **Exit code.** Number of failed checks (0 = all passed).

**Examples.**

```bash
python3 scripts/contributor_desktop_e2e.py                                   # basic
python3 scripts/history_test.py run --area contributor-e2e --kind e2e \
  -- python3 scripts/contributor_desktop_e2e.py                              # archived run
```

The run waits up to 30 s once, because the service refuses the same TOTP code twice (replay protection).
Needs the Go toolchain from `go.mod` and Python 3.10+.
