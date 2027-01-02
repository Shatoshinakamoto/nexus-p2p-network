# `p2pai remote`: pair a phone with this key

Host side of [remote control](../features/remote-control.md). Needs a gateway with `GATEWAY_REMOTE_CONTROL=true` and an
API key (role user or admin); no operating-system privileges. Global flags, variables (`P2P_AI_URL`,
`P2P_AI_KEY_FILE`) and exit codes: [p2pai.md](p2pai.md).

```
p2pai [global flags] remote pair
p2pai [global flags] remote confirm PAIRING-ID NUMBER [--allow-publish]
p2pai [global flags] remote list
p2pai [global flags] remote revoke ID
```

| Subcommand | Arguments | What it does |
|---|---|---|
| `pair` | none | Opens a pairing and prints the page address, the one-time code (5 minutes) and the pairing id |
| `confirm` | pairing id; the 6-digit number **shown on the phone** | The host's half of the dual approval |
| `list` | none | Paired devices (`files-only` or `allow-publish`) and open pairings |
| `revoke` | id from `list` | Ends a device's access at once, or cancels a pairing |

| Flag | Type, default | What it does |
|---|---|---|
| `--allow-publish` | boolean, off | **Security:** lets the phone approve every kind of held call (commands, internet, connectors, shared tools), so it can push code or open pull requests. Leave off unless needed. To change it, revoke and pair again. |

Exit codes: 0 done, 1 the gateway refused (wrong number, unknown id, feature off), 2 usage. `--json` prints `pair` and
`list` as JSON.

Examples:

```
p2pai remote pair
p2pai remote confirm rdv_0123456789abcdef0123456789abcdef 004217
p2pai remote list
p2pai remote revoke rdv_0123456789abcdef0123456789abcdef
```
