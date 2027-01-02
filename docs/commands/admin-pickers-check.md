# `scripts/admin_pickers_check.mjs` - browser check of the lists on the gateway admin pages

**Purpose.** Starts a real Go gateway and the real TypeScript gateway, opens `/admin` in headless Chromium and uses both pages without
typing: names, caps, a key's data by its name, and the config wizard with its presets, search, tick boxes and **Check settings**. Each
kind of field is also typed into once ([features/gateway-admin-gui.md](../features/gateway-admin-gui.md), section 17).

**Synopsis.** `node scripts/admin_pickers_check.mjs <go gateway binary> [screenshot folder]`

**Privileges.** An ordinary user. No root, no Docker, no network beyond loopback.

| Argument | Default | What it does |
|---|---|---|
| `<go gateway binary>` | required | The program built from `P2P-AI-Gateways/Go/cmd/gateway`. It is started, so give only one you built |
| `[screenshot folder]` | a temporary folder, removed at the end | Keeps the pictures. They show key ids of the test gateways, never a secret |

**Environment.** `NODE_PATH` when Playwright is not found otherwise. The gateways get a short environment of their own.
**Output.** `PASS:` and `FAIL:` lines. **Exit codes.** 0 all passed, 1 a check failed, 2 a program is missing.

## Examples

```sh
(cd P2P-AI-Gateways/Go && go build -o /tmp/gateway ./cmd/gateway)
(cd decentralized/gateway-core && npm ci --ignore-scripts && npm run build)
node scripts/admin_pickers_check.mjs /tmp/gateway                 # basic
node scripts/admin_pickers_check.mjs /tmp/gateway ./shots         # keep the pictures
NODE_PATH=/opt/tools/node_modules node scripts/admin_pickers_check.mjs /tmp/gateway   # Playwright in another folder
```

## How it is secure

Both gateways listen on 127.0.0.1 with random ports and secrets made for the run. Secrets go by environment, never as an argument
(CWE-214), and are never printed. The script stops only the gateways it started and removes its temporary folder. The pages run under
their real Content-Security-Policy, so an inline script or style counts as a failure (CWE-79).

## Dependencies

[Playwright](https://playwright.dev/docs/intro) with Chromium, already in the build image and not added to any package; Node's standard library.
