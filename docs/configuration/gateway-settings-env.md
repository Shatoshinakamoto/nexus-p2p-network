# `deploy/volunteer/gateway-settings.env`: saved gateway settings

Optional gateway settings for one volunteer setup, written by the desktop app's **Gateway settings** page
("Save to this setup"). Added 2026-11-17 (redesign R2, G-14; plan
[restructure/desktop-visibility-and-redesign.md](../restructure/desktop-visibility-and-redesign.md)).

## Location, format and load order

| | |
|---|---|
| Location | `deploy/volunteer/gateway-settings.env`, next to `compose.yml` (the setup folder the app opened) |
| Written by | The desktop app's core, `P2P-AI-Desktop/core/src/gwsettings.rs`, only after the gateway's `POST /v1/admin/config/validate` accepts the whole merged set |
| Read by | Docker Compose, through the gateway service's `env_file` entry in `compose.yml` (`required: false`, so a missing file is fine; Compose 2.24 or later) |
| Format | Env file: `#` comment lines, then one `GATEWAY_NAME=value` line per setting, sorted by name |
| Precedence | Compose's own `environment:` entries for the gateway **win** over this file. The app refuses to save those names, so a saved value is never silently ignored |
| Reload | Press **Start** on the app's Home page (or `docker compose -p p2p-volunteer up -d`). Compose recreates the gateway when the file's content changes. Nothing changes on a running gateway before that |
| Kept by | `setup.sh --force` does not delete it (it replaces only `.env`, `secrets/`, `gateway/` and `tls/`). `.gitignore` and `.dockerignore` keep it out of the repository and every image |

## Keys

Every key is a gateway setting from the gateway's own schema (`GET /v1/admin/config/schema`), with its type, default,
range and help; the Gateway settings page lists them all, and the Go gateway's settings are documented in
[configuration/gateway-compose.md](gateway-compose.md). The file adds no key of its own.

| Rule | Value | Why (security) |
|---|---|---|
| Name | `GATEWAY_` plus capital letters, digits and `_`, at most 64 after the prefix | Allow-list (CWE-20) |
| Not Compose-managed | Any name in the gateway service's `environment:` block of `compose.yml` is refused (today about 40, among them `GATEWAY_TLS_*`, `GATEWAY_*_FILE`, `GATEWAY_P2P_ONLY`, `GATEWAY_ALLOW_PRIVATE_NODES`, `GATEWAY_AGENT_RUNS`, `GATEWAY_EXEC`). If the block cannot be found the save fails closed | These carry the stack's security settings and Setup's choices; change them with Setup (CWE-693, NIST CM-6) |
| Not a secret | Settings of type `secret` in the gateway's schema are refused | Secrets stay as files in `secrets/` (CWE-522, CWE-526) |
| Known | A name the gateway does not know fails the check, so nothing is written | NIST CM-3: a change is checked before it is made |
| Checked in context | The app sends the merged set, and removed names as empty values, with `overlay: true`, so the gateway judges them on top of its own running settings. Needs the Go gateway from 2026-11-17; an older gateway judges the set alone and refuses it for the missing admin key, so nothing is saved | NIST CM-3 |
| Value | One line, at most 512 characters, no space at either end, none of `"` `'` `` ` `` `\` `#` `$` | Compose's env-file parser would treat these as quoting, comments or `${}` substitution and pass a different value than the one checked (CWE-74) |
| Count | At most 128 settings | Bounded work and file size (CWE-400) |

Removing a setting: save it with an empty value (`NAME=` in the check box), or press **Remove** in the "Saved in
this setup" list. The gateway then uses its default again on the next Start.

## Writing and reading

* Atomic: a new temporary file (`.gateway-settings.env.<pid>.tmp`, opened with create-new so a planted file or link is
  never written through, CWE-59), flushed, then renamed over the old file (CWE-367). On any error the temporary file is
  removed and the old file stays.
* Owner-only (`0600`) on Linux and macOS (CWE-732). The file holds no secret, but it is this machine's own choice.
* Read back with a 64 KiB cap. A line the app cannot read is an error that names no value (CWE-532); fix or delete the
  file by hand.
* A file edited by hand is used by Compose as written; the app shows it and checks it again with the next save.

## Annotated example

```
# Gateway settings saved by the P2P-AI desktop app (Gateway settings page).
# compose.yml loads this file into the gateway; settings compose.yml sets itself always win.
# Every value here passed the gateway's own check before it was saved. Press Start to apply.
GATEWAY_IP_RATE_RPS=30
GATEWAY_MAX_CONCURRENT_PER_KEY=4
```

## Limitations and risks

* The check runs against the gateway that is running now. A newer gateway image could reject a saved value at start;
  the gateway then refuses to start and its log names the setting. Remove it on the page (the list reads the file, not
  the gateway) and press Start again.
* Anyone who can write the setup folder can edit the file; that person can already edit `.env` and `compose.yml`.

## Test evidence

* Core unit tests (names, values, merge, round trip, atomic owner-only write, the real `compose.yml`):
  [run](../../HistoryTest/runs/2026-11-17_020203Z_desktop_c226d6f/RUN.md).
* Compose loads the file and keeps its own values on top (`GATEWAY_P2P_ONLY=false` in the file stays `"true"`):
  [run](../../HistoryTest/runs/2026-11-17_020446Z_volunteer_c226d6f/RUN.md).
* PC window check against a real gateway: the saved value reached the running container, `GATEWAY_P2P_ONLY` stayed
  `true`, Remove worked: [run](../../HistoryTest/runs/2026-11-17_022200Z_desktop_d7f1d7f/RUN.md).
* Page: saved list, refused save, good save, Remove, hostile text as text:
  [run](../../HistoryTest/runs/2026-11-17_020224Z_desktop_c226d6f/RUN.md).

## Wave N11 / N14 opt-in feature flags

These environment variables are **off by default** (fail-closed `404` after authentication):

| Setting | Accepted values | Default | Purpose |
|---|---|---|---|
| `NEXUS_ENABLE_DIAGNOSTICS_CALLERS` | `1`, `true`, `on` | off | Enables admin-only sample diagnostic routes under `/v1/admin/diagnostics/*` for 15 internal Go packages (see [feature page](../features/gateway-orchestrator-paydual-and-diagnostics.md)). Does not substitute for production callers. |
| `GATEWAY_ORCHESTRATOR_BOARD` | `1`, `true`, `on` | off | Enables tenant-isolated `/v1/p2p/orchestrator/board/*` and `/v1/p2p/orchestrator/deltas/verify` routes (`subthread_routes.go`). |
