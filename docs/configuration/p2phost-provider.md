# Settings file of a hosting provider (`p2phost serve --config FILE`)

What a person lends, and to whom. Read by `P2P-AI-Nodes/Go/internal/peerhost/serve.go`; feature:
[peer-hosting.md](../features/peer-hosting.md).

- **Location:** any path, given with `--config`. **Format:** JSON. An unknown name, a doubled name or a wrong type stops the
  start (CWE-20), so a typing mistake cannot switch a limit off.
- **Reload:** stop and start `p2phost serve`. Nothing is read from the environment.
- **Upper bound:** the computer's [limits file](lend-limits.md) holds over these settings and can only make them stricter.
- **No secrets in this file.** The provider's key is made in `state`, readable by its owner only.

## Settings

| Name | Type, default | Allowed | Required | Meaning | Security |
|---|---|---|---|---|---|
| `state` | path | full path | yes | Folder for the key, the claims and the counters | Holds the provider's private key. Back it up; do not share it |
| `listen` | text, `127.0.0.1:7743` | `address:port` | no | Where owners connect | The default is closed to other computers (NIST CM-7). Not needed with a relay |
| `relays` | list | at most 4 | no | Relays that reach this computer without an open port | Use the address with its pin |
| `relay_ca_file` | path | PEM file | no | Authority of a private relay | |
| `hole_punching` | true or false, `true` | | no | Try a direct path beside the relay | Shows this computer's address to the owner it talks to; `false` hides it |
| `folders` | list of `path`, `max_bytes` | full paths, at least 1 MiB each | yes, to serve | Where blocks are kept: only in a subfolder `nexus-blocks` | Your other files there are never read or removed |
| `keep_free_bytes` | number, 5 GiB | 0 or more | no | Free space the disk always keeps | When the free space cannot be read, nothing is written (CWE-400) |
| `upload_per_day_bytes` | number, 0 | 0 = no limit | no | Bytes sent per day (local time); kept over a restart | Set it when your line has a data limit |
| `upload_bytes_per_second` | number, 0 | 0, or at least 16384 | no | Speed for all uploads together | |
| `hours` | list of text | `mon-fri 18:00-08:00`, `sat,sun 00:00-24:00`, `daily 01:00-06:00` | no | When you lend, in local time; none = always | |
| `owners` | list of `key`, `max_bytes` | keys of 64 hex characters | no | Who may store here, and how much | **Nobody by default.** Enter only people you know (CWE-862) |
| `follow` | list of `site`, `from`, `max_bytes` | site ids; `from` as `KEY@host:port` or `KEY@relay` | no | Sites to copy from other providers | Everything is checked; you are the one who shows it |
| `refused_sites` | list of site ids | | no | Never kept or shown, whoever asks | Your choice comes before an owner's. `p2phost refuse` does the same without a restart |
| `prices` | `gib_day_micro_usd`, `gib_sent_micro_usd`; 0 = free | 0 to 1000000000 | no | What you ask for a GiB kept for a day and a GiB sent to its owner, in millionths of a US dollar | Signed for each owner, for 31 days. No money moves through this program ([peer-hosting.md](../features/peer-hosting.md#prices)) |
| `web.listen` | text, off | `address:port` | no | Shows the sites you keep to browsers | Off by default |
| `web.domains` | list of host names, empty | at most 64, small letters, not equal to, below or above `web.domain` | no | People's own names that may show a site here, each after a DNS proof ([peer hosting](../features/peer-hosting.md#own-domain-names)) | List a name only for someone you agreed with; their site then answers under it |
| `web.domain` | text, `localhost` | host name | no | Sites are at `SITE-ID.domain` | Use a domain only for this. Sites below a domain you use elsewhere could set cookies for it |
| `web.cert_file`, `web.key_file` | paths | PEM, for `*.domain` | together | HTTPS (TLS 1.2 or newer) | Required when `web.listen` is open to others (NIST SC-8) |
| `web.plain_http_ok` | true or false, `false` | | no | Allow plain HTTP on an open address | **Only behind your own HTTPS proxy** (CWE-319) |
| `web.max_open` | number, 64 | 1-4096 | no | Requests answered at once | Limits memory and load (CWE-770) |

## Example

```json
{
  "state": "/home/me/.config/nexus-p2phost-provider",
  "relays": ["https://relay.example.org:443/pin/PIN"],
  "folders": [{ "path": "/mnt/big-disk/lend", "max_bytes": 107374182400 }],
  "keep_free_bytes": 21474836480,
  "upload_per_day_bytes": 10737418240,
  "upload_bytes_per_second": 1048576,
  "hours": ["mon-fri 18:00-08:00", "sat,sun 00:00-24:00"],
  "owners": [{ "key": "OWNER_KEY_64_HEX", "max_bytes": 53687091200 }],
  "web": { "listen": "127.0.0.1:7744" }
}
```

100 GiB on one disk, 20 GiB always free, 10 GiB sent a day at 1 MiB a second, at night and at weekends, for one person. Sites
are shown to this computer only.
