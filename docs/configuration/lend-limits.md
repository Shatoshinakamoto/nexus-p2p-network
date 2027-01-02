# The limits file of a computer that lends (`limits.json`)

One file says how much of this computer other people may use, whichever program lends it (row DSV-72). It is the upper bound
over the programs' own settings: it can only make a program give **less**, never more. Without the file, only each program's own
settings hold. Code: `P2P-AI-Nodes/Go/internal/lendlimits`.

- **Location:** `nexus-lend/limits.json` in your settings folder (Linux `~/.config`, Windows `%AppData%`, macOS
  `~/Library/Application Support`), or the full path in `P2P_LEND_LIMITS`.
- **Format:** JSON, at most 64 KiB. An unknown name or a wrong value makes the file invalid (CWE-20).
- **Reload:** by itself. A change holds after 2 seconds at the latest, without a restart.
- **An invalid file stops the lending** until it is right again; it never lifts the limits (CWE-636). A program does not start
  with one. Work that already runs may finish.
- **No secrets in this file.** On Linux and macOS only its owner may be able to change it, otherwise it is refused (CWE-732).

## Which program follows it

| Program | What it obeys |
|---|---|
| `p2phost serve` | pause, `off`, hours, free space, storage, upload per day and speed |
| `p2pshare serve` | pause, `off`, hours, upload per day |
| `p2pnode`, and through it `p2pweb`, `p2psandbox` and `p2pcompose` | pause, `off`, hours, jobs at once, processor, memory and graphics card |
| `p2pbench` as a provider | pause, `off`, hours, free space |
| `p2pshard`, and `p2psplit` which starts it | pause, `off` (`compute`), hours. Not for plans of your own gateways, when all of `head.trusted_gateways` are yours |
| `p2pegress` in the modes `docs` and `open` | pause, `off` (`web`), hours. With `own_gateways` set it leaves this to the node in front, which knows whose job it is. The modes `gateway` and `socket` are your own way out and are never cut |
| `p2phands serve` | pause, `off` (`sandbox`), hours: it acts as if you sat at the computer. `own_gateways` does not count, because the list of requesters says who steers |

**A program in a container** does not see your settings folder. Mount the file read-only and name it in `P2P_LEND_LIMITS`.

## Set it by clicking

Desktop app, page **Storage and sites**, card **Limits for everything**: hours, kinds, space, network, processor,
memory, graphics card, and one button that pauses everything. The app writes this file and keeps names it does not show.
`p2phost limits` checks the file and prints what is lent now, and why not.

## Settings

Only `format` is required. A number of 0 and an empty list mean: this file sets no limit there.

| Name | Type, default | Allowed | Meaning | Security |
|---|---|---|---|---|
| `format` | text | `nexus-lend-limits-v1` | The kind of this file | Another value is refused |
| `paused` | true or false, `false` | | Lend nothing now | The quickest way to stop everything |
| `off` | list | `storage`, `sites`, `compute`, `sandbox`, `web` | Kinds of lending that stay off | `sandbox` runs other people's code, `web` reads websites from your address: switch off what you do not want (NIST CM-7) |
| `hours` | list of text | `mon-fri 18:00-08:00`, `sat,sun 00:00-24:00`, `daily 01:00-06:00` | When you lend, in local time | |
| `keep_free_bytes` | number, 0 | 0 or more | Free disk space that always stays | CWE-400 |
| `storage_max_bytes` | number, 0 | 0 or more | Most bytes that one `p2phost` provider keeps | Counted per program, not over several |
| `upload_per_day_bytes` | number, 0 | 0 or more | Bytes sent per local day, **all programs together** | Set it when your line has a data limit |
| `upload_bytes_per_second` | number, 0 | 0, or at least 16384 | Upload speed | Holds for each program by itself |
| `max_jobs` | number, 0 | 0 or more | Jobs of a node at once | CWE-770 |
| `max_cpu_percent`, `max_ram_percent`, `max_gpu_percent` | number, 0 | 0-100 | A node takes no new job while the computer is busier than this | A test before each job, not a brake on a running one |
| `own_gateways` | list | gateway ids | Work of these gateways is yours, so it is not lending and is not limited here | **Name only gateways that you run.** The id comes from the node's own settings, never from a message |

The day's upload is counted in a small file beside this one, `limits.json.sent`. Each program takes 4 MiB at a time, so a crash can count
up to 4 MiB too much, never too little. A damaged counter counts as "all used" for today.

## Example

```json
{
  "format": "nexus-lend-limits-v1",
  "paused": false,
  "off": ["sandbox"],
  "hours": ["mon-fri 18:00-08:00", "sat,sun 00:00-24:00"],
  "keep_free_bytes": 21474836480,
  "storage_max_bytes": 107374182400,
  "upload_per_day_bytes": 10737418240,
  "upload_bytes_per_second": 1048576,
  "max_jobs": 2,
  "max_cpu_percent": 60,
  "max_ram_percent": 70,
  "max_gpu_percent": 50
}
```

At night and at weekends; nobody else's code; 20 GiB always free, 100 GiB kept at most, 10 GiB sent a day at 1 MiB a second.

## Reasons a program gives

| Reason | Meaning |
|---|---|
| `paused` | `paused` is true |
| `service_off` | This kind is in `off` |
| `outside_hours` | Not one of your hours |
| `limits_unreadable` | The file is invalid, unreadable or can be changed by others. The program's log says which |

Tests of batch 4: [all node packages](../../HistoryTest/runs/2026-12-26_160810Z_node-go_ff2c40f/RUN.md), [desktop card](../../HistoryTest/runs/2026-12-26_161134Z_desktop_ff2c40f/RUN.md). Batch 3: [all node packages](../../HistoryTest/runs/2026-12-26_151641Z_node-go_4a2783a/RUN.md), [Windows builds under Wine](../../HistoryTest/runs/2026-12-26_152439Z_node-go_4a2783a/RUN.md).
