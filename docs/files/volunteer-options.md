# deploy/volunteer/options.json: the one list of volunteer setup choices

**Added 2026-11-15** for the restructure ([restructure goals section 7](../restructure/README.md#7-the-app-is-the-front-door-options-live-in-one-list)),
asked for by Pheonix: the desktop app should show every setup choice, experimental ones included, as a checkbox,
picker or field with a hover hint, and run the right Compose command, so the project stops adding public Compose
files and how-to pages for each new feature.

## What it is and what reads it

| Reader | What it does with the file |
|---|---|
| The desktop app (planned, [restructure/desktop-app.md](../restructure/desktop-app.md)) | Draws one control per entry, grouped by `group`, with `hint` as the hover text; validates input with `patterns`; asks for a second confirmation for entries with `opens`; passes the choices to `setup.sh` as an argument list (never a shell string) |
| `scripts/volunteer_options.py check` | Fails when the list and `setup.sh` or the Compose files disagree ([commands/volunteer-options.md](../commands/volunteer-options.md)) |
| `scripts/volunteer_options.py render` | Writes [run-without-the-app.md](../run-without-the-app.md), the one public reference page |

`setup.sh` does not read the file at run time: it stays dependency-free (bash only). The checker holds them together
instead, and CI runs it.

## Format

JSON (no comments, so this page documents it). Top-level keys, all required except `about`:

| Key | Type | Meaning |
|---|---|---|
| `schema` | string | Always `p2p-volunteer-options/1`. A new major format gets a new value |
| `about` | string | One line pointing here |
| `groups` | list of `{id, label}` | The sections the app shows, in order |
| `patterns` | map name to regex | Copies of `setup.sh`'s `<name>_re` patterns; the checker requires them to be identical |
| `options` | list | One entry per choice (below) |
| `internal_flags` | list of `{flag, why}` | `setup.sh` flags the app never offers, with the reason |

Each option:

| Key | Required | Type | Allowed values | Meaning |
|---|---|---|---|---|
| `id` | yes | string | `[a-z][a-z0-9-]{0,39}`, unique | Stable id the app stores |
| `flag` | yes | string | an option of `setup.sh` | The flag the app passes |
| `alt_flags` | no | list | options of `setup.sh` | Other spellings of the same choice (for example `--token-file` for `--token-stdin`) |
| `type` | yes | string | `bool`, `choice`, `text`, `list`, `number`, `file`, `secret` | The kind of control |
| `group` | yes | string | a `groups` id | Where it shows |
| `default` | yes | matches `type` | a choice value, a number in range, `true`/`false`, or `""` | The value with nothing chosen. A `secret` has `""` |
| `label` | yes | string | 1 to 60 plain-text characters | The control's label |
| `hint` | yes | string | 1 to 300 plain-text characters | The hover hint: what it does, in plain words |
| `choices` | for `choice` | list of `{value, label, hint?}` | exactly `setup.sh`'s allowed values | The picker's entries |
| `range` | for `number` | `{min, max}` | exactly `setup.sh`'s `in_range` bounds | Allowed numbers |
| `pattern` | no | string | a `patterns` name | How the app validates text |
| `roles` | yes | list | `both`, `node`, `gateway` (`setup.sh --role`) | Which roles offer it; the app hides it in the others |
| `experimental` | yes | bool | | Shown under "Experimental" and off by default |
| `opens` | yes | string or null | up to 200 plain-text characters | What turning it on opens; non-null means the app asks twice |
| `profiles` | yes | list | profiles in `deploy/volunteer/compose*.yml` | The Compose profiles it can turn on |
| `overlays` | no | list | files in `deploy/volunteer/` | The Compose files it can add |
| `needs` | yes | list | `kvm`, `linux-engine`, `docker-26`, `nvidia`, `linux-host` | Host facts the app checks before offering it |
| `requires` | no | list of `{option, is}` or `{option, not}` | another option's id | Shown only when that other option has, or has not, that value |
| `cost` | no | string | | Disk or memory it takes |
| `warns` | no | list of `{is, text}` | `is` must be one of the option's choices; `text` plain, at most 300 characters | A warning shown under the field while that value is chosen, e.g. the cost of `master: off` (ADR-032 phase 2, added 2026-11-21 for the maintainer's request that people know what opting out costs). Checked by `volunteer_options.py check`, the Rust core and the view; rendered as text only (CWE-79) |
| `recommended` | no | bool, or one of the option's choices | only on `bool` and `choice` options; must pass the option's own rules | The value the desktop app preselects for a new setup: the all-in-one layout (added 2026-11-23 for the maintainer's request that the all-in-one be the default). `setup.sh`'s own `default` stays minimal, so scripts are unchanged. An option with `opens` is still confirmed twice. Checked by `volunteer_options.py check` and the Rust core (CWE-20, CWE-798) |
| `hardware` | no | a hardware object (below) | only on `bool` and `choice` options, and on a choice entry (`choices[].hardware`), never on an option's default choice; also allowed once at the top level | The least hardware this option (when switched on) or this choice value needs. The desktop app greys it out on a computer that lacks it and shows the shortfall plus `why`; the top-level entry is the minimum for any container setup (Docker or Podman), and when it fails the whole form and **Set up** are greyed out. Added 2026-12-06 for the maintainer's request (Pheonix) that the Setup page only offer what the computer can run ([features/hardware-gating.md](../features/hardware-gating.md)). Checked by `volunteer_options.py check` and the Rust core; the Rust shell refuses a request that breaks it (CWE-20, NIST SI-10) |
| `presets` | no | list of `{label, value, hint?}`, at most 4 | only on a `text` option with a `pattern`; each `value` must pass that pattern and must not start with `-` | Buttons beside the field that fill in a fixed value, e.g. **Use TandemForge template** on `stun-servers` (ADR-032 phase 1, added 2026-11-21 for the maintainer's request). Checked by `volunteer_options.py check`, the Rust core (fails the whole list closed) and the view (CWE-20, CWE-88) |

"Plain text" means letters, digits, spaces and `. , : ; ' ( ) / + % = _ - ? ! "`. No `<`, `>`, `&` or backticks, so a
hint can never be read as markup (CWE-79).

Example entry:

```json
{
  "id": "web", "flag": "--web", "type": "choice", "group": "web", "default": "off",
  "label": "Internet tools",
  "hint": "Lets jobs fetch web pages through the egress proxy, which reaches public addresses only, never your network.",
  "choices": [{"value": "off", "label": "Off"}, {"value": "docs", "label": "Documentation sites only (recommended)"},
              {"value": "open", "label": "Any public site"}],
  "roles": ["both", "node"], "experimental": false,
  "opens": "Web requests leave from your internet address, through the egress proxy.",
  "profiles": ["web"], "needs": []
}
```

## Every entry: why it is there

All entries were added on 2026-11-15 by the restructure thread at Pheonix's request, one per user-facing
`setup.sh` option as of that day (28 after the hardware profile). Each one maps to the option of the same flag in
[commands/volunteer-setup.md](../commands/volunteer-setup.md), which has the full behaviour and security notes.

| Entry | Why | Experimental | Opens something |
|---|---|---|---|
| `role` | The app's Node and Gateway switch: `setup.sh --role` (restructure step 2, added the same day) | no | no |
| `ollama` | Host Ollama first (restructure step 1) | no | no |
| `hardware` | The hardware profile, specified by the GPU optimization thread and decided by Pheonix on 2026-11-15 (added the same day). Its `unified-*` values are marked experimental in their labels | no | no |
| `apply-ollama-settings` | "Apply these settings to my Ollama", same request and date; shown only when `ollama` is not `bundled` | no | yes (changes the volunteer's own Ollama) |
| `models`, `gpu`, `gpus`, `name` | What the node serves and how it describes itself | no | no |
| `gateway-id`, `public-host` | The own gateway's identity and certificate names | no | no |
| `dev-tools` | Code runs and workspace tools for admin keys | yes | yes |
| `serve-nodes` | Other volunteers' nodes attach to this gateway | no | yes |
| `gateway-url`, `pubkey`, `token`, `ca-file`, `pin` | Joining another gateway; the app fills them from a join file | no | no |
| `gateway-on-lan` | A gateway on a private address | no | yes |
| `linux` | The sandbox image | no | no |
| `docker-tests` | Compose tests through the broker | yes | yes |
| `spaces`, `spaces-vm`, `serve-spaces` | Workspaces on this computer and on the own gateway ([features/peer-spaces.md](../features/peer-spaces.md)); requested by Pheonix, added 2026-12-26 | yes | `spaces` and `serve-spaces` yes |
| `web`, `browser` | Internet tools behind the egress proxy | `browser` yes | `web` yes |
| `accounts-homes` | Universal account sign-in on the own gateway (ADR-030 A3, added 2026-11-22 by the roadmap thread after Pheonix asked for rank 4, accounts A3). Its own pattern `accounts_homes`; adds `compose.accounts.yml` | yes | yes (anyone with an account at the listed services can use this gateway) |
| `windows` and its five settings | The "with Windows" release | yes | `windows` yes |
| `split-model`, `split-model-file`, `split-at`, `split-gpus`, `split-backend` | Split one big model across this computer's GPUs (split sessions, added 2026-11-23 by the sharded GPU thread after Pheonix chose the native helper). Group `split`, patterns `split_at` and `gpu_pair`; `split-model` adds `compose.split.yml` | yes | `split-model` yes (the helper listens on this computer for the own gateway and uses both GPUs) |

`internal_flags`: `--host-ollama` (alias), `--token` and `--enroll-token` (always refused), `--no-start`,
`--no-build`, `--force` (app plumbing), `--no-probe` (never offered: probes always run), `--mock-ollama` (test only),
`-h`/`--help`.

## Adding, changing or removing an entry

1. Change `setup.sh` first (the flag, its validation, its docs in `commands/volunteer-setup.md`).
2. Add or change the entry here. A new experimental feature gets `"experimental": true` and an `opens` line when it
   opens anything: a port, a socket, the internet, a device.
3. Run `python3 -I scripts/volunteer_options.py check` and `render`, and commit the regenerated page.
4. Review: Pheonix approves new entries with `opens` set, and any change that turns something on by default.

## Risks of getting it wrong

* A hint that understates what an option opens leads volunteers to turn on more than they meant. Keep `opens` honest
  and specific; the checker cannot judge the wording.
* A default of `true` or a non-`off` value on an option that opens something breaks deny-by-default (NIST CM-7).
  Review catches this; keep such defaults off.
* A pattern copied wrong would let the app accept a value `setup.sh` refuses; the checker fails when they differ.

## Test evidence

- 2026-11-15: [HistoryTest/runs/2026-11-15_064636Z_volunteer_9d49247](../../HistoryTest/runs/2026-11-15_064636Z_volunteer_9d49247/RUN.md), checker tests 13 of 13, `check` and `render --check` pass.

## Hardware objects (`hardware`)

Added 2026-12-06 ([features/hardware-gating.md](../features/hardware-gating.md)). Every key but `why` is optional; a
fact the app cannot read on a computer never blocks (it counts as met). Unknown keys are refused.

| Key | Type | Allowed | Meaning |
|---|---|---|---|
| `why` | string | 1-300 plain-text characters | Shown under the shortfall: why this needs the hardware |
| `os` | list | `windows`, `linux`, `macos` | Runs only on these operating systems |
| `cpus` | integer | 1-256 | Least logical processors (threads) |
| `ram_gib` | integer | 1-1024 | Least total memory in GB |
| `ram_plus_option` | option id | a `number` option | Adds that option's value to `ram_gib` (e.g. the Windows VM's memory) |
| `disk_gib` | integer | 1-4096 | Least free disk on the setup folder's drive, GB |
| `disk_plus_option` | option id | a `number` option | Adds that option's value to `disk_gib` |
| `virtualization` | list | `windows`, `linux`, `macos` | Hardware virtualization (VT-x / AMD-V) must be on, on these systems |
| `vram_gib` | integer | 1-1024 | Least GPU memory, GB (unified memory counts three quarters of the main memory) |
| `gpus` | integer | 1-16 | Least number of GPUs |
| `gpu_vendor` | string | `nvidia`, `amd`, `apple` | A GPU of this vendor must be present |
| `rocm` | bool | | Linux: `/dev/kfd` (AMD ROCm driver) must exist |

### Entries (all added 2026-12-06, requested by Pheonix; approve changes in a PR to `deploy/volunteer/options.json`)

| Where | Needs | Why it is there |
|---|---|---|
| top level (any container setup) | 2 threads, 4 GB memory, 20 GB free disk, virtualization on Windows and macOS | Docker Desktop and Podman run a Linux VM on Windows and macOS; 4 GB is Docker Desktop's own stated minimum ([Docker docs](https://docs.docker.com/desktop/setup/install/windows-install/)); the images need about 20 GB. Docker Engine on Linux needs no virtualization |
| `windows` (Windows VM) | Windows or Linux; virtualization; 4 threads; 4 GB + `windows-ram`; 10 GB + `windows-disk` | The VM runs under QEMU with KVM; setup's own memory check is the VM's memory plus 4 GB; macOS has no KVM for containers |
| `universal` | 8 GB memory, 15 GB disk | Second node with an image of about 6 GB |
| `nexus` | 4 threads, 8 GB memory, 15 GB disk | One-time Rust and Node.js build from source |
| `browser` | 8 GB memory | Headless Chromium, about 1 GB beside the stack |
| `website` | 8 GB memory | About 1 GB beside the gateway |
| `split-model` | 2 GPUs | A split needs two GPUs |
| `windows-jobs: codex-elevated` | Windows | Codex's Windows sandbox exists only on Windows |
| `linux: dev-all-debian12` | 30 GB disk | The everything image is about 5 GB on top of the rest |
| `hardware: gpu-small` / `gpu-large` | 8 / 16 GB GPU memory | Sizes measured in the GPU pass (PR #496) |
| `hardware: unified-64` / `unified-128` | 64 / 128 GB memory | The profiles' models and contexts (setup.sh table) |
| `gpu: nvidia` | an NVIDIA GPU | The NVIDIA overlay |
| `gpu: amd` | Linux, an AMD GPU, ROCm | setup.sh refuses `--gpu amd` elsewhere |
| `split-backend: cuda` / `rocm` / `hip` / `metal` | NVIDIA / AMD / AMD / macOS with Apple GPU | The backend's own hardware |

Risks of misconfiguring: a too-high entry hides an option from computers that could run it (people lose a feature,
no security loss); a too-low entry lets setup start and fail later with setup.sh's own message. Keep numbers to what
the component documents or was measured at, and cite it in `why`.
