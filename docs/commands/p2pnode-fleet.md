# `p2pnode --fleet-op`: sign your fleet's membership log

Status: built 2026-12-22 (SHP-N1). Feature page: [features/fleet-membership-log.md](../features/fleet-membership-log.md).
Code: `P2P-AI-Nodes/Go/cmd/p2pnode/fleet.go`, `internal/node/fleet_sign.go`, `internal/fleet/`.

## Purpose

Starts your fleet and adds, removes or labels its devices, signed with this node's identity key. It checks the whole log
on this machine before it signs on top of it, and shows you exactly what will be signed.

## Synopsis

```
p2pnode --fleet-op key     --fleet-key FILE
p2pnode --fleet-op show    (--fleet-log FILE | --config node.json) [--fleet-id ID]
p2pnode --fleet-op sync    --config node.json --fleet-log FILE [--fleet-id ID]
p2pnode --fleet-op genesis [--fleet-label L]                      SOURCE [--fleet-yes]
p2pnode --fleet-op add     --fleet-device KEY [--fleet-label L]   SOURCE [--fleet-id ID] [--fleet-yes]
p2pnode --fleet-op remove  --fleet-device KEY                     SOURCE [--fleet-id ID] [--fleet-yes]
p2pnode --fleet-op label   --fleet-device KEY [--fleet-label L]   SOURCE [--fleet-id ID] [--fleet-yes]

SOURCE offline:  --fleet-key FILE --fleet-log FILE
SOURCE gateway:  --config node.json [--fleet-log FILE] [--fleet-gateway URL] [--fleet-api-key-file FILE]
```

**Privileges:** the ordinary user that owns the identity key file. Never root.

## Actions

| Action | What it does |
|---|---|
| `key` | Prints this node's public key: `public_key_hex` (for `--fleet-device` on another member), `public_key_base64` (for `p2preach --dial-allow` files) and `device_id` |
| `show` | Verifies the log and prints its state and every op. Signs and writes nothing |
| `sync` | Merges the gateway's log into `--fleet-log`, and sends the gateway the ops it lacks. Signs nothing |
| `genesis` | Starts a new fleet with this node as its first device. Refused when there is a log already |
| `add` | Adds a device by its public key |
| `remove` | Removes a device for good; its key can never join again |
| `label` | Changes a member's label; an empty label clears it |

## Flags

| Flag | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--fleet-op` | text | none | the actions above | Any other value exits 2 |
| `--config` | file | none | node.json | Talk to a gateway with this node's identity key, TLS (CA, pin, mTLS), `gateway_proxy` and `reach` settings. Without it nothing goes on the network |
| `--fleet-key` | file | none | an existing identity key file | Offline only. Never created here, so a typo cannot make a new device; the node's own file checks apply (CWE-732) |
| `--fleet-device` | text | none | 64 lowercase hex | The device's public key, from `--fleet-op key` **on that device**. Compare it out of band: whoever holds this key becomes a member |
| `--fleet-label` | text | empty | `work`, `personal`, `home`, `lab`, `server`, `mobile`, `shared`, empty | Not with `remove` |
| `--fleet-log` | file | none | `{"ops":[...]}` | This device's own copy (0600, replaced atomically). It pins the fleet and remembers removals, so a gateway that hides ops or offers another fleet is caught. **Recommended always** |
| `--fleet-id` | text | none | 64 lowercase hex | The log must be this fleet. Use it when the device has no copy yet |
| `--fleet-gateway` | URL | `gateway_url` | `https://host[:port]`; `http` to loopback only | The gateway's **API** address. `gateway_url` usually names the node port, which does not serve the fleet routes. The same TLS settings apply (CWE-319, CWE-295) |
| `--fleet-api-key-file` | file | none | one key of 16-4096 visible characters, file mode 0600 | The gateway API key. Alternative to the environment variable; both at once are refused. On Windows set an owner-only ACL, the mode is not checked there |
| `--fleet-yes` | bool | off | | Signs without asking. The op is still printed. **For your own scripts only**: nobody looks at what is signed |

There is no flag that takes the API key itself: command lines are visible to other users (CWE-214).

| Environment | Meaning |
|---|---|
| `P2P_FLEET_API_KEY` | The gateway API key, when `--fleet-api-key-file` is not given |

## What you see before signing

```
This node's identity key is about to sign this fleet operation:
  operation    ADD a device to the fleet
  device       52d4...a0df
               device id 534170d4c3b48e9fdc78dbe82750c7dec72c9bbf
  label        work
  signed by    1ebf...055b
               device id 20ba14bb2bcf3e26655146098880154e3419aaad (this node)
  fleet        2956...dc84
  position     seq 1, after 2956...dc84
  fleet now    1 member(s), 0 removed
               20ba14bb2bcf3e26655146098880154e3419aaad mobile
  time         2026-12-22T08:09:45Z
  signed text  P2P-AI-FLEET-OP-v1|1|1|2956...dc84|add|52d4...a0df|work|1797926985|1ebf...055b
Type "yes" to sign:
```

(Keys are shortened here; the command prints them whole.) `signed text` is the exact message, with `|` for the 0x00
separators. Anything but `yes` signs nothing. `NOT PINNED` means the fleet id came from the gateway alone: compare it
with another of your devices.

**Before you remove a stolen device, read the member list.** Devices it added before your removal, and that this log
already holds, stay members; remove those too if you do not know them.

## Output and exit codes

JSON on stdout, the prompt and errors on stderr. Offline: `{"ops":[op]}`, the body for `POST /v1/fleet/log`. With a
gateway: `ok`, `fleet_id`, `state`, `op`, `result` and counts; a refusal gives `ok:false`, `message`, and the signed
`op`, so you can send it to another carrier. The API key and the identity key are never printed (CWE-532).

`0` done; `1` refused, unreachable or not confirmed; `2` bad arguments, key, config or log.

## Examples

```bash
# Basic: each device shows its key.
p2pnode --fleet-op key --fleet-key /var/lib/p2pnode/identity.key

# Common: start a fleet, add a laptop (API key in a 0600 file).
p2pnode --config node.json --fleet-op genesis --fleet-label home \
        --fleet-log fleet.json --fleet-gateway https://gw.example.org --fleet-api-key-file api-key
p2pnode --config node.json --fleet-op add --fleet-device <laptop public_key_hex> --fleet-label work \
        --fleet-log fleet.json --fleet-gateway https://gw.example.org --fleet-api-key-file api-key

# The laptop is stolen: remove it, then feed the log to the relay agent (docs/features/relay-dial-allow-list.md).
p2pnode --config node.json --fleet-op remove --fleet-device <laptop public_key_hex> --fleet-log fleet.json \
        --fleet-gateway https://gw.example.org --fleet-api-key-file api-key
kill -HUP <p2preach pid>

# Advanced: sign with no network, carry the op over yourself.
p2pnode --fleet-op remove --fleet-key identity.key --fleet-log fleet.json --fleet-device <key> > op.json
curl -s -H "Authorization: Bearer $P2P_KEY" -H 'Content-Type: application/json' -d @op.json https://gw.example.org/v1/fleet/log
```

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `HTTP 404 ... fleet logs are off there, or this is the node port` | Set `GATEWAY_FLEET_LOG` on the gateway, or give its API address with `--fleet-gateway` |
| `this log belongs to another fleet` / `other_fleet` | The gateway holds a different fleet than your file or `--fleet-id`. Do not sign; check whose API key you use |
| `does not verify at seq N` | The file or the gateway's answer was changed or cut. Get the log from another of your devices |
| `signer_removed`, `not_member` | This node was removed from, or never joined, this fleet |
| `genesis_not_bound` | `GATEWAY_FLEET_LOG=bound`: bind this node to your account first ([contributor accounts](../features/contributor-accounts.md)) |
| `the gateway did not answer` after signing | The op is in `--fleet-log`; run `sync` later or post it elsewhere |
