# Benchmark provider of the desktop app: `bench/` in the setup folder

**Added 2026-12-26.** The files that [the benchmark provider](../features/benchmark-desktop-kit.md) of the Network page keeps in
the setup folder (`%APPDATA%\P2P-AI\setup\bench` or `~/.p2p-ai/setup/bench` unless another folder was chosen). The app writes
them (`P2P-AI-Desktop/core/src/bench_kit.rs`); there is no need to edit them by hand. The folder and everything in it belongs to
the person alone (0700 and 0600 on Linux; on Windows the access list of the person's own data folder applies).

| Path | What it is | Secret |
|---|---|---|
| `settings.json` | The settings below | no |
| `gateway.key` | The API key, one line. **Forget the key** deletes it here; delete it on the gateway too when somebody else could have seen it | **yes** |
| `keys/bench-ed25519.pk8`, `keys/mldsa65.pk8` | The keys that sign this computer's scores, made at the first start. Keep them: a gateway and other providers judge a provider by its key. A new pair starts from zero | **yes** |
| `work/` | Models and logs of the running job. Empty when no job runs | no |

`p2pbench` and `nexus-bench` read the secrets from these files. They are never in an argument or an environment variable
(CWE-214, CWE-526).

## `settings.json`

Read when the card opens and at every start; changes count from the next start. A missing or damaged file means the defaults,
and then Start asks for an address. Unknown keys are ignored.

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `gateway_url` | text | empty | `https://host[:port]`, or `http://` for `127.0.0.1`, `localhost` and `[::1]`; at most 200 characters, no user name, path or query | The gateway that hands out the jobs. Required to start |
| `floor_gb` | whole number | `20` | 5 to 100000 | Free disk space in GB that no job may use up |
| `work_dir` | text | empty | empty, or the full path of an existing folder | Where models go while a job runs. The app uses the sub folder `p2p-bench` in it. Empty means `work/` |

| Key | Security effect |
|---|---|
| `gateway_url` | The API key goes to this address. Only https leaves this computer (CWE-319, NIST SC-8). The app refuses another address without another key, so a mistyped one does not get yours (CWE-522). Editing this file by hand goes around that. The address of a gateway that can be reached through relays only is refused |
| `floor_gb` | Keeps a job from filling the disk of the system (CWE-400). Keep at least 20 on the system drive |
| `work_dir` | Use a folder that only you can write to. Jobs get their own sub folder with a random name, which is deleted afterwards |

Example:

```json
{
  "gateway_url": "https://gateway.example:8443",
  "floor_gb": 50,
  "work_dir": "D:\\models-for-benchmarks"
}
```

What cannot be set here, on purpose: the programs, their options, and anything about a graphics card.

## Which CA is trusted

A gateway with a certificate from a public CA needs nothing. For a gateway with its own CA the app uses the CA file that it has
already, and only for that gateway (`p2pbench --ca-file`): this setup's own gateway (`tls/ca/ca.pem`), or the one that this
setup's node has joined, when the host name is the same (`gateway/ca.pem`, or the file named in `builtin/node.json`). For any
other gateway with its own CA, start [`p2pbench`](../commands/p2pbench.md) yourself.
