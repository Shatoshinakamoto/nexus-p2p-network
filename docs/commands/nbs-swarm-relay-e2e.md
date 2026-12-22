# `nbs_swarm_relay_e2e.sh`: the benchmark swarm relay against a real runtime (NBS-35, NBS-36 first part)

`scripts/real/nbs_swarm_relay_e2e.sh` starts a real `nexus-runtime` with `share_bench` on and checks
[the relay](../features/benchmark-swarm-relay.md):

1. the runtime accepts a hybrid-signed result record;
2. `p2pbench swarm-publish` hands it a verified Ed25519 record and skips other JSON in the folder;
3. one relay round of the gateway code (Go test `TestBenchSwarmRealRuntime`): the gateway's own record is in the
   runtime byte for byte, the runtime's record is in the gateway with origin `swarm`, and the gateway's own record is
   not stored twice.

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_RUNTIME_BIN` | yes | built `nexus-runtime` of nexus-engine (with NBS-34) |
| `NBS_PROVIDER_USER` | only as root | unprivileged user for the `p2pbench` step (`p2pbench` refuses root) |

Privileges: an ordinary user. Network: loopback only. The runtime gets its own `HOME` and settings file in an
owner-only temporary folder that is removed on exit; the random token is never printed. Exit code 0: pass; otherwise
the last line names what failed. It takes a few seconds after the Go build.

```bash
NEXUS_RUNTIME_BIN=/path/to/nexus-engine/target/debug/nexus-runtime bash scripts/real/nbs_swarm_relay_e2e.sh
```
