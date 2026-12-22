# `nbs_min_score_tests.sh`: checks for minimum-score routing (NBS-45, NBS-46)

`scripts/real/nbs_min_score_tests.sh` runs, without arguments:

1. all Go tests of the gateway and the node, side by side; the large gateway package runs in three parts, and a count
   check proves that the parts together hold every test;
2. the minimum-score and own-model scoring tests again with the race detector;
3. ten seconds of random input against the bundle reader (`FuzzHostBundle`).

It needs Go (toolchain from `go.mod`) and an ordinary user, reads no secrets, uses only local test servers and deletes
its temporary folder. It prints one line per package and every failing test. Exit code 0: all passed; 1: something
failed. Feature: [minimum-score routing](../features/minimum-score-routing.md).

```bash
scripts/real/nbs_min_score_tests.sh
```
