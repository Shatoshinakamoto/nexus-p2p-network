# Notes for 2026-12-26_131443Z_hub_c78fec6

## 2026-12-26 13:28 UTC

The one failure is TestNexusSweepRoute, which this change does not touch. It allowed the second worker at most a few slices before the answer stopped the sweep, and on a busy machine the worker was sometimes faster (8 of 150 repeats failed). The test node now answers slices without the answer 20 ms later; 30 of 30 repeats pass. The whole suite is recorded again in the next hub run.
