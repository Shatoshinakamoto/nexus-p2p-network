# Notes for 2026-12-26_200412Z_train-board_e4438ed

## 2026-12-26 20:28 UTC

Why it failed: the system stopped the provider's training program (exit -9) because the machine ran out of memory while another training ran beside it. The part before the training passed in this run. That part was repeated and passes in 2026-12-26_201144Z_train-board_1cbd66a; the training part is still to be repeated for this change.
