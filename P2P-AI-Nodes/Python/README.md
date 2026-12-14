# P2P node — Python

Reference implementation of [`../spec/NODE-SPEC.md`](../spec/NODE-SPEC.md) (package `p2pnode`).

## Setup
```
python -m pip install -r requirements.txt
```
## Run
```
python -m p2pnode --config node.json            # run forever
python -m p2pnode --config node.json --once     # one cycle (exit 0/1)
python -m p2pnode --config node.json --print-capabilities
python -m p2pnode --version
```
Exit codes: 0 ok, 1 runtime failure, 2 bad config. Config keys: see [`../spec/node.example.json`](../spec/node.example.json) and the spec.

Idle-time self-training (off by default): `"self_training": {"enabled": true}` in `node.json` lets the node report when it is idle and answer short evaluation questions for a loaded model while nothing else runs. `GET /status` on the node shows `self_training.idle_blocked_by`, the reasons it is not idle right now. Settings, limits and troubleshooting: [`../../docs/features/network-self-training.md`](../../docs/features/network-self-training.md) sections 2.2, 2.3b and 4.1.
## Test
```
python -m pytest tests
```
Unit tests use `../spec/vectors.json`; integration tests use a mock gateway and mock Ollama. Set `P2P_REAL_OLLAMA=1` to run the real-Ollama test.
## GUI
Node Manager dashboard (works for a node of any language):
```
python -m p2pmanager --config node.json    # opens http://127.0.0.1:8095 with a one-time sign-in link
python -m pip install --require-hashes -r requirements-gui.txt   # optional, for the tray icon
python -m p2pmanager --config node.json --tray --start-node
```
See [`../../docs/features/node-manager.md`](../../docs/features/node-manager.md) and [`../../docs/commands/p2pmanager.md`](../../docs/commands/p2pmanager.md).
Windows installer (no Python needed on the user's PC): built by [`packaging/windows/build.ps1`](packaging/windows/build.ps1); see [`../../docs/features/node-windows-installer.md`](../../docs/features/node-windows-installer.md).
The older tkinter config editor (`gui/worker_gui.py`, never launched) was deleted on 2026-12-12; the Node Manager replaces it.
