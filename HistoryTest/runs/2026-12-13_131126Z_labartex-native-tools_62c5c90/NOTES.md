# Notes for 2026-12-13_131126Z_labartex-native-tools_62c5c90

## 2026-12-13 13:31 UTC

Not a valid test: I tried to raise the context in the broker, but the guard proxy overrides it, so the model still ran with 16384. I ended it early. The right setting is P2P_HOST_OLLAMA_NUM_CTX. That broker patch is dropped.
