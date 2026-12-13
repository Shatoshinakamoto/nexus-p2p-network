# Notes for 2026-12-13_131942Z_labartex-native-tools_62c5c90

## 2026-12-13 13:31 UTC

NOT the unmodified branch: source-group-read.patch in the lab image, and P2P_HOST_OLLAMA_NUM_CTX=32768 instead of 16384. First run that reads the source and reports findings: outcome complete in 671 s, 5 findings for the 3 planted faults (CWE-89, CWE-78, CWE-798; the API key is reported three times). The script still fails the run because the runner reported exit code -1. Likely cause, not proven: a worker started app.py in the background and it kept the output open after the driver had finished. The fixture's comments name every planted fault, so this does not show that the model would find faults in unlabelled code.
