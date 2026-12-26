#!/usr/bin/env bash
# =============================================================================
# File: scripts/bench/p2pbench-nexus-hf-runner.sh
# Purpose: the runner for Hugging Face jobs under the name that providers on Linux and macOS give to `p2pbench --runner`
#          (docs/commands/p2pbench-nexus-hf-runner.md). It starts p2pbench_nexus_hf_runner.py beside it, which has all the
#          rules and runs on Windows too.
# Inputs: the environment from p2pbench, passed on as it is. No arguments.
# Exit codes: those of the Python file: 0 result.json written, 3 this host will never run this job, other = may be retried.
# Security: exec keeps the process id, so a stop from p2pbench reaches the program that has to clean up (CWE-404); -I keeps
#          files of the working folder out of Python's imports (CWE-427).
# Dependencies: bash, Python 3.11+.
# =============================================================================
set -euo pipefail
exec python3 -I "$(dirname "${BASH_SOURCE[0]}")/p2pbench_nexus_hf_runner.py"
