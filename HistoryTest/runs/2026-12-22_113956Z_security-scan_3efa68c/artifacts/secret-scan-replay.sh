#!/usr/bin/env bash
# Replays the CI job secret-scan: [REDACTED:secret] over the full history with the repository's settings.
set -euo pipefail
gitleaks version
gitleaks git --config .gitleaks.toml --redact --no-banner --exit-code 1 .
