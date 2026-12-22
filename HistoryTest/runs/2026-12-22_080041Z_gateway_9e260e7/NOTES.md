# Notes for 2026-12-22_080041Z_gateway_9e260e7

## 2026-12-22 08:08 UTC

The only failure, TestRunScanWithHARAndApprovedWhatWeb (internal/lab), came from this machine: gitleaks was on PATH and the test then picks it up and reads no report. The same test passes with gitleaks off PATH, which is how the CI job runs. The change does not touch internal/lab. API docs check did not run because the step stopped here. Repeated in a new run on the rebased commit.
