#!/usr/bin/env bash
# SHP-N1 keeper: second run of the node module's tests on the same commit, after one test of internal/reach (not
# touched by this change) failed in the full replay with "bind: address already in use" on a loopback port.
set -euo pipefail
export GOTOOLCHAIN=go1.27.5 GOFLAGS=-p=2
cd P2P-AI-Nodes/Go
echo "== the failed test alone, 20 times, -race"
go test -race -count=20 -run 'TestPunchTCPRefusesWrongKeyAndALPN' ./internal/reach/
echo "== the whole node module again, -race"
go test -race -count=1 ./... 2>&1 | grep -E "^(ok|FAIL|---|panic|\?)|address already in use"
echo NODE-MODULE-OK
