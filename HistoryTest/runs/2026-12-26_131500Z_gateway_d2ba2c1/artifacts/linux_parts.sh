#!/usr/bin/env bash
# Throwaway: the gateway package's tests on Linux in four parts at the same time. Usage: linux_parts.sh <log prefix> [-race]
export GOTOOLCHAIN=go1.27.5
D=/tmp/wt-wingw/P2P-AI-Gateways/Go
cd "$D" && go test ${2:-} -c -o "$1.exe" ./internal/gateway || exit 9
cd internal/gateway
i=0
for r in '^Test[A-D]' '^Test[E-J]' '^Test[K-P]' '^(Test[Q-Z]|Fuzz|Example)'; do i=$((i+1)); ( "$1.exe" -test.v -test.timeout 20m -test.run "$r" > "$1.$i" 2>&1; echo "exit $?" >> "$1.$i" ) & done
wait
cat "$1".[1-4] > "$1.all"
grep -E "^--- (PASS|FAIL|SKIP)" "$1.all" | awk '{print $2}' | sort | uniq -c
grep -E "^--- FAIL" "$1.all" | awk '{print $3}' | sort
grep -E "^exit|DATA RACE|^panic" "$1.all" | sort | uniq -c
