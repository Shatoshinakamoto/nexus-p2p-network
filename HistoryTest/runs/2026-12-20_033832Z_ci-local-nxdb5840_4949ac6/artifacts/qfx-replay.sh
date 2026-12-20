#!/usr/bin/env bash
# Local replay of test-all.sh's gate-feeding suites + the PRC-E-09 gate (Linux).
set -uo pipefail
cd /home/user/wt746
export GOTOOLCHAIN=go1.27.5 P2P_NODE_GPU_PROBE=0
R=/tmp/gaterep746; mkdir -p $R; rm -f $R/*
GF=/root/go/pkg/mod/golang.org/[REDACTED:email]-amd64/bin/gofmt
for m in P2P-AI-Clients/Go P2P-AI-Gateways/Go P2P-AI-Nodes/Go; do echo "gofmt $m: [$(cd $m && $GF -l .)]"; done
(cd P2P-AI-Gateways/Go && go test -json ./... > $R/gateways-go.json 2>$R/gw.err); echo "gateways rc=$?"
(cd P2P-AI-Nodes/Go && go vet ./... && go test -json ./... > $R/node-go.json 2>$R/node.err); echo "nodes rc=$?"
(cd P2P-AI-Clients/Go && go test -json ./... > $R/clients-go.json 2>$R/cl.err); echo "clients rc=$?"
(cd P2P-AI-Nodes/Python && python3 -m pytest -q --junitxml $R/node-python.xml >$R/py.out 2>&1); echo "pytest rc=$? $(tail -1 $R/py.out)"
args=(); for f in $R/*.json $R/*.xml; do args+=(--report "$f"); done
python3 -I scripts/check_required_tests.py --required scripts/required-tests.txt "${args[@]}"; echo "gate rc=$?"
python3 -I scripts/check_required_tests.py --required scripts/required-tests.txt --platform windows "${args[@]}" | tail -1

/tmp/scanners/gitleaks git --config .gitleaks.toml --redact --no-banner --log-opts="origin/main..HEAD" --exit-code 1 . 2>&1 | tail -1
python3 -I scripts/test_check_required_tests.py 2>&1 | tail -1
bash -n scripts/*.sh && python3 -I scripts/check_api_docs.py | tail -1
echo "=== 746 DONE"
