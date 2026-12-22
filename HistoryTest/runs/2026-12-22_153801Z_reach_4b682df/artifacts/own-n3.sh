# Own checks of SHP-N3 (sourced by replay.sh): the row's tests ten times with the race detector, one minute of fuzzing
# the hello parser, and the measurement of the Python node's key exchange with two OpenSSL versions.
# PY_NEW: a Python with aioquic and cryptography on OpenSSL 3.5. PY_OLD: a Python on OpenSSL 3.0.
cd "$R/P2P-AI-Nodes/Go"
rows='TestSessionTLS|TestKeyExchange|TestHandshakeRefusal|TestOnePlace|TestHelloScan|TestWatchedConn|TestRelaySees|TestRelayEyes|TestRelayedPeer|TestRelayCannotWeaken|TestWhatARelay|TestDirectPaths|TestPortForwardNames|TestPortForwardRefusesClassical|TestPortForwardListShows'
{ go test -race -count=10 -timeout 20m -run "$rows" ./internal/reach/ | short; } || fail "row tests, reach"
{ go test -race -count=5 -timeout 20m -run 'KeyExchange|RefusalOfTheGatewaySide|RequirePostQuantum' ./internal/node ./cmd/p2pegress ./cmd/p2preach | short; } || fail "row tests, node and commands"
{ go test -run '^$' -fuzz '^FuzzHelloScan$' -fuzztime 60s -fuzzminimizetime 200x -parallel 2 ./internal/reach/ | tail -3; } || fail "fuzz"
echo "== the Python node's key exchange, measured"
{ P2P_PY_DIALER="$PY_NEW" go test -race -count=1 -v -run 'TestPython' ./internal/reach/ | grep -E '^(ok|FAIL|---)|key exchange of|Python with' | short; } || fail "python measurement, new"
{ P2P_PY_DIALER="$PY_OLD" go test -race -count=1 -v -run 'TestPythonSSLKeyExchange' ./internal/reach/ | grep -E '^(ok|FAIL|---)|key exchange of|Python with' | short; } || fail "python measurement, old"
