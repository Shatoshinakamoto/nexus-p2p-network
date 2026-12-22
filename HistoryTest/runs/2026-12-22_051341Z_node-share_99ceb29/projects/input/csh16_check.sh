#!/usr/bin/env bash
# CSH-16 checks: Go node block store, CAR import, exchange, lease planning and the p2pshare command (unit tests under
# -race), then a cross-language run: nexus-engine's nexus-share packs a package; p2pshare imports, checks and leases it
# with the same key file; nexus-share verifies the Go-signed lease and installs the package from the Go-written store.
# Needs NEXUS_SHARE (path to a built nexus-share binary).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
(cd P2P-AI-Nodes/Go && GOTOOLCHAIN=go1.27.5 go test -race -count=1 -v ./sharestore/ ./cmd/p2pshare/ ./sharepkg/)
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
(cd P2P-AI-Nodes/Go && GOTOOLCHAIN=go1.27.5 go build -o "$W/p2pshare" ./cmd/p2pshare)
mkdir -p "$W/src"
printf '# Cross-language seed\n\nPacked by nexus-share, seeded and leased by p2pshare.\n' > "$W/src/README.md"
python3 -c "import hashlib,sys; open(sys.argv[1],'w').write('# Prompt\n\n'+''.join(hashlib.sha256(str(i).encode()).hexdigest()+'\n' for i in range(3000)))" "$W/src/prompt.md"
"$NEXUS_SHARE" pack "$W/src" --out "$W/pkg" --kind prompt --name xlang-seed --version 1.0.0 --title "Cross-language seed" \
  --summary "p2pshare cross-language check" --licence MIT --readme README.md --key-dir "$W/keys" > "$W/pack.json"
echo "== p2pshare import"; "$W/p2pshare" import --store "$W/gostore" --car "$W/pkg/content.car"
echo "== p2pshare check"; "$W/p2pshare" check --store "$W/gostore" --manifest "$W/pkg/manifest.json" | tee "$W/check.json"
grep -q '"complete": true' "$W/check.json"
echo "== p2pshare lease (key file written by nexus-share)"
"$W/p2pshare" lease --store "$W/gostore" --key "$W/keys/share-ed25519.pk8" --leases "$W/leases" \
  --manifest "$W/pkg/manifest.json" --days 7 --max-packages 4 | tee "$W/lease.json"
grep -q '"signed": \[' "$W/lease.json"
echo "== again: the lease is kept, not re-signed"
"$W/p2pshare" lease --store "$W/gostore" --key "$W/keys/share-ed25519.pk8" --leases "$W/leases" \
  --manifest "$W/pkg/manifest.json" | tee "$W/lease2.json"
grep -q '"signed": \[\]' "$W/lease2.json"
echo "== nexus-share verifies the Go-signed lease"
"$NEXUS_SHARE" availability --manifest "$W/pkg/manifest.json" "$W"/leases/*.lease.json | tee "$W/avail.json"
grep -q '"providers": 1' "$W/avail.json"
echo "== nexus-share fetches and installs from the Go-written store"
"$NEXUS_SHARE" fetch --manifest "$W/pkg/manifest.json" --store "$W/rsstore" --peer-store "$W/gostore" --to "$W/installed" | tail -3
cmp "$W/src/prompt.md" "$W/installed/prompt.md"
echo "CROSS-LANGUAGE OK"
