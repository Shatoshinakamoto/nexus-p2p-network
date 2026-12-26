# Run the signed release: download, verify, run (end users)

**Audience:** someone who wants to *use* P2P-AI as a service, not change it. No compiler is needed, only Docker (or, for
the plain programs, nothing but the download).

> **Status (2026-12-26):** the release pipeline, signing key and every product are built and tested, but the first
> signed release (`v1.0.0` or a `-rc`) has not been published yet; it waits for the maintainer's key passphrase and registry
> token ([../features/release-process.md](../features/release-process.md)). Everything below is written for the release
> files as they will appear. Until then, use the [everything bundle from source](docker-environments.md) section 7.
>
> What exists already are pre-releases, `v0.1.0-alpha.1` and later, which GitHub builds from a tag: container images and the
> gateway as a program, with a list of checksums that is **not** signed. This page does not describe those; see
> [section 4.5d of the release process](../features/release-process.md).

## 1. What you can download

A release (`vX.Y.Z`) is a folder of files, all covered by one signed checksum list:

| File | What it is | Who needs it |
|---|---|---|
| `products/p2p-ai-peer-node-<v>.tar.gz` | compute supplier: Compose files, `setup.sh`/`setup.ps1`, images pinned by digest | people lending a machine |
| `products/p2p-ai-peer-gateway-<v>.tar.gz` | network operator: gateway Compose, presets, `generate_env.py`, image digests | people running a network |
| `products/p2p-ai-everything-<v>.tar.gz` | one machine runs gateway + node + Ollama + web with a local HTTPS certificate | anyone trying or hosting it alone |
| `binaries/p2p-ai-<v>-<os>-<arch>.tar.gz` (`.zip` on Windows) | plain programs: `gateway`, `federation-hub`, `p2pnode` (+ `p2psandbox` on Linux) for linux, windows, darwin on amd64 and arm64 | no-Docker users |
| `images/<name>.tar` | `docker save` of each image (for offline use) | air-gapped hosts |
| `sbom/<name>.spdx.json`, `.cdx.json` | list of every component in each image | auditors |
| `scan/<name>.trivy.json` | the vulnerability scan of each image | auditors |
| `p2p-ai-<v>-src.tar.gz` | source of the tagged commit | builders |
| `SHA256SUMS` + `SHA256SUMS.sigstore.json` | checksums of all files and the signature over them | everyone |

Images: `ghcr.io/shatoshinakamoto/p2p-ai-<name>@sha256:<digest>`. Names: `gateway` (Go), `gateway-python`, `gateway-rust`,
`gateway-typescript`, `node-go` (default), `node-python`, `node-rust`, `node-typescript`, `node-cpp`, `web`, `ingress`, `sandbox`,
`sandbox-dev-core-debian12`, `sandbox-dev-core-ubi9`, `sandbox-dev-core-ubuntu2604`. What each variant is for:
[../release-variants.md](../release-variants.md). Always use the **digest** form: a tag can be moved, a digest cannot.

## 2. Get the maintainer's public key from two places

The signature proves a file came from whoever holds the private key. You must get the public key from somewhere other than the
download you are checking, otherwise whoever replaces the download replaces the key too.

1. Download `docs/files/release-signing-key.pub` from the repository's `main` branch (`https://github.com/Shatoshinakamoto/nexus-p2p-network`).
2. Compare its SHA-256 with a second source (the project README, the maintainer's announcement):
   ```bash
   sha256sum release-signing-key.pub              # PowerShell: Get-FileHash .\release-signing-key.pub -Algorithm SHA256
   ```
   The fingerprint recorded on 2026-11-09 is `b07992b19da05e9733ff8832ebb83045aa9c44d7cafd443aa1150fe0b0e1b001`.
   If it differs, stop and ask the maintainers.

## 3. Verify the download

### 3.1 With cosign only (no repository needed)

Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v3 or newer, put all release files in one folder, then:

```bash
cd p2p-ai-v1.0.0
cosign verify-blob --key ../release-signing-key.pub --bundle SHA256SUMS.sigstore.json --insecure-ignore-tlog=true SHA256SUMS
sha256sum -c SHA256SUMS                    # PowerShell users: use WSL, or Get-FileHash and compare by eye
```

Both must succeed: the first proves `SHA256SUMS` is the maintainer's; the second proves every file matches it. (`--insecure-ignore-tlog`
is correct for a release signed without the public transparency log, the default; if the release notes say it was recorded in Rekor, drop that flag.)
A single bad line, or a missing file, means: do not run anything from that folder.

### 3.2 With the project's script (also checks the images in the registry)

```bash
git clone --depth 1 https://github.com/Shatoshinakamoto/nexus-p2p-network.git && cd nexus-p2p-network      # or unpack p2p-ai-<v>-src.tar.gz
python3 -I scripts/release.py verify --version v1.0.0 --dir ../p2p-ai-v1.0.0 --public-key ../release-signing-key.pub --images
```

`--images` also runs `cosign verify` and checks the attached SBOM for every image digest in `published.txt` (needs network access to the registry).

### 3.3 Verify one image by itself

```bash
cosign verify --key release-signing-key.pub --insecure-ignore-tlog=true ghcr.io/shatoshinakamoto/p2p-ai-gateway@sha256:<digest>
```

## 4. Offline or air-gapped hosts

```bash
docker load -i images/gateway.tar          # repeat for each image you need
docker image ls | grep p2p-ai
```

Then use the products below with `docker compose up -d --no-build`; the image names come from `RELEASE-IMAGES.env` (the digests are pinned).

## 5. Run a peer node (lend compute)

You need from the gateway operator: the **node address** (`https://host:8090`), the **gateway id**, the **gateway public key** (hex), and the **enrollment token** (a secret; save it to a file, never on a command line).

```bash
tar -xzf p2p-ai-v1.0.0/products/p2p-ai-peer-node-v1.0.0.tar.gz && cd p2p-ai-peer-node-v1.0.0
cat README-RELEASE.txt                  # shows the exact command with the signed image digest filled in
cd deploy/peer-node
./setup.sh --lang go --image ghcr.io/shatoshinakamoto/p2p-ai-node-go@sha256:<digest> \
  --gateway-url https://gateway.example.org:8090 --gateway-id <id> --pubkey <hex> --token-file ./token --name my-node
```

Windows PowerShell: `.\setup.ps1 -Lang go -Image ... -GatewayUrl ... -GatewayId ... -PubKey ... -TokenFile .\token`.
`setup` checks the gateway's certificate and key before it starts anything. Choices (all optional): `--lang`, `--preset`
(`minimal`, `dev`, `dev-debian12`, `dev-ubi9`, `dev-ubuntu2604`, `gpu`), `--sandbox` with `--sandbox-image`, `--nvidia --gpus`, `--models`.
A **dev** preset also lets the gateway run signed code jobs here, in a locked-down runner on the chosen OS. Full reference:
[../commands/peer-node-setup.md](../commands/peer-node-setup.md). Wait for the operator to approve your node, then check
`docker compose logs -f p2p-node`. Stop: `docker compose down` (keeps your identity), `down --volumes` (deletes it and the models).

## 6. Run a peer gateway (host a network)

```bash
tar -xzf p2p-ai-v1.0.0/products/p2p-ai-peer-gateway-v1.0.0.tar.gz && cd p2p-ai-peer-gateway-v1.0.0/deploy/gateway
cp .env.example .env && chmod 600 .env          # fill GATEWAY_ID and the three secrets
python3 ../generate_env.py                      # optional helper that writes random secrets (read the top of the file)
# add the image line from ../../RELEASE-IMAGES.env, e.g. P2P_GATEWAY_IMAGE=ghcr.io/...@sha256:<digest>, to .env
mkdir -p tls && cp /path/fullchain.pem tls/gateway.crt && cp /path/privkey.pem tls/gateway.key
sudo chown 10001:10001 tls/gateway.key && chmod 600 tls/gateway.key
docker compose up -d --no-build
docker compose exec gateway cat /pub/gateway_public_key_hex      # give this, the gateway id and the token to node owners
```

You need a TLS certificate for the name nodes will use (Let's Encrypt, your CA, or a private CA you share with node owners
with `--ca-file`). Open choices: `cat presets/<name>.env >> .env` for the opt-in features (`exec`, `workspace`, `context-pool`,
`agents`, `all-dev`; [../features/gateway-presets.md](../features/gateway-presets.md)), the other gateway languages, and the
`web` profile for the web app over HTTPS. Approve nodes with the admin GUI or `POST /v1/admin/nodes/approve`.
Every variable: [../configuration/gateway-compose.md](../configuration/gateway-compose.md).

## 7. Run everything on one machine (local HTTPS)

```bash
tar -xzf p2p-ai-v1.0.0/products/p2p-ai-everything-v1.0.0.tar.gz && cd p2p-ai-everything-v1.0.0
sh deploy/everything/setup.sh --names localhost,127.0.0.1,my-pc.lan     # Windows: .\deploy\everything\setup.ps1
# setup.sh (above) already copied the P2P_*_IMAGE lines from RELEASE-IMAGES.env into deploy/.env, then:
docker compose --env-file deploy/.env -f docker-compose.yml -f deploy/everything/compose.tls.yml --profile p2p-node up -d --no-build
```

`setup` creates a local certificate authority and server certificate in `.local-tls/` and tells you how to trust
`.local-tls/ca/ca.pem` in your browser or OS (it changes no trust store itself). Open `https://localhost:3000`. Keep `.local-tls/ca/ca.key`
private; do not share it. Details: [../features/everything-bundle.md](../features/everything-bundle.md).

## 8. Run the plain programs (no Docker)

```bash
tar -xzf p2p-ai-v1.0.0-linux-amd64.tar.gz && cd p2p-ai-v1.0.0-linux-amd64        # Windows: Expand-Archive the .zip
cat README-BINARIES.txt
export GATEWAY_ADMIN_KEY=... GATEWAY_ID=gw-1          # secrets from a file or secrets manager, 16+ characters
export GATEWAY_ATTACHMENT_DIR=/var/lib/p2p/att GATEWAY_WORKSPACE_DIR=/var/lib/p2p/ws
./bin/gateway                                         # see tutorials/language-dev-guide.md section 3 for node and TLS settings
./bin/p2pnode --config node.json                      # config keys: P2P-AI-Nodes/spec/node.example.json
```

macOS: the programs are not notarized, so Gatekeeper blocks them; after you verified the checksum
(section 3), clear the quarantine mark with `xattr -d com.apple.quarantine <file>`. Windows: they are not Authenticode-signed,
so SmartScreen warns; the signed checksum is your proof. Run services as an unprivileged user, behind TLS.

## 9. Audit what you downloaded (optional)

```bash
trivy image --severity HIGH,CRITICAL --ignore-unfixed ghcr.io/shatoshinakamoto/p2p-ai-gateway@sha256:<digest>
less sbom/gateway.spdx.json            # every package in the image
```

The maintainers' own results and the accepted unfixed findings are in
[../files/image-vulnerability-review.md](../files/image-vulnerability-review.md); a release ships only with no fixable HIGH or
CRITICAL finding.

## 10. How it is secure

| Threat | Control |
|---|---|
| A swapped or tampered download | signed `SHA256SUMS` over every file; the key comes from outside the download (sections 2 and 3) |
| A moved image tag | products name images by digest; each digest is cosign-signed |
| Unknown contents | SBOM per image, scan report per image |
| Secrets in a download | products are built from the tagged commit only and refuse `.env`, `.key`, `.pem`, `.token` files |
| Plaintext on the network | gateway and node refuse `http://` off loopback; certificates verified, optionally pinned |
| A stolen node or gateway key | keys are created owner-only in volumes; only public keys are shared; new nodes need approval |

Standards touched: NIST SI-7, SC-8, SC-12, SSDF PS.2 and PS.3, SLSA build integrity, CWE-494, CWE-319. A signed release is
evidence of origin and integrity, not a compliance certificate.

## 11. Troubleshooting

| Symptom | Fix |
|---|---|
| `cosign verify-blob` fails | wrong key (check the fingerprint), a different `SHA256SUMS`, or the release used the transparency log: remove `--insecure-ignore-tlog` |
| `sha256sum -c` names a file | that file is damaged or replaced: download it again; if it fails again do not use the release |
| `docker pull` says unauthorized | the registry package is private or needs `docker login ghcr.io` with a token that has `read:packages` |
| `setup` says the gateway key does not match | the gateway operator gave you a wrong key or id, or the gateway's key changed; ask for the current one |
| Browser warns about the certificate (everything bundle) | trust `.local-tls/ca/ca.pem` once; `curl.exe` on Windows needs `--ssl-no-revoke` |
| Node attached but idle | the operator has not approved it yet |
| Port already in use | change `*_PORT` in `.env`, or stop the other service |
